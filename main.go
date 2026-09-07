// wg-refresh keeps WireGuard tunnels healthy on hosts whose peers live
// behind dynamic IPs (DDNS endpoints).
//
// Design invariants — read before changing:
//
//  1. NEVER tear down a working tunnel. The kernel endpoint is only ever
//     updated in place via `wg set ... endpoint`, which is atomic and, on
//     failure, leaves the previous (possibly still working) state intact.
//     `wg-quick down` is never called, by anything, ever. The previous
//     down/up design stranded this host: if `up` failed after `down`, the
//     tunnel — the only management path to the box — was gone.
//
//  2. Level-triggered, not edge-triggered. We act on observed tunnel
//     health (handshake age), not on remembered DNS state. A missed or
//     failed repair is retried on the next tick until the tunnel is
//     actually healthy again.
//
//  3. Interface recovery goes through systemd (`systemctl restart
//     wg-quick@<iface>`), so wg-quick runs in its own clean unit context
//     rather than inside this daemon's sandbox. Only attempted when the
//     interface is MISSING — there is nothing left to break at that point.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "2.0.0"

type Config struct {
	iface        string
	configPath   string
	interval     time.Duration
	staleAfter   time.Duration
	dnsTimeout   time.Duration
	noop         bool
	once         bool
	allowRecover bool
	resolvers    []string
}

type Peer struct {
	pubKey string
	host   string
	port   string
}

type peerState struct {
	stale         bool
	staleSince    time.Time
	staleLogTicks int
	lastEndpoint  string
}

type Monitor struct {
	cfg           Config
	logger        *log.Logger
	peers         []Peer
	confMtime     time.Time
	states        map[string]*peerState
	lastRecover   time.Time
	lastHeartbeat time.Time
}

func main() {
	var cfg Config
	var resolvers string

	flag.StringVar(&cfg.iface, "interface", "wg0", "WireGuard interface name")
	flag.StringVar(&cfg.configPath, "config", "", "WireGuard config file (default /etc/wireguard/<interface>.conf)")
	flag.DurationVar(&cfg.interval, "interval", 30*time.Second, "check interval")
	flag.DurationVar(&cfg.staleAfter, "stale", 150*time.Second, "handshake age after which a peer is considered stale")
	flag.DurationVar(&cfg.dnsTimeout, "dns-timeout", 3*time.Second, "timeout per DNS resolution attempt")
	flag.BoolVar(&cfg.noop, "noop", true, "log actions without executing them (default true; pass -noop=false in production)")
	flag.BoolVar(&cfg.once, "once", false, "run a single check and exit (0 = healthy or repaired, 1 = problem)")
	flag.BoolVar(&cfg.allowRecover, "allow-recover", true, "restart wg-quick@<interface> when the interface is missing")
	flag.StringVar(&resolvers, "resolvers", "8.8.8.8:53,1.1.1.1:53,9.9.9.9:53", "fallback DNS servers, tried after the system resolver")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("wg-refresh %s\n", version)
		return
	}
	if cfg.configPath == "" {
		cfg.configPath = fmt.Sprintf("/etc/wireguard/%s.conf", cfg.iface)
	}
	for _, r := range strings.Split(resolvers, ",") {
		if r = strings.TrimSpace(r); r != "" {
			cfg.resolvers = append(cfg.resolvers, r)
		}
	}
	if cfg.interval < 5*time.Second {
		fmt.Fprintln(os.Stderr, "Error: interval must be at least 5s")
		os.Exit(1)
	}
	if cfg.staleAfter < cfg.interval {
		fmt.Fprintln(os.Stderr, "Error: stale threshold must be >= interval")
		os.Exit(1)
	}

	logger := log.New(os.Stdout, "", log.LstdFlags)
	m := &Monitor{cfg: cfg, logger: logger, states: map[string]*peerState{}}

	mode := "NOOP"
	if !cfg.noop {
		mode = "PRODUCTION"
	}
	logger.Printf("wg-refresh %s starting in %s mode: interface=%s config=%s interval=%s stale=%s",
		version, mode, cfg.iface, cfg.configPath, cfg.interval, cfg.staleAfter)

	if err := m.loadPeers(); err != nil {
		// Not fatal: the config may appear later, and interface recovery
		// is still useful without any hostname peers.
		logger.Printf("WARNING: %v", err)
	}

	if cfg.once {
		if m.tick() {
			os.Exit(0)
		}
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sdNotify("READY=1")
	m.tick()
	ticker := time.NewTicker(cfg.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sdNotify("STOPPING=1")
			logger.Printf("shutting down")
			return
		case <-ticker.C:
			sdNotify("WATCHDOG=1")
			m.tick()
		}
	}
}

// tick runs one health check + repair pass. Returns true when everything
// monitored is healthy (used by -once).
func (m *Monitor) tick() bool {
	m.reloadPeersIfChanged()

	handshakes, err := m.latestHandshakes()
	if err != nil {
		if isMissingInterface(err) {
			m.recoverInterface()
		} else {
			m.logger.Printf("ERROR: reading handshakes on %s: %v", m.cfg.iface, err)
		}
		return false
	}

	healthy := true
	now := time.Now()
	for _, p := range m.peers {
		st := m.states[p.pubKey]
		if st == nil {
			st = &peerState{}
			m.states[p.pubKey] = st
		}

		hs, known := handshakes[p.pubKey]
		age := time.Duration(1<<62 - 1)
		if known && hs > 0 {
			age = now.Sub(time.Unix(hs, 0))
		}

		if age <= m.cfg.staleAfter {
			if st.stale {
				m.logger.Printf("peer %s recovered: handshake %s ago (stale for %s)",
					short(p.pubKey), age.Round(time.Second), now.Sub(st.staleSince).Round(time.Second))
			}
			st.stale = false
			st.staleLogTicks = 0
			continue
		}

		healthy = false
		if !st.stale {
			st.stale = true
			st.staleSince = now
			m.logger.Printf("peer %s stale: no handshake for %s (threshold %s), re-resolving %s",
				short(p.pubKey), fmtAge(age), m.cfg.staleAfter, p.host)
		}
		st.staleLogTicks++

		if !m.repairPeer(p, st) {
			continue
		}
	}

	m.heartbeat(handshakes, now)
	return healthy
}

// repairPeer re-resolves the peer's configured endpoint hostname and, if the
// kernel's current endpoint differs, applies the new one with `wg set`.
// Returns true if a repair action was applied.
func (m *Monitor) repairPeer(p Peer, st *peerState) bool {
	ip, src, err := m.resolve(p.host)
	if err != nil {
		// Log the first failure, then every 10th tick (~5 min at 30s), to
		// stay visible without flooding the journal during a long outage.
		if st.staleLogTicks == 1 || st.staleLogTicks%10 == 0 {
			m.logger.Printf("peer %s: cannot resolve %s (attempt %d): %v — keeping current endpoint",
				short(p.pubKey), p.host, st.staleLogTicks, err)
		}
		return false
	}

	want := net.JoinHostPort(ip, p.port)
	current, _ := m.currentEndpoint(p.pubKey)
	if current == want {
		if st.staleLogTicks == 1 || st.staleLogTicks%10 == 0 {
			m.logger.Printf("peer %s: still stale (%s); DNS (%s via %s) already matches endpoint %s — waiting for peer or DNS update",
				short(p.pubKey), fmtAge(time.Since(st.staleSince)), ip, src, current)
		}
		return false
	}

	if m.cfg.noop {
		m.logger.Printf("[NOOP] would run: wg set %s peer %s endpoint %s (currently %s, resolved via %s)",
			m.cfg.iface, short(p.pubKey), want, current, src)
		return false
	}

	out, err := runCmd(5*time.Second, "wg", "set", m.cfg.iface, "peer", p.pubKey, "endpoint", want)
	if err != nil {
		m.logger.Printf("ERROR: wg set endpoint %s for peer %s failed: %v (%s) — previous endpoint untouched",
			want, short(p.pubKey), err, out)
		return false
	}
	m.logger.Printf("peer %s: endpoint updated %s -> %s (resolved via %s)", short(p.pubKey), current, want, src)
	st.lastEndpoint = want
	return true
}

// recoverInterface handles the interface-is-gone case (e.g. a failed boot
// ordering or an operator wg-quick down). Restarting the wg-quick unit is
// safe here precisely because there is no tunnel left to lose, and it runs
// wg-quick outside our sandbox in its own proven unit environment.
func (m *Monitor) recoverInterface() {
	if !m.cfg.allowRecover {
		m.logger.Printf("CRITICAL: interface %s missing (recovery disabled)", m.cfg.iface)
		return
	}
	if since := time.Since(m.lastRecover); m.lastRecover != (time.Time{}) && since < 5*time.Minute {
		m.logger.Printf("CRITICAL: interface %s missing; next wg-quick restart attempt in %s",
			m.cfg.iface, (5*time.Minute - since).Round(time.Second))
		return
	}
	unit := "wg-quick@" + m.cfg.iface
	if m.cfg.noop {
		m.logger.Printf("[NOOP] interface %s missing — would run: systemctl restart %s", m.cfg.iface, unit)
		return
	}
	m.lastRecover = time.Now()
	m.logger.Printf("CRITICAL: interface %s missing — restarting %s", m.cfg.iface, unit)
	sdNotify("WATCHDOG=1")
	out, err := runCmd(60*time.Second, "systemctl", "restart", unit)
	sdNotify("WATCHDOG=1")
	if err != nil {
		m.logger.Printf("ERROR: systemctl restart %s failed: %v (%s) — will retry", unit, err, out)
		return
	}
	m.logger.Printf("interface %s recovered via %s", m.cfg.iface, unit)
}

func (m *Monitor) heartbeat(handshakes map[string]int64, now time.Time) {
	if now.Sub(m.lastHeartbeat) < time.Hour {
		return
	}
	m.lastHeartbeat = now
	parts := []string{}
	for _, p := range m.peers {
		if hs, ok := handshakes[p.pubKey]; ok && hs > 0 {
			parts = append(parts, fmt.Sprintf("%s handshake %s ago", short(p.pubKey), now.Sub(time.Unix(hs, 0)).Round(time.Second)))
		} else {
			parts = append(parts, fmt.Sprintf("%s never handshaken", short(p.pubKey)))
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "no hostname peers monitored")
	}
	m.logger.Printf("heartbeat: %s on %s: %s", version, m.cfg.iface, strings.Join(parts, "; "))
}

// --- WireGuard state ---

func (m *Monitor) latestHandshakes() (map[string]int64, error) {
	out, err := runCmd(5*time.Second, "wg", "show", m.cfg.iface, "latest-handshakes")
	if err != nil {
		return nil, fmt.Errorf("wg show %s latest-handshakes: %w (%s)", m.cfg.iface, err, out)
	}
	res := map[string]int64{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			if ts, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				res[f[0]] = ts
			}
		}
	}
	return res, nil
}

func (m *Monitor) currentEndpoint(pubKey string) (string, error) {
	out, err := runCmd(5*time.Second, "wg", "show", m.cfg.iface, "endpoints")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == pubKey {
			return f[1], nil
		}
	}
	return "(none)", nil
}

func isMissingInterface(err error) bool {
	s := err.Error()
	return strings.Contains(s, "No such device") || strings.Contains(s, "Unable to access interface")
}

// --- DNS ---

// resolve tries the system resolver first (respects /etc/hosts and local
// caching), then each fallback server directly — the local resolver chain
// may itself be a casualty of whatever broke the tunnel. IPv4 preferred.
func (m *Monitor) resolve(host string) (ip, src string, err error) {
	type attempt struct {
		name string
		r    *net.Resolver
	}
	attempts := []attempt{{"system", net.DefaultResolver}}
	for _, server := range m.cfg.resolvers {
		server := server
		attempts = append(attempts, attempt{server, &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, server)
			},
		}})
	}

	var errs []string
	for _, a := range attempts {
		ctx, cancel := context.WithTimeout(context.Background(), m.cfg.dnsTimeout)
		addrs, lerr := a.r.LookupIPAddr(ctx, host)
		cancel()
		if lerr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", a.name, lerr))
			continue
		}
		var v6 string
		for _, ad := range addrs {
			if ad.IP.To4() != nil {
				return ad.IP.String(), a.name, nil
			}
			if v6 == "" && ad.IP.To16() != nil {
				v6 = ad.IP.String()
			}
		}
		if v6 != "" {
			return v6, a.name, nil
		}
		errs = append(errs, fmt.Sprintf("%s: no addresses", a.name))
	}
	return "", "", fmt.Errorf("all resolvers failed: %s", strings.Join(errs, "; "))
}

// --- config parsing ---

func (m *Monitor) loadPeers() error {
	st, err := os.Stat(m.cfg.configPath)
	if err != nil {
		return fmt.Errorf("cannot stat %s: %w", m.cfg.configPath, err)
	}
	peers, err := parsePeers(m.cfg.configPath)
	if err != nil {
		return err
	}
	m.peers = peers
	m.confMtime = st.ModTime()
	if len(peers) == 0 {
		m.logger.Printf("WARNING: no peers with hostname endpoints in %s; only interface recovery is active", m.cfg.configPath)
	}
	for _, p := range peers {
		m.logger.Printf("monitoring peer %s endpoint %s:%s", short(p.pubKey), p.host, p.port)
	}
	return nil
}

func (m *Monitor) reloadPeersIfChanged() {
	st, err := os.Stat(m.cfg.configPath)
	if err != nil || st.ModTime().Equal(m.confMtime) {
		return
	}
	if err := m.loadPeers(); err != nil {
		// Keep the previous peer set: a half-written config must not stop
		// monitoring of the currently known peers.
		m.logger.Printf("WARNING: config changed but reload failed, keeping previous peers: %v", err)
		m.confMtime = st.ModTime()
	} else {
		m.logger.Printf("config %s reloaded", m.cfg.configPath)
	}
}

// parsePeers extracts (PublicKey, Endpoint) pairs from a wg-quick config.
// Peers whose Endpoint is an IP literal have nothing to re-resolve and are
// skipped. Values may contain '=' (base64 keys), so split on the first '='.
func parsePeers(path string) ([]Peer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	var peers []Peer
	var inPeer bool
	var pubKey, endpoint string
	flush := func() {
		if pubKey == "" || endpoint == "" {
			pubKey, endpoint = "", ""
			return
		}
		host, port, err := net.SplitHostPort(endpoint)
		if err == nil && net.ParseIP(host) == nil {
			peers = append(peers, Peer{pubKey: pubKey, host: host, port: port})
		}
		pubKey, endpoint = "", ""
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			inPeer = strings.EqualFold(line, "[Peer]")
			continue
		}
		if !inPeer {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch {
		case strings.EqualFold(key, "PublicKey"):
			pubKey = val
		case strings.EqualFold(key, "Endpoint"):
			endpoint = val
		}
	}
	flush()
	return peers, nil
}

// --- helpers ---

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func short(pubKey string) string {
	if len(pubKey) > 8 {
		return pubKey[:8] + "…"
	}
	return pubKey
}

func fmtAge(age time.Duration) string {
	if age > 100*365*24*time.Hour {
		return "ever (no handshake recorded)"
	}
	return age.Round(time.Second).String()
}

// sdNotify sends a state message to the systemd notify socket (Type=notify
// readiness and WatchdogSec keepalives). No-op outside systemd.
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if sock[0] == '@' {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(state))
}
