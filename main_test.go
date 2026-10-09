package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMissingInterfaceRecovery(t *testing.T) {
	m, dir := fakeMonitor(t, "missing")
	if m.tick() {
		t.Fatal("missing tunnel reported healthy")
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if !strings.Contains(string(calls), "restart wg-quick@wgtest") {
		t.Fatalf("no recovery: %s", calls)
	}
	if !m.tick() {
		t.Fatal("restored tunnel not healthy on next check")
	}
	// Losing the interface after a successful check must also recover,
	// even when DNS has not changed.
	m.lastRecover = time.Now().Add(-6 * time.Minute)
	if err := os.WriteFile(filepath.Join(dir, "state"), []byte("missing"), 0600); err != nil {
		t.Fatal(err)
	}
	m.tick()
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Count(string(calls), "restart wg-quick@wgtest") != 2 {
		t.Fatalf("loss after startup not recovered: %s", calls)
	}
}

func TestStalePeerRepairNeverRestartsTunnel(t *testing.T) {
	m, dir := fakeMonitor(t, "stale")
	if m.tick() {
		t.Fatal("unconfirmed repair reported healthy")
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if !strings.Contains(string(calls), "set wgtest peer peer endpoint 127.0.0.1:33891") {
		t.Fatalf("no endpoint repair: %s", calls)
	}
	if strings.Contains(string(calls), "restart") {
		t.Fatalf("endpoint repair restarted tunnel: %s", calls)
	}
}

func TestHealthyTunnelUntouched(t *testing.T) {
	m, dir := fakeMonitor(t, "healthy")
	if !m.tick() {
		t.Fatal("healthy tunnel reported unhealthy")
	}
	if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
		t.Fatal("healthy tunnel mutated")
	}
}

func TestNoopMissingInterface(t *testing.T) {
	m, dir := fakeMonitor(t, "missing")
	m.cfg.noop = true
	m.tick()
	if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
		t.Fatal("noop mutated interface")
	}
}

func fakeMonitor(t *testing.T, state string) (*Monitor, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("FAKE_WG_DIR", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	files := map[string]string{
		"state": state,
		"wg": `#!/bin/sh
state=$(cat "$FAKE_WG_DIR/state")
if [ "$state" = missing ]; then echo 'Unable to access interface: No such device' >&2; exit 1; fi
case "$*" in
  'show wgtest latest-handshakes')
    if [ "$state" = healthy ]; then printf 'peer\t%s\n' "$(date +%s)"; else printf 'peer\t0\n'; fi ;;
  'show wgtest endpoints') printf 'peer\t192.0.2.1:33891\n' ;;
  'set wgtest peer peer endpoint 127.0.0.1:33891') echo "$*" >> "$FAKE_WG_DIR/calls" ;;
  *) exit 2 ;;
esac
`,
		"systemctl": "#!/bin/sh\necho \"$*\" >> \"$FAKE_WG_DIR/calls\"\necho healthy > \"$FAKE_WG_DIR/state\"\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return &Monitor{cfg: Config{iface: "wgtest", configPath: filepath.Join(dir, "absent.conf"), staleAfter: 150 * time.Second, dnsTimeout: time.Second, allowRecover: true}, logger: log.New(io.Discard, "", 0), peers: []Peer{{pubKey: "peer", host: "localhost", port: "33891"}}, states: map[string]*peerState{}}, dir
}
