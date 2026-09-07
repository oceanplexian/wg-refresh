# wg-refresh

Keeps a WireGuard tunnel healthy when the peer lives behind a dynamic IP
(DDNS endpoint). Built for hosts whose *only* management path is the tunnel
itself, so every action is designed to be non-destructive.

## How it works

A single Go daemon (stdlib only) ticks every 30s:

- Reads `wg show <iface> latest-handshakes`. A peer whose handshake is older
  than the stale threshold (default 150s; with `PersistentKeepalive=25` a
  healthy link handshakes at least every ~2 min) is considered down.
- For stale peers it re-resolves the `Endpoint` hostname from the wg config
  (system resolver first, then 8.8.8.8 / 1.1.1.1 / 9.9.9.9 directly) and
  applies the result live with `wg set <iface> peer <key> endpoint ip:port`.
  This is atomic: on any failure the previous endpoint stays in place.
  It keeps retrying every tick until the handshake is fresh again, which
  rides out slow DDNS propagation.
- If the interface is missing entirely it runs
  `systemctl restart wg-quick@<iface>` (rate-limited), so wg-quick executes
  in its own clean unit context. There is no tunnel to lose at that point.
- `wg-quick down` is never called. A healthy tunnel is never touched.

Level-triggered on observed tunnel health — not edge-triggered on DNS
changes — so a missed repair is simply retried, never lost.

The daemon runs under systemd with `Type=notify` + `WatchdogSec=120`
(a hung daemon is killed and restarted) and `Restart=always` with
`StartLimitIntervalSec=0` (systemd never gives up on it).

## Second layer: wg-watchdog

`wg-watchdog.sh` (cron, every 2 min) is an independent shell implementation
that only acts when the daemon has already failed: re-resolve + `wg set` at
10 min stale, full `wg-quick@` restart at 30 min or when the interface is
missing. Different code path on purpose — one bug cannot take out both.

## Build and install

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o wg-refresh-linux-amd64
    sudo ./install.sh

`install.sh` keeps the previous binary and unit as `*.prev` in
`/opt/wg-refresh` and prints the rollback one-liner.

## Testing

- `-noop` (default true) logs every action without executing it.
- `-once` runs a single check and exits 0/1 — usable from scripts.
- End-to-end drill without touching the real tunnel: create a loopback
  WireGuard pair on the host, point the initiator's config Endpoint at a
  hostname in /etc/hosts, break its endpoint with `wg set ... endpoint
  127.0.0.1:<wrong port>`, and run the daemon against the drill interface —
  it must detect staleness and repair the endpoint from DNS + config port.
