## hy2tui v0.2.4 — A/B test for calls

- **`sudo hy2tui plain`** — runs the bare hysteria core in TUN mode with the same key, without anything of hy2tui around it (no DNS forwarder, no QUIC/notToVPN rules, no watchdog; DNS 1.1.1.1 through the tunnel). Ctrl+C stops it and restores DNS. If a Discord call works in `plain` but not in the normal mode, the problem is in hy2tui; if it fails in both, it is the server or the ISP.
- Includes 0.2.3: call-service IPs (Discord, Telegram…) never leave the tunnel through shared Cloudflare IPs; "Discord route" check in health (`L`).
