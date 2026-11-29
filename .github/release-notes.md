## hy2tui v0.3.0 — Xray engine, like v2rayNG

**Why:** on the same Wi-Fi with the same key, v2rayNG keeps working while hy2tui's port got throttled after 5–10 minutes. Since 2.0.13, v2rayNG runs Hysteria2 through **Xray-core**, and Xray's QUIC **imitates Chrome's** (`ChromeParrot`), sends no keepalives and uses stock window sizes. The official hysteria core looks different on the wire. hy2tui now uses Xray the same way.

- **Xray engine (default).** The hy2 link becomes exactly the outbound v2rayNG builds (protocol `hysteria`, TLS with ALPN h3, `hysteriaSettings` v2, `finalmask` with salamander / udphop / brutal only when the link or profile asks for them). Xray's own TUN; hy2tui adds the routes (table 2026, rules 8900/8910: server and LAN stay outside). DNS, notToVPN, the browser proxy, the health check and the Connections tab work as before.
- **Links with `insecure=1`:** current Xray has no "skip verification", so, like v2rayNG's "get certificate fingerprint", hy2tui reads the server's certificate over QUIC at connect time and pins it (`pinnedPeerCertSha256`).
- **Never worse than before:** Xray is downloaded on first use (GitHub, SHA-256 checked against the release's `.dgst`); until then, and whenever Xray can't start, can't read the certificate, or passes no traffic within 20 s, hy2tui uses the hysteria core and retries Xray 30 min later. The health check (`L`) shows the engine and why.
- **Background core updates:** while connected, every 6 hours, hy2tui checks for new hysteria and Xray releases, downloads them quietly, checks SHA-256 and swaps the file. The new core is used from the next connect, so calls aren't cut. `hy2tui update` does it on demand. Turn off with `auto_update_core = false`.
- Switch engines with `engine = "hysteria"` / `"xray"` in `~/.config/hy2tui/config.toml`.
- Includes 0.2.7: recovers by itself when the ISP blocks or throttles the key's port.
