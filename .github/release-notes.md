## hy2tui v0.3.4 — no more reconnect loops; Xray config exactly like v2rayNG

**Reconnects (fixed):** a working session is touched **only** when download has been 0 KB/s for 10 seconds in a row **and** the ping check fails (or ping > 3 s). Removed: the "crawling" rule (ping average), the background download-speed test, and the instant restart when the Xray core exits. If Xray exits during a session it is started again once after 3 s; a second exit within 2 minutes switches to the hysteria core for 30 minutes, so it never loops. Before the tunnel is up, the old rules stay (server unreachable, TUN missing, network changed). `L` shows every automatic reconnect and why.

**Xray engine = v2rayNG, field by field** (from v2rayNG's `v2ray_config_with_tun.json` and `CoreConfigManager`):
- sniffing `http`, `tls`, `quic` on every inbound (routeOnly off): connections go to the server **by name** and the server resolves them, as on the phone;
- user level 8 with v2rayNG's policy (`handshake 4`, `connIdle 300`, `uplinkOnly 1`, `downlinkOnly 1`);
- outbounds `proxy` / `direct` (freedom, UseIP) / `block`, routing `AsIs`;
- the hy2 outbound as before (same as v2rayNG's `CoreOutboundBuilder`).
