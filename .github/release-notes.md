## hy2tui v0.2.3 — Discord voice

- **Discord no longer leaks out of the tunnel through shared IPs.** Cloudflare puts thousands of sites on one IP. When a `.ru` site from notToVPN shared an IP with `discord.com` / `gateway.discord.gg`, that IP was routed directly → the ISP blocked it → Discord's gateway dropped and voice reconnected over and over, while video streams kept playing. Now the addresses of call services (Discord, Telegram, WhatsApp, Zoom…) always stay in the tunnel, and the QUIC→TCP switch never touches them.
- **New "Discord route" check** in the health window (`L`, `v` to repeat): shows whether every Discord address goes through the tunnel and how fast the gateway answers.
- Includes 0.2.2: the watchdog no longer restarts a busy tunnel, bigger QUIC windows, keepalive 5 s, voice quality test (loss / jitter).
