## hy2tui v0.2.5 — speed is back

- **Fixed the slowdown from 0.2.3.** The Discord fix also removed the HTTP/3 → TCP switch from every IP that a call service resolved to. Those IPs are shared with huge numbers of websites (Google/YouTube via `stun.l.google.com` and `meet.google.com`, Cloudflare via `discord.com`), so browsers went back to QUIC inside the tunnel, which is slow. The switch now works as it did in 0.2.2; call-service IPs only keep their protection from notToVPN (they never go direct).
- Includes `sudo hy2tui plain` (A/B test for calls) and the "Discord route" check in `L`.
