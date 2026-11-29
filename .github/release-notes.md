## hy2tui v0.2.7 — no more "works 5–10 minutes, then dead until a new key"

The ISP blocks or throttles the key's port after a few minutes of heavy use. hy2tui is supposed to notice and switch to a fresh key (new port) by itself, but since 0.2.2 it often didn't:

- **Fixed: a dead tunnel is noticed even while apps keep sending.** The old check wanted *upload* to be near zero too — but a Discord call or a retrying browser keeps uploading into a dead tunnel, so hy2tui waited forever. Now it judges by what comes back (download).
- **New: a crawling link is noticed too.** When apps want data but little comes in, hy2tui runs a short download test (256 KB, Cloudflare/Hetzner). Two slow results in a row → fresh key right away.
- **A port that fails again right after a reconnect gets a fresh key** instead of endless reconnects; the log says how long the old port lasted.
- The latency check asks a second target (DNS to Google/Quad9) before blaming the tunnel, so one sick site can't cause key churn.

Tested in an isolated lab (Hysteria2 servers, a fake key API, an "ISP" that blocks or throttles the port mid-session with a call running):

| fault | v0.2.6 | v0.2.7 |
|---|---|---|
| port blocked | dead, never recovers | back in ~22 s, new key |
| port throttled to 20 KB/s | dead/crawling, never recovers | back in ~20 s, new key |
| healthy link, heavy use + call / idle user | — | no false alarms |
