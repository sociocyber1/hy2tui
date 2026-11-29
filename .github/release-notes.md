## hy2tui v0.3.3 — Discord calls: find and remove what differs from the phone

The phone (v2rayNG) holds Discord voice on the same server, so these are the PC-side differences, each now switchable or fixed:

- **Auto-repair never touches a running call.** During a call little is downloaded, which is exactly when 0.2.7's "is the link crawling?" download test ran — a slow result could switch the key and reconnect, cutting the call, and Discord then reconnects. Now a call (a steady stream of packets both ways) pauses the crawl test and crawl repairs.
- **Health check (`L`) shows auto-reconnects:** how many this run, when and why the last one happened, and "call in progress — auto-repair paused" during a call. If Discord reconnects at the same moment as hy2tui, you'll see it here.
- **`[f]` in `L`: hy2tui's DNS on/off.** Off = apps ask 1.1.1.1 directly through the tunnel, like the phone (IPv6 is switched off meanwhile, so nothing tries a dead IPv6 path). Reconnects; saved as `dns_forwarder`.
- **`sudo hy2tui plain xray`:** exactly the phone's setup on the PC (Xray with the v2rayNG config, built-in Xray, plain DNS, IPv6 off) and none of hy2tui's extras (no DNS forwarder, QUIC rules, watchdog or probes). If voice works there but not in normal mode, the cause is one of hy2tui's extras. Ctrl+C restores everything.
