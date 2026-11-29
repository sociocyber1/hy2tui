## hy2tui v0.2.6

- **`hy2tui plain` is now a fair test.** The bare core doesn't hide IPv6 the way hy2tui does, so on a server without IPv6 apps (Discord) tried IPv6 into a dead end and didn't open at all. Plain mode now switches IPv6 off for the test and back on afterwards.
- Includes 0.2.5: the HTTP/3 → TCP switch on shared Google/Cloudflare IPs works again as in 0.2.2.
