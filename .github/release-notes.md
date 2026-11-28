**hy2tui 0.2.0** — a fast terminal Hysteria2 VPN for Linux.

### Download
- `hy2tui-linux-x86_64` — one file, the hysteria core is built in.

```bash
chmod +x hy2tui-linux-x86_64 && sudo install -m755 hy2tui-linux-x86_64 /usr/local/bin/hy2tui
hy2tui
```

### New
- **Own key, automatically:** the first start gets this computer's key from the SocioCyberneering server; a key that doesn't connect within 10 s is renewed by itself. `R` renews by hand.
- **Faster web, no endless Cloudflare checks:** HTTP/3 (QUIC) goes over TCP through the tunnel; Discord voice/streams and calls keep UDP.
- **notToVPN white list** (`n`): add/remove sites and zones, works at once — in TUN mode and through the browser proxy, with your router's DNS. `b` on a connection sends that site there.
- **Firefox uses hy2tui's DNS** (DNS-over-HTTPS canary), so nothing goes around the tunnel's DNS.
- **Speed test** (`s`), **health check** (`L`), **traffic per day** (`u`), connection grade A+…F, desktop notifications.
- Exit IP looked up once per connection; UDP check per connection.

Check the file: `sha256sum -c hy2tui-linux-x86_64.sha256`
