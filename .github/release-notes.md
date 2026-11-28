**hy2tui 0.2.1**

### Fixed
- **Typing in fields:** Backspace (also when the terminal sends Ctrl+H/DEL), holding it down, Ctrl+W (word), Ctrl+U (all), paste — in every input.
- **Discord voice, Go Live, streams, calls:** HTTP/3 → TCP now applies only to web sites; voice servers keep UDP. A STUN check after connecting shows in `L` whether the server passes UDP at all (if not, Discord shows "RTC connecting / No route" — a server setting). `q` in `L` toggles HTTP/3 → TCP live.
- **Speed test:** live speedometer, several test servers (Cloudflare, Hetzner, OVH, Tele2), clear errors.

### New
- **`+` anywhere:** add a site to the white list at once (paste a full link — it becomes the domain).
- **Traffic graphs** (`u`): last 24 hours, 30 days, 12 months — animated bars, local time.

### Download
`hy2tui-linux-x86_64` — `chmod +x hy2tui-linux-x86_64 && sudo install -m755 hy2tui-linux-x86_64 /usr/local/bin/hy2tui`
