## hy2tui v0.3.2 — Xray built in

- **Xray is now inside hy2tui**, like the hysteria core already was: the official XTLS/Xray-core **26.11.9** build (x86-64; ARM64 for ARM builds), xz-compressed into the binary and checked against the release's SHA-256 (`.dgst`) when it was packed.
- On start, hy2tui unpacks it to `~/.local/share/hy2tui/bin/xray` (about a second, SHA-256 checked again), so **the very first connect already uses the Xray engine**: no download, works where GitHub is blocked or slow.
- A copy older than the built-in one is replaced. Newer Xray releases still arrive by the background updater (or `u` in the `e` window), so you're never stuck on the built-in version.
- The `e` window shows the built-in version.
- For maintainers: `vendor/update-xray.sh` refreshes the built-in Xray (downloads both builds, checks them against `.dgst`, xz-compresses them).
- Includes 0.3.1: the engine window (`e`), VPN/noVPN downloads, animated progress bars, and the fix for Xray never downloading.
