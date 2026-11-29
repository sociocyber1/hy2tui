## hy2tui v0.3.1 — Xray actually downloads; engine switch; download progress

- **Fixed: Xray never downloaded.** The download started at the same moment the tunnel came up, so the connection to GitHub broke halfway. It was a single stream with a 5-minute limit, and after a failure it was never retried while connected. Now:
  - Xray is fetched **at startup**, before the tunnel, with hy2tui's **parallel resumable downloader** (8 async streams; a stalled stream resumes on a new connection, nothing is lost).
  - The latest version is read from the `releases/latest/download/<file>` redirect, which works even where GitHub's "latest release" page is refused.
  - A failed download is retried every minute, connected or not.
  - Checked against the real Xray release: 8 streams, SHA-256 matches the `.dgst` file, unzipped.
- **New: engine popup (`e`).** `1` Xray (like v2rayNG) / `2` hysteria, or `←→` to switch (reconnects if connected). `u` downloads or updates the cores now, `v` switches the download route.
- **Download route: VPN / noVPN.** VPN = through the tunnel when connected; noVPN = straight over Wi-Fi/Ethernet (bound to the interface), around the tunnel. CLI: `hy2tui update direct`.
- **Animated progress bars** for every core download: gradient fill with a running light, a pulsing head, a bouncing bar while GitHub is asked, plus speed, stream count, route and ETA. Shown at the bottom of any screen while downloading, and in the engine popup.
