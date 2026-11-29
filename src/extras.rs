//! Extras: speed test, daily traffic history, health check.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- speed test

/// Live numbers of a running speed test.
#[derive(Default)]
pub struct SpeedProgress {
    pub bytes: std::sync::atomic::AtomicU64,
    /// milliseconds since the download started (0 = still connecting)
    pub ms: std::sync::atomic::AtomicU64,
    pub source: std::sync::Mutex<String>,
}

const SOURCES: &[(&str, &str)] = &[
    #[cfg(test)]
    ("GitHub (test)", "https://github.com/apernet/hysteria/releases/download/app%2Fv2.6.1/hysteria-linux-amd64"),
    ("Cloudflare", "https://speed.cloudflare.com/__down?bytes=50000000"),
    ("Hetzner", "https://nbg1-speed.hetzner.com/100MB.bin"),
    ("OVH", "https://proof.ovh.net/files/100Mb.dat"),
    ("Tele2", "http://speedtest.tele2.net/100MB.zip"),
];

/// Download speed through the VPN, ~8 s, trying several servers.
/// `via`: our proxy port in proxy-only mode.
pub fn speed_test(via: Option<std::net::SocketAddr>, p: std::sync::Arc<SpeedProgress>) -> Result<f64, String> {
    use std::sync::atomic::Ordering::Relaxed;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let mut b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .read_timeout(Duration::from_secs(8))
            .user_agent("Mozilla/5.0 (X11; Linux x86_64) hy2tui-speedtest");
        if let Some(v) = via {
            b = b.proxy(reqwest::Proxy::all(format!("socks5h://{v}")).map_err(|e| e.to_string())?);
        }
        let c = b.build().map_err(|e| e.to_string())?;
        let mut errors = vec![];
        for (name, url) in SOURCES {
            *p.source.lock().unwrap() = name.to_string();
            p.bytes.store(0, Relaxed);
            p.ms.store(0, Relaxed);
            let mut r = match c.get(*url).send().await.and_then(|r| r.error_for_status()) {
                Ok(r) => r,
                Err(e) => {
                    let e = e.without_url();
                    let mut msg = e.to_string();
                    let mut src = std::error::Error::source(&e);
                    while let Some(x) = src {
                        msg = format!("{msg}: {x}");
                        src = x.source();
                    }
                    errors.push(format!("{name}: {msg}"));
                    continue;
                }
            };
            let t0 = Instant::now();
            let mut n = 0u64;
            loop {
                match tokio::time::timeout(Duration::from_secs(9), r.chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        n += chunk.len() as u64;
                        p.bytes.store(n, Relaxed);
                        p.ms.store(t0.elapsed().as_millis() as u64, Relaxed);
                        if t0.elapsed() > Duration::from_secs(8) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let secs = t0.elapsed().as_secs_f64().max(0.2);
            if n >= 200_000 {
                return Ok(n as f64 * 8.0 / secs / 1e6);
            }
            errors.push(format!("{name}: only {} KB in {secs:.0}s", n / 1000));
        }
        Err(errors.join("; "))
    })
}

/// Is the tunnel really delivering? Downloads up to 256 KB (max ~8 s) and
/// returns bytes/s, or None if nothing could be fetched. Run only when the
/// link looks slow while apps want data, so it costs almost nothing.
pub fn quick_throughput() -> Option<f64> {
    let urls: Vec<String> = match std::env::var("HY2TUI_PROBE_URL") {
        Ok(u) if !u.is_empty() => vec![u],
        _ => vec![
            "https://speed.cloudflare.com/__down?bytes=262144".into(),
            "https://nbg1-speed.hetzner.com/100MB.bin".into(),
        ],
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    rt.block_on(async {
        let c = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(6))
            .user_agent("Mozilla/5.0 (X11; Linux x86_64) hy2tui")
            .build()
            .ok()?;
        // a slow answer from one site is not proof: try the next before
        // calling the link slow
        let mut best: Option<f64> = None;
        for u in urls {
            let t0 = Instant::now();
            let Ok(Ok(mut r)) = tokio::time::timeout(Duration::from_secs(6), c.get(&u).send()).await else { continue };
            if !r.status().is_success() {
                continue;
            }
            let mut n = 0u64;
            while n < 262_144 && t0.elapsed() < Duration::from_secs(8) {
                match tokio::time::timeout(Duration::from_secs(8).saturating_sub(t0.elapsed()), r.chunk()).await {
                    Ok(Ok(Some(ch))) => n += ch.len() as u64,
                    _ => break,
                }
            }
            if n > 0 {
                let bps = n as f64 / t0.elapsed().as_secs_f64().max(0.05);
                best = Some(best.map_or(bps, |b: f64| b.max(bps)));
                if bps >= 48.0 * 1024.0 {
                    break; // fast enough: the tunnel is fine
                }
            }
        }
        best
    })
}

// ---------------------------------------------------------------- usage

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// "YYYY-MM-DD" (UTC) for a unix time.
pub fn day(secs: u64) -> String {
    // Howard Hinnant's civil-from-days
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", y + (m <= 2) as i64, m, d)
}

/// Local time zone offset in seconds (the computer's clock, e.g. +7 h).
fn tz_offset(secs: u64) -> i64 {
    let t = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    tm.tm_gmtoff as i64
}

/// Local "YYYY-MM-DD" and hour for a unix time.
pub fn local(secs: u64) -> (String, u32) {
    let l = (secs as i64 + tz_offset(secs)).max(0) as u64;
    (day(l), ((l % 86_400) / 3600) as u32)
}

pub fn today() -> String {
    local(now_secs()).0
}

/// Traffic per day and per hour (down, up bytes), kept in usage.tsv.
#[derive(Default)]
pub struct Usage {
    pub days: BTreeMap<String, (u64, u64)>,
    /// "YYYY-MM-DD HH" → bytes, last 3 days
    pub hours: BTreeMap<String, (u64, u64)>,
    file: Option<PathBuf>,
}

impl Usage {
    pub fn load(file: PathBuf) -> Self {
        let mut u = Usage { file: Some(file.clone()), ..Default::default() };
        for l in std::fs::read_to_string(&file).unwrap_or_default().lines() {
            let f: Vec<&str> = l.split('\t').collect();
            if let [d, a, b] = f[..] {
                if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                    if d.len() > 10 { u.hours.insert(d.to_string(), (a, b)); } else { u.days.insert(d.to_string(), (a, b)); }
                }
            }
        }
        u
    }

    pub fn add(&mut self, down: u64, up: u64) {
        let (d, h) = local(now_secs());
        let e = self.days.entry(d.clone()).or_default();
        e.0 += down;
        e.1 += up;
        let e = self.hours.entry(format!("{d} {h:02}")).or_default();
        e.0 += down;
        e.1 += up;
    }

    pub fn save(&mut self) {
        while self.days.len() > 800 {
            let k = self.days.keys().next().cloned().unwrap();
            self.days.remove(&k);
        }
        while self.hours.len() > 72 {
            let k = self.hours.keys().next().cloned().unwrap();
            self.hours.remove(&k);
        }
        let Some(f) = &self.file else { return };
        let text: String = self.days.iter().chain(self.hours.iter()).map(|(d, (a, b))| format!("{d}\t{a}\t{b}\n")).collect();
        if let Some(dir) = f.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(f, text);
    }

    pub fn today(&self) -> (u64, u64) {
        self.days.get(&today()).copied().unwrap_or_default()
    }

    /// Sum over the days starting with `prefix` ("2026-11" = this month).
    pub fn sum(&self, prefix: &str) -> (u64, u64) {
        self.days.iter().filter(|(d, _)| d.starts_with(prefix)).fold((0, 0), |a, (_, v)| (a.0 + v.0, a.1 + v.1))
    }

    /// Last `n` days, oldest first: (label, down, up).
    pub fn last(&self, n: usize) -> Vec<(String, u64, u64)> {
        let now = now_secs();
        (0..n)
            .rev()
            .map(|i| {
                let d = local(now.saturating_sub(i as u64 * 86_400)).0;
                let (a, b) = self.days.get(&d).copied().unwrap_or_default();
                (d, a, b)
            })
            .collect()
    }

    /// The last 24 hours, oldest first: ("HH", down, up).
    pub fn last_hours(&self) -> Vec<(String, u64, u64)> {
        let now = now_secs();
        (0..24)
            .rev()
            .map(|i| {
                let (d, h) = local(now.saturating_sub(i * 3600));
                let (a, b) = self.hours.get(&format!("{d} {h:02}")).copied().unwrap_or_default();
                (format!("{h:02}"), a, b)
            })
            .collect()
    }

    /// The last 12 months, oldest first: ("YYYY-MM", down, up).
    pub fn last_months(&self) -> Vec<(String, u64, u64)> {
        let t = today();
        let (mut y, mut m): (i32, i32) = (t[..4].parse().unwrap_or(2026), t[5..7].parse().unwrap_or(1));
        let mut v = vec![];
        for _ in 0..12 {
            let key = format!("{y:04}-{m:02}");
            let (a, b) = self.sum(&key);
            v.push((key, a, b));
            m -= 1;
            if m == 0 {
                m = 12;
                y -= 1;
            }
        }
        v.reverse();
        v
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::day(0), "1970-01-01");
        assert_eq!(super::day(1_795_852_800), "2026-11-28");
        assert_eq!(super::day(951_782_400), "2000-02-29");
    }
}

#[cfg(test)]
mod net_tests {
    #[test]
    #[ignore]
    fn real_speed_test() {
        let p = std::sync::Arc::new(super::SpeedProgress::default());
        let r = super::speed_test(None, p.clone());
        println!("speed: {r:?} via {}", p.source.lock().unwrap());
        assert!(r.is_ok());
    }
}
