//! Extras: speed test, daily traffic history, health check.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- speed test

/// Download speed through the VPN (Cloudflare's speed endpoint), max ~8 s.
/// `via`: the core's SOCKS5 port in proxy-only mode.
pub fn speed_test(via: Option<std::net::SocketAddr>) -> Result<f64, String> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let mut b = reqwest::Client::builder().timeout(Duration::from_secs(20)).connect_timeout(Duration::from_secs(8));
        if let Some(p) = via {
            b = b.proxy(reqwest::Proxy::all(format!("socks5h://{p}")).map_err(|e| e.to_string())?);
        } else {
            b = b.no_proxy();
        }
        let c = b.build().map_err(|e| e.to_string())?;
        let mut r = c
            .get("https://speed.cloudflare.com/__down?bytes=100000000")
            .send()
            .await
            .map_err(|e| format!("{e}"))?;
        let t0 = Instant::now();
        let mut n = 0u64;
        while let Some(chunk) = r.chunk().await.map_err(|e| format!("{e}"))? {
            n += chunk.len() as u64;
            if t0.elapsed() > Duration::from_secs(8) {
                break;
            }
        }
        let s = t0.elapsed().as_secs_f64().max(0.2);
        if n < 10_000 {
            return Err("almost nothing came through".into());
        }
        Ok(n as f64 * 8.0 / s / 1e6)
    })
}

// ---------------------------------------------------------------- usage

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

pub fn today() -> String {
    day(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// Traffic per day (down, up bytes), kept in usage.tsv.
#[derive(Default)]
pub struct Usage {
    pub days: BTreeMap<String, (u64, u64)>,
    file: Option<PathBuf>,
}

impl Usage {
    pub fn load(file: PathBuf) -> Self {
        let mut days = BTreeMap::new();
        for l in std::fs::read_to_string(&file).unwrap_or_default().lines() {
            let f: Vec<&str> = l.split('\t').collect();
            if let [d, a, b] = f[..] {
                if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                    days.insert(d.to_string(), (a, b));
                }
            }
        }
        Usage { days, file: Some(file) }
    }

    pub fn add(&mut self, down: u64, up: u64) {
        let e = self.days.entry(today()).or_default();
        e.0 += down;
        e.1 += up;
    }

    pub fn save(&mut self) {
        while self.days.len() > 400 {
            let k = self.days.keys().next().cloned().unwrap();
            self.days.remove(&k);
        }
        let Some(f) = &self.file else { return };
        let text: String = self.days.iter().map(|(d, (a, b))| format!("{d}\t{a}\t{b}\n")).collect();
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

    /// Last `n` days, oldest first (days without traffic included).
    pub fn last(&self, n: usize) -> Vec<(String, u64, u64)> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        (0..n)
            .rev()
            .map(|i| {
                let d = day(now.saturating_sub(i as u64 * 86_400));
                let (a, b) = self.days.get(&d).copied().unwrap_or_default();
                (d, a, b)
            })
            .collect()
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
