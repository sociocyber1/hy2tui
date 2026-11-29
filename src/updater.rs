//! Keeps the cores fresh in the background (while connected, through the
//! tunnel): hysteria from apernet/hysteria, Xray from XTLS/Xray-core.
//! Quiet (no terminal output — the TUI is on screen), SHA-256 checked,
//! swapped atomically; a running core keeps its old file until reconnect.

use crate::download::{self, Opts, Progress};
use crate::store::Paths;
use anyhow::{bail, Context, Result};
use std::sync::Arc;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

/// How to reach GitHub: `via_vpn` = normal routing (through the tunnel when
/// connected); otherwise bound to the Wi-Fi/Ethernet interface, around it.
#[derive(Clone, Default)]
pub struct Dl {
    pub via_vpn: bool,
    pub progress: Option<Arc<Progress>>,
}

impl Dl {
    fn opts(&self) -> Opts {
        let iface = if self.via_vpn {
            None
        } else {
            crate::net::default_route().and_then(|r| r.split_whitespace().next().map(str::to_string))
        };
        Opts { jobs: 8, proxy: None, quiet: true, progress: self.progress.clone(), iface }
    }
}

/// The release tag behind ".../releases/latest/download/<asset>" (this
/// redirect works even where the "latest release" page is refused).
async fn latest_tag(repo: &str, asset: &str, o: &Opts) -> Result<String> {
    let c = download::client(o, false)?;
    let r = download::resolve(&c, &format!("https://github.com/{repo}/releases/latest/download/{asset}")).await?;
    r.hops
        .iter()
        .find_map(|h| {
            let rest = h.split("/releases/download/").nth(1)?;
            let t = rest.strip_suffix(&format!("/{asset}"))?;
            (t != "latest").then(|| percent_encoding::percent_decode_str(t).decode_utf8_lossy().into_owned())
        })
        .context("GitHub did not say which release is the latest")
}

async fn text(url: &str, o: &Opts) -> Result<String> {
    let c = download::client(o, true)?;
    let mut last = None;
    for i in 1..=4u64 {
        match download::fetch_text(&c, url).await {
            Ok(t) => return Ok(t),
            Err(e) => {
                last = Some(e);
                tokio::time::sleep(Duration::from_secs(2 * i)).await;
            }
        }
    }
    Err(last.unwrap())
}

fn sha256_file(p: &Path) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read(p)?)))
}

/// Make executable and rename over `dest` (atomic: a running core keeps its file).
fn install(tmp: &Path, dest: &Path, paths: &Paths) -> Result<()> {
    fs::set_permissions(tmp, fs::Permissions::from_mode(0o755))?;
    fs::rename(tmp, dest)?;
    paths.give_back(dest);
    Ok(())
}

// ---------------------------------------------------------------- hysteria

/// Update bin/hysteria (only the copy hy2tui manages). Some(version) if updated.
pub fn update_hysteria(paths: &Paths, dl: &Dl) -> Result<Option<String>> {
    let dest = paths.data_dir.join("bin/hysteria");
    let have = if dest.is_file() { crate::core::core_version(&dest) } else { String::new() };
    let o = dl.opts();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async {
        let asset = crate::core::asset_name()?;
        let tag = latest_tag("apernet/hysteria", &asset, &o).await?;
        let version = tag.rsplit('/').next().unwrap_or(&tag).to_string();
        if version == have {
            return Ok(None);
        }
        let base = format!("https://github.com/apernet/hysteria/releases/download/{}", tag.replace('/', "%2F"));
        let bin_dir = paths.data_dir.join("bin");
        paths.mkdir(&bin_dir, 0o755)?;
        let tmp = bin_dir.join("hysteria.update");
        download::download(&format!("{base}/{asset}"), &tmp, &format!("{tag}/{asset}"), &o, &|p| paths.give_back(p)).await?;
        let hashes = text(&format!("{base}/hashes.txt"), &o).await?;
        let want = hashes
            .lines()
            .find_map(|l| {
                let mut it = l.split_whitespace();
                let (h, f) = (it.next()?, it.next()?);
                (f.rsplit('/').next() == Some(asset.as_str())).then(|| h.to_lowercase())
            })
            .context("no hash for the core in hashes.txt")?;
        if sha256_file(&tmp)? != want {
            let _ = fs::remove_file(&tmp);
            bail!("hysteria {version}: SHA-256 mismatch, not installed");
        }
        install(&tmp, &dest, paths)?;
        Ok(Some(version))
    })
}

// ---------------------------------------------------------------- xray

pub fn xray_asset() -> Result<&'static str> {
    Ok(match std::env::consts::ARCH {
        "x86_64" => "Xray-linux-64.zip",
        "aarch64" => "Xray-linux-arm64-v8a.zip",
        "arm" => "Xray-linux-arm32-v7a.zip",
        a => bail!("no prebuilt Xray for CPU '{a}'"),
    })
}

/// "SHA2-256= 3f…" line of Xray's .dgst file.
pub fn dgst_sha256(dgst: &str) -> Option<String> {
    dgst.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim().eq_ignore_ascii_case("SHA2-256") || k.trim().eq_ignore_ascii_case("SHA256")).then(|| v.trim().to_lowercase())
    })
}

/// Download the latest Xray (if newer than `have`), verify, unzip.
/// Some((version, binary)) — nothing is executed here.
pub fn download_xray(paths: &Paths, dl: &Dl, have: &str) -> Result<Option<(String, Vec<u8>)>> {
    let o = dl.opts();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async {
        let asset = xray_asset()?;
        let tag = latest_tag("XTLS/Xray-core", asset, &o).await?;
        let version = tag.trim_start_matches('v').to_string();
        if version == have {
            return Ok(None);
        }
        let base = format!("https://github.com/XTLS/Xray-core/releases/download/{tag}");
        let bin_dir = paths.data_dir.join("bin");
        paths.mkdir(&bin_dir, 0o755)?;
        let zip_path = bin_dir.join("xray.zip");
        download::download(&format!("{base}/{asset}"), &zip_path, &format!("{tag}/{asset}"), &o, &|p| paths.give_back(p)).await?;
        let want = dgst_sha256(&text(&format!("{base}/{asset}.dgst"), &o).await?).context("no SHA2-256 in the .dgst file")?;
        if sha256_file(&zip_path)? != want {
            let _ = fs::remove_file(&zip_path);
            bail!("Xray {version}: SHA-256 mismatch, not installed");
        }
        let bin = unzip_one(&fs::read(&zip_path)?, "xray")?;
        let _ = fs::remove_file(&zip_path);
        Ok(Some((version, bin)))
    })
}

/// Install or update bin/xray. Some(version) if something new was installed.
pub fn update_xray(paths: &Paths, dl: &Dl) -> Result<Option<String>> {
    let dest = crate::xray::path(paths);
    let have = crate::xray::version(&dest).unwrap_or_default();
    let Some((version, bin)) = download_xray(paths, dl, &have)? else { return Ok(None) };
    let tmp = dest.with_extension("update");
    fs::write(&tmp, bin)?;
    install(&tmp, &dest, paths)?;
    if crate::xray::version(&dest).is_none() {
        let _ = fs::remove_file(&dest);
        bail!("Xray {version} does not run on this system");
    }
    Ok(Some(version))
}

// ---------------------------------------------------------------- zip

fn u16le(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize)
}
fn u32le(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
}

/// One file out of a zip (stored or deflate) — enough for release archives.
pub fn unzip_one(zip: &[u8], name: &str) -> Result<Vec<u8>> {
    let eocd = (0..zip.len().saturating_sub(21)).rev().find(|&i| zip[i..].starts_with(&[0x50, 0x4b, 0x05, 0x06])).context("not a zip")?;
    let count = u16le(zip, eocd + 10).context("zip")?;
    let mut p = u32le(zip, eocd + 16).context("zip")?;
    for _ in 0..count {
        if !zip.get(p..).is_some_and(|s| s.starts_with(&[0x50, 0x4b, 0x01, 0x02])) {
            bail!("broken zip directory");
        }
        let method = u16le(zip, p + 10).context("zip")?;
        let csize = u32le(zip, p + 20).context("zip")?;
        let (nlen, elen, clen) = (u16le(zip, p + 28).context("zip")?, u16le(zip, p + 30).context("zip")?, u16le(zip, p + 32).context("zip")?);
        let local = u32le(zip, p + 42).context("zip")?;
        let fname = zip.get(p + 46..p + 46 + nlen).context("zip")?;
        if fname == name.as_bytes() {
            let (ln, le) = (u16le(zip, local + 26).context("zip")?, u16le(zip, local + 28).context("zip")?);
            let start = local + 30 + ln + le;
            let data = zip.get(start..start + csize).context("truncated zip")?;
            return match method {
                0 => Ok(data.to_vec()),
                8 => miniz_oxide::inflate::decompress_to_vec(data).map_err(|e| anyhow::anyhow!("inflate: {e:?}")),
                m => bail!("zip method {m} not supported"),
            };
        }
        p += 46 + nlen + elen + clen;
    }
    bail!("{name} not found in the archive")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zip made by Python's zipfile (deflate) with two files.
    #[test]
    fn unzip_deflate_and_stored() {
        let out = std::process::Command::new("python3")
            .args(["-c", "import zipfile,io,sys\nb=io.BytesIO()\nz=zipfile.ZipFile(b,'w')\nz.writestr('README.md','hello')\nz.writestr(zipfile.ZipInfo('xray'),b'\\x7fELF'+b'x'*5000,compress_type=zipfile.ZIP_DEFLATED)\nz.writestr(zipfile.ZipInfo('geoip.dat'),b'g'*10,compress_type=zipfile.ZIP_STORED)\nz.close()\nsys.stdout.buffer.write(b.getvalue())"])
            .output();
        let Ok(out) = out else { return }; // no python: skip
        if !out.status.success() {
            return;
        }
        let x = unzip_one(&out.stdout, "xray").unwrap();
        assert_eq!(&x[..4], b"\x7fELF");
        assert_eq!(x.len(), 5004);
        assert_eq!(unzip_one(&out.stdout, "geoip.dat").unwrap(), b"g".repeat(10));
        assert!(unzip_one(&out.stdout, "nope").is_err());
    }

    #[test]
    fn dgst_parsing() {
        let d = "MD5= 0a\nSHA1= 1b\nSHA2-256= 3F2A\nSHA2-512= 9c\n";
        assert_eq!(dgst_sha256(d).as_deref(), Some("3f2a"));
    }

    /// Real network: cargo test -- --ignored real_xray_download
    #[test]
    #[ignore]
    fn real_xray_download() {
        let dir = std::env::temp_dir().join(format!("hy2tui-upd-{}", std::process::id()));
        let paths = Paths { config_dir: dir.clone(), config_file: dir.join("c.toml"), data_dir: dir.clone(), owner: None };
        let p = Arc::new(Progress::default());
        // downloaded, SHA-256 checked against .dgst, unzipped (not run)
        let (v, bin) = download_xray(&paths, &Dl { via_vpn: true, progress: Some(p.clone()) }, "").unwrap().unwrap();
        assert!(v.chars().next().unwrap().is_ascii_digit(), "{v}");
        assert_eq!(&bin[..4], b"\x7fELF");
        assert!(p.total.load(std::sync::atomic::Ordering::Relaxed) > 1_000_000);
        assert_eq!(p.have.load(std::sync::atomic::Ordering::Relaxed), p.total.load(std::sync::atomic::Ordering::Relaxed));
        let _ = fs::remove_dir_all(dir);
    }

    /// Real network (run by hand): cargo test -- --ignored latest_tags
    #[test]
    #[ignore]
    fn latest_tags() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let o = Dl { via_vpn: true, progress: None }.opts();
        let h = rt.block_on(latest_tag("apernet/hysteria", "hysteria-linux-amd64", &o)).unwrap();
        let x = rt.block_on(latest_tag("XTLS/Xray-core", "Xray-linux-64.zip", &o)).unwrap();
        assert!(h.starts_with("app/v"), "{h}");
        assert!(x.starts_with('v'), "{x}");
    }
}
