//! Keeps the cores fresh in the background (while connected, through the
//! tunnel): hysteria from apernet/hysteria, Xray from XTLS/Xray-core.
//! Quiet (no terminal output — the TUI is on screen), SHA-256 checked,
//! swapped atomically; a running core keeps its old file until reconnect.

use crate::store::Paths;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

fn client(follow: bool) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .user_agent(concat!("hy2tui/", env!("CARGO_PKG_VERSION")));
    if !follow {
        b = b.redirect(reqwest::redirect::Policy::none());
    }
    Ok(b.build()?)
}

/// "app/v2.6.5", "v26.11.9": the tag GitHub's "latest release" points to.
async fn latest_tag(repo: &str) -> Result<String> {
    let r = client(false)?.get(format!("https://github.com/{repo}/releases/latest")).send().await?;
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).context("no redirect from releases/latest")?;
    let tag = loc.split("/releases/tag/").nth(1).context("unexpected redirect")?;
    Ok(percent_encoding::percent_decode_str(tag).decode_utf8_lossy().into_owned())
}

async fn get(url: &str) -> Result<Vec<u8>> {
    let r = client(true)?.get(url).send().await?.error_for_status()?;
    Ok(r.bytes().await?.to_vec())
}

fn sha256_hex(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

/// Write next to `dest`, make executable, rename over it (atomic).
fn install(bytes: &[u8], dest: &Path, paths: &Paths) -> Result<()> {
    let dir = dest.parent().context("bad path")?;
    paths.mkdir(dir, 0o755)?;
    let tmp = dest.with_extension("new");
    fs::write(&tmp, bytes)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp, dest)?;
    paths.give_back(dest);
    Ok(())
}

// ---------------------------------------------------------------- hysteria

/// Update bin/hysteria (only the copy hy2tui manages). Some(version) if updated.
pub fn update_hysteria(paths: &Paths) -> Result<Option<String>> {
    let dest = paths.data_dir.join("bin/hysteria");
    let have = if dest.is_file() { crate::core::core_version(&dest) } else { String::new() };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let tag = latest_tag("apernet/hysteria").await?;
        let version = tag.rsplit('/').next().unwrap_or(&tag).to_string();
        if version == have {
            return Ok(None);
        }
        let asset = crate::core::asset_name()?;
        let base = format!("https://github.com/apernet/hysteria/releases/download/{}", tag.replace('/', "%2F"));
        let bin = get(&format!("{base}/{asset}")).await?;
        let hashes = String::from_utf8_lossy(&get(&format!("{base}/hashes.txt")).await?).into_owned();
        let want = hashes
            .lines()
            .find_map(|l| {
                let mut it = l.split_whitespace();
                let (h, f) = (it.next()?, it.next()?);
                (f.rsplit('/').next() == Some(asset.as_str())).then(|| h.to_lowercase())
            })
            .context("no hash for the core in hashes.txt")?;
        if sha256_hex(&bin) != want {
            bail!("hysteria {version}: SHA-256 mismatch, not installed");
        }
        install(&bin, &dest, paths)?;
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

/// Install or update bin/xray. Some(version) if something new was installed.
pub fn update_xray(paths: &Paths) -> Result<Option<String>> {
    let dest = crate::xray::path(paths);
    let have = crate::xray::version(&dest).unwrap_or_default();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let tag = latest_tag("XTLS/Xray-core").await?;
        let version = tag.trim_start_matches('v').to_string();
        if version == have {
            return Ok(None);
        }
        let asset = xray_asset()?;
        let base = format!("https://github.com/XTLS/Xray-core/releases/download/{tag}");
        let zip = get(&format!("{base}/{asset}")).await?;
        let dgst = String::from_utf8_lossy(&get(&format!("{base}/{asset}.dgst")).await?).into_owned();
        let want = dgst_sha256(&dgst).context("no SHA2-256 in the .dgst file")?;
        if sha256_hex(&zip) != want {
            bail!("Xray {version}: SHA-256 mismatch, not installed");
        }
        let bin = unzip_one(&zip, "xray")?;
        install(&bin, &dest, paths)?;
        if crate::xray::version(&dest).is_none() {
            let _ = fs::remove_file(&dest);
            bail!("Xray {version} does not run on this system");
        }
        Ok(Some(version))
    })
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

    /// Real network (run by hand): cargo test -- --ignored latest_tags
    #[test]
    #[ignore]
    fn latest_tags() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let h = rt.block_on(latest_tag("apernet/hysteria")).unwrap();
        let x = rt.block_on(latest_tag("XTLS/Xray-core")).unwrap();
        assert!(h.starts_with("app/v"), "{h}");
        assert!(x.starts_with('v'), "{x}");
    }
}
