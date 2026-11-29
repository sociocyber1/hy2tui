//! Xray-core as the Hysteria2 engine — the way v2rayNG (2.0.13+) runs it.
//!
//! Why: on the same Wi-Fi with the same key, v2rayNG keeps working for weeks
//! while the official hysteria core gets its port throttled after minutes.
//! Xray's QUIC imitates Chrome's ("ChromeParrot"), sends no keepalives and
//! uses the stock window sizes; the config below mirrors v2rayNG's
//! CoreOutboundBuilder for hy2 links field by field.
//!
//! Layout: Xray's own TUN inbound (+ SOCKS/HTTP inbounds for the browser
//! proxy), one hysteria outbound. Routing is ours: table 2026 sends
//! everything into the TUN, except the server and the LAN (ip rules).

use crate::core::{now_hms, Level, LogLine};
use crate::store::{Paths, Profile, Settings};
use crate::uri::Hy2Uri;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

pub const TABLE: &str = "2026";
/// ip rule priorities: server/LAN stay outside (before), the rest → TUN.
/// After notToVPN (8765), before the hysteria core's own rules (9000–9010).
const PREF_OUT: &str = "8900";
const PREF_TUN: &str = "8910";

pub fn path(paths: &Paths) -> PathBuf {
    paths.data_dir.join("bin/xray")
}

/// "26.11.9", or None if missing/broken.
pub fn version(bin: &Path) -> Option<String> {
    let o = Command::new(bin).arg("version").stdin(Stdio::null()).output().ok()?;
    let out = String::from_utf8_lossy(&o.stdout);
    out.lines().next()?.split_whitespace().nth(1).map(|v| v.trim_start_matches('v').to_string())
}

// ---------------------------------------------------------------- config

/// The hy2 link as v2rayNG turns it into an Xray outbound.
/// `pin`: server certificate SHA-256 (hex) for links with insecure=1 —
/// current Xray has no "allowInsecure" any more, v2rayNG pins instead.
pub fn outbound(p: &Profile, u: &Hy2Uri, server_ip: &IpAddr, pin: Option<&str>) -> Value {
    // "45165" or a hopping spec "20000-50000,443": dial the first port, hop over all
    let first_port: u16 = u
        .ports
        .split([',', '-'])
        .next()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(443);
    let hopping = u.ports.contains(',') || u.ports.contains('-');

    let mut quic = serde_json::Map::new();
    if let Some(up) = p.up_mbps {
        quic.insert("brutalUp".into(), json!(format!("{up} mbps")));
    }
    if let Some(d) = p.down_mbps {
        quic.insert("brutalDown".into(), json!(format!("{d} mbps")));
    }
    if !quic.is_empty() {
        quic.insert("congestion".into(), json!("brutal"));
    }

    let mut masks = vec![];
    if let (Some(o), Some(pw)) = (&u.obfs, &u.obfs_password) {
        if !o.eq_ignore_ascii_case("none") && !pw.is_empty() {
            masks.push(json!({ "type": "salamander", "settings": { "password": pw } }));
        }
    }
    if hopping {
        masks.push(json!({ "type": "udphop", "settings": {
            "mode": "intervallocal,intervalremote", "interval": "30", "remotePorts": u.ports } }));
    }

    let mut tls = serde_json::Map::new();
    let sni = u.sni.clone().unwrap_or_else(|| u.host.clone());
    if sni.parse::<IpAddr>().is_err() {
        tls.insert("serverName".into(), json!(sni));
    }
    tls.insert("alpn".into(), json!(["h3"]));
    if let Some(pin) = u.pin_sha256.as_deref().or(pin) {
        tls.insert("pinnedPeerCertSha256".into(), json!(pin));
    }

    json!({
        "tag": "proxy",
        "protocol": "hysteria",
        "settings": { "version": 2, "address": server_ip.to_string(), "port": first_port },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls,
            "hysteriaSettings": { "version": 2, "auth": u.auth },
            "finalmask": { "udp": masks, "quicParams": quic },
        }
    })
}

/// Whole Xray config, shaped like v2rayNG's (assets/v2ray_config_with_tun.json
/// + CoreConfigManager): user level 8 with its policy, sniffing http/tls/quic
/// on every inbound (connections go to the server *by name*, the server
/// resolves them), proxy/direct/block outbounds, routing AsIs.
/// `proxy_ports`: (socks, http) for the browser proxy.
pub fn build_config(p: &Profile, u: &Hy2Uri, s: &Settings, server_ip: &IpAddr, proxy_ports: Option<(u16, u16)>, pin: Option<&str>) -> Value {
    let sniff = json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] });
    let mut inbounds = vec![];
    if s.tun {
        inbounds.push(json!({
            "tag": "tun", "port": 0, "protocol": "tun",
            "settings": {
                "name": s.tun_name, "mtu": s.mtu, "userLevel": 8,
                "gateway": ["100.100.100.101/30", "2001::ffff:ffff:ffff:fff1/126"],
            },
            "sniffing": sniff,
        }));
    }
    if let Some((socks, http)) = proxy_ports {
        inbounds.push(json!({ "tag": "socks", "listen": "127.0.0.1", "port": socks, "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true, "userLevel": 8 }, "sniffing": sniff }));
        inbounds.push(json!({ "tag": "http", "listen": "127.0.0.1", "port": http, "protocol": "http",
            "settings": { "userLevel": 8 }, "sniffing": sniff }));
    }
    json!({
        // access log on stdout feeds the Connections tab
        "log": { "loglevel": "warning", "access": "", "dnsLog": false },
        "policy": {
            "levels": { "8": { "handshake": 4, "connIdle": 300, "uplinkOnly": 1, "downlinkOnly": 1 } },
            "system": { "statsOutboundUplink": true, "statsOutboundDownlink": true },
        },
        "inbounds": inbounds,
        "outbounds": [
            outbound(p, u, server_ip, pin),
            { "tag": "direct", "protocol": "freedom", "settings": { "domainStrategy": "UseIP" } },
            { "tag": "block", "protocol": "blackhole", "settings": { "response": { "type": "http" } } },
        ],
        "routing": { "domainStrategy": "AsIs", "rules": [] },
    })
}

// ---------------------------------------------------------------- certificate

/// SHA-256 of the server's QUIC/TLS certificate (hex), like v2rayNG's
/// "get certificate fingerprint". Only for links that already said
/// insecure=1 — it pins what they would have accepted anyway.
pub fn quic_cert_sha256(ip: IpAddr, port: u16, sni: &str) -> Result<String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, Mutex};

    #[derive(Debug)]
    struct Grab(Mutex<Option<Vec<u8>>>, Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for Grab {
        fn verify_server_cert(&self, end: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
            *self.0.lock().unwrap() = Some(end.to_vec());
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.1.signature_verification_algorithms)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.1.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.1.signature_verification_algorithms.supported_schemes()
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let grab = Arc::new(Grab(Mutex::new(None), provider.clone()));
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(grab.clone())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).context("quic tls")?;
    let cfg = quinn::ClientConfig::new(Arc::new(qc));
    let name = if sni.parse::<IpAddr>().is_ok() || sni.is_empty() { "localhost".to_string() } else { sni.to_string() };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let bind: std::net::SocketAddr = if ip.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? };
        let mut ep = quinn::Endpoint::client(bind)?;
        ep.set_default_client_config(cfg);
        let conn = ep.connect(std::net::SocketAddr::new(ip, port), &name)?;
        // the handshake sees the certificate even if the server then says no
        let _ = tokio::time::timeout(Duration::from_secs(5), conn).await;
        ep.close(0u32.into(), b"");
        anyhow::Ok(())
    })?;
    let der = grab.0.lock().unwrap().take().context("the server sent no certificate (blocked or obfuscated?)")?;
    Ok(format!("{:x}", Sha256::digest(&der)))
}

// ---------------------------------------------------------------- process

/// Xray log line → our LogLine. Access lines become the same "TUN TCP
/// request" events the hysteria core prints, so the Connections tab works.
pub fn parse_line(line: &str) -> Vec<LogLine> {
    let time = now_hms();
    let l = line.trim();
    // "2026/11/29 05:12:03.000000 from 100.100.100.101:41234 accepted tcp:1.1.1.1:80 [tun -> proxy]"
    if let Some(i) = l.find(" from ") {
        let rest = &l[i + 6..];
        let mut it = rest.split_whitespace();
        if let (Some(src), Some("accepted"), Some(dst)) = (it.next(), it.next(), it.next()) {
            let (proto, addr) = dst.split_once(':').unwrap_or(("tcp", dst));
            let via = if rest.contains("[tun ") { "TUN" } else if rest.contains("[socks") { "SOCKS5" } else { "HTTP CONNECT" };
            let p = if proto.eq_ignore_ascii_case("udp") { "UDP" } else { "TCP" };
            let src = src.trim_start_matches("tcp:").trim_start_matches("udp:");
            let fields = format!("addr={src} reqAddr={addr}");
            let req = if via == "HTTP CONNECT" { "HTTP CONNECT request".to_string() } else { format!("{via} {p} request") };
            let closed = if via == "HTTP CONNECT" { "HTTP CONNECT closed".to_string() } else { format!("{via} {p} closed") };
            // no close events in Xray's log: count it, don't keep it "open"
            return vec![
                LogLine { time: time.clone(), level: Level::Debug, msg: req, fields: fields.clone(), count: None },
                LogLine { time, level: Level::Debug, msg: closed, fields: format!("addr={src}"), count: None },
            ];
        }
    }
    let level = if l.contains("[Error]") {
        Level::Error
    } else if l.contains("[Warning]") {
        Level::Warn
    } else if l.contains("[Debug]") {
        Level::Debug
    } else {
        Level::Info
    };
    // drop the date/time prefix and the level tag
    let msg = l.split_once(']').map(|(_, m)| m.trim()).unwrap_or(l).to_string();
    vec![LogLine { time, level, msg: format!("xray: {msg}"), fields: String::new(), count: None }]
}

pub fn spawn(bin: &Path, cfg: &Path, tx: Sender<LogLine>) -> Result<Child> {
    let mut cmd = Command::new(bin);
    cmd.args(["run", "-c"]).arg(cfg).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let mut child = cmd.spawn().with_context(|| format!("cannot start {}", bin.display()))?;
    for stream in [
        child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
        child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                for l in parse_line(&line) {
                    if tx.send(l).is_err() {
                        return;
                    }
                }
            }
        });
    }
    Ok(child)
}

/// Xray prints nothing when the tunnel is up. Probe through it and report
/// "connected to server" (what the hysteria core says) once it works.
/// `via`: our proxy listener in proxy-only mode.
pub fn watch_ready(tx: Sender<LogLine>, via: Option<std::net::SocketAddr>, give_up: Duration) {
    std::thread::spawn(move || {
        let t0 = Instant::now();
        while t0.elapsed() < give_up {
            if crate::net::latency_ms(via).is_some() {
                let _ = tx.send(LogLine { time: now_hms(), level: Level::Info, msg: "connected to server".into(), fields: "engine=xray".into(), count: Some(1) });
                return;
            }
            std::thread::sleep(Duration::from_millis(700));
        }
        let _ = tx.send(LogLine { time: now_hms(), level: Level::Warn, msg: "xray: no traffic gets through".into(), fields: String::new(), count: None });
    });
}

// ---------------------------------------------------------------- routing

fn ip(args: &[&str]) -> bool {
    Command::new("ip").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Commands that send everything into the TUN except the server and the
/// excluded nets (LAN, user excludes). Kept separate for tests.
pub fn route_cmds(tun: &str, server_ips: &[IpAddr], v4_ex: &[String], v6_ex: &[String]) -> Vec<Vec<String>> {
    let mut c: Vec<Vec<String>> = vec![];
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    c.push(s(&["-4", "route", "replace", "default", "dev", tun, "table", TABLE]));
    c.push(s(&["-6", "route", "replace", "2000::/3", "dev", tun, "table", TABLE]));
    for ipa in server_ips {
        let (fam, cidr) = match ipa {
            IpAddr::V4(a) => ("-4", format!("{a}/32")),
            IpAddr::V6(a) => ("-6", format!("{a}/128")),
        };
        c.push(s(&[fam, "rule", "add", "to", &cidr, "lookup", "main", "pref", PREF_OUT]));
    }
    for e in v4_ex {
        c.push(s(&["-4", "rule", "add", "to", e, "lookup", "main", "pref", PREF_OUT]));
    }
    for e in v6_ex {
        c.push(s(&["-6", "rule", "add", "to", e, "lookup", "main", "pref", PREF_OUT]));
    }
    c.push(s(&["-4", "rule", "add", "lookup", TABLE, "pref", PREF_TUN]));
    c.push(s(&["-6", "rule", "add", "lookup", TABLE, "pref", PREF_TUN]));
    c
}

/// Our routes while Xray runs; removed on drop.
pub struct Routes;

impl Routes {
    /// Waits (≤ 4 s) for Xray to create the TUN, then routes into it.
    pub fn up(tun: &str, server_ips: &[IpAddr], v4_ex: &[String], v6_ex: &[String]) -> Result<Routes> {
        let t0 = Instant::now();
        while !crate::net::iface_exists(tun) {
            if t0.elapsed() > Duration::from_secs(4) {
                bail!("Xray did not create the TUN device {tun}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        down(); // leftovers of a crash
        ip(&["link", "set", "dev", tun, "up"]);
        for (i, cmd) in route_cmds(tun, server_ips, v4_ex, v6_ex).iter().enumerate() {
            let args: Vec<&str> = cmd.iter().map(String::as_str).collect();
            // the IPv6 route may fail on systems without IPv6: not fatal
            if !ip(&args) && i == 0 {
                down();
                bail!("cannot route into {tun}");
            }
        }
        Ok(Routes)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        down();
    }
}

/// Remove our rules and table (also used by `hy2tui reset`).
pub fn down() {
    for fam in ["-4", "-6"] {
        for pref in [PREF_TUN, PREF_OUT] {
            for _ in 0..256 {
                if !ip(&[fam, "rule", "del", "pref", pref]) {
                    break;
                }
            }
        }
        ip(&[fam, "route", "flush", "table", TABLE]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(s: &str) -> Hy2Uri {
        Hy2Uri::parse(s).unwrap()
    }

    /// Same shape v2rayNG builds for a hy2 link.
    #[test]
    fn outbound_like_v2rayng() {
        let u = uri("hysteria2://pw@vpn.example.com:45165?sni=vpn.example.com&insecure=1#x");
        let p = Profile::default();
        let ip: IpAddr = "31.76.76.228".parse().unwrap();
        let o = outbound(&p, &u, &ip, Some("ab12"));
        assert_eq!(o["protocol"], "hysteria");
        assert_eq!(o["settings"]["version"], 2);
        assert_eq!(o["settings"]["address"], "31.76.76.228");
        assert_eq!(o["settings"]["port"], 45165);
        let ss = &o["streamSettings"];
        assert_eq!(ss["network"], "hysteria");
        assert_eq!(ss["security"], "tls");
        assert_eq!(ss["hysteriaSettings"]["auth"], "pw");
        assert_eq!(ss["hysteriaSettings"]["version"], 2);
        assert_eq!(ss["tlsSettings"]["serverName"], "vpn.example.com");
        assert_eq!(ss["tlsSettings"]["alpn"][0], "h3");
        assert_eq!(ss["tlsSettings"]["pinnedPeerCertSha256"], "ab12");
        assert!(ss["tlsSettings"].get("allowInsecure").is_none(), "current Xray refuses allowInsecure");
        // no bandwidth → no congestion override (BBR), no masks
        assert!(ss["finalmask"]["quicParams"].as_object().unwrap().is_empty());
        assert!(ss["finalmask"]["udp"].as_array().unwrap().is_empty());
        // no keepalive / windows set: Xray's (and v2rayNG's) defaults
        assert!(ss["finalmask"]["quicParams"].get("keepAlivePeriod").is_none());
    }

    #[test]
    fn bandwidth_obfs_and_hopping() {
        let u = uri("hysteria2://pw@1.2.3.4:20000-50000,443?obfs=salamander&obfs-password=ob#x");
        let p = Profile { up_mbps: Some(20), down_mbps: Some(100), ..Default::default() };
        let o = outbound(&p, &u, &"1.2.3.4".parse().unwrap(), None);
        let fm = &o["streamSettings"]["finalmask"];
        assert_eq!(fm["quicParams"]["congestion"], "brutal");
        assert_eq!(fm["quicParams"]["brutalUp"], "20 mbps");
        assert_eq!(fm["quicParams"]["brutalDown"], "100 mbps");
        assert_eq!(fm["udp"][0]["type"], "salamander");
        assert_eq!(fm["udp"][0]["settings"]["password"], "ob");
        assert_eq!(fm["udp"][1]["type"], "udphop");
        assert_eq!(fm["udp"][1]["settings"]["remotePorts"], "20000-50000,443");
        assert_eq!(o["settings"]["port"], 20000);
        // IP as SNI: no serverName
        assert!(o["streamSettings"]["tlsSettings"].get("serverName").is_none());
    }

    #[test]
    fn config_has_tun_and_proxy_inbounds() {
        let u = uri("hysteria2://pw@1.2.3.4:443#x");
        let s = Settings::default();
        let c = build_config(&Profile::default(), &u, &s, &"1.2.3.4".parse().unwrap(), Some((1080, 8080)), None);
        let ib = c["inbounds"].as_array().unwrap();
        assert_eq!(ib[0]["protocol"], "tun");
        assert_eq!(ib[0]["settings"]["name"], "hytun");
        assert_eq!(ib[1]["protocol"], "socks");
        assert_eq!(ib[1]["settings"]["udp"], true);
        assert_eq!(ib[2]["protocol"], "http");
        assert_eq!(c["outbounds"][0]["tag"], "proxy");
        // like v2rayNG: level 8 policy, sniffing http/tls/quic (by-name to the server)
        assert_eq!(c["policy"]["levels"]["8"]["uplinkOnly"], 1);
        assert_eq!(c["policy"]["levels"]["8"]["connIdle"], 300);
        assert_eq!(ib[0]["settings"]["userLevel"], 8);
        assert_eq!(ib[0]["sniffing"]["destOverride"], json!(["http", "tls", "quic"]));
        assert!(ib[0]["sniffing"].get("routeOnly").is_none());
        assert_eq!(c["outbounds"][1]["protocol"], "freedom");
        assert_eq!(c["routing"]["domainStrategy"], "AsIs");
    }

    #[test]
    fn access_log_becomes_connection_events() {
        let v = parse_line("2026/11/29 05:12:03.000000 from 100.100.100.101:41234 accepted tcp:142.250.1.1:443 [tun -> proxy]");
        assert_eq!(v[0].msg, "TUN TCP request");
        assert!(v[0].fields.contains("reqAddr=142.250.1.1:443"));
        assert!(v[0].fields.contains("addr=100.100.100.101:41234"));
        assert_eq!(v[1].msg, "TUN TCP closed");
        let u = parse_line("2026/11/29 05:12:03.000000 from 127.0.0.1:5000 accepted udp:8.8.8.8:53 [socks -> proxy]");
        assert_eq!(u[0].msg, "SOCKS5 UDP request");
        let w = parse_line("2026/11/29 05:12:03.000000 [Warning] core: Xray 26.11.9 started");
        assert_eq!(w[0].level, Level::Warn);
        assert_eq!(w[0].msg, "xray: core: Xray 26.11.9 started");
    }

    #[test]
    fn routes_keep_server_and_lan_outside() {
        let c = route_cmds("hytun", &["31.76.76.228".parse().unwrap()], &["192.168.0.0/16".into()], &[]);
        let j: Vec<String> = c.iter().map(|v| v.join(" ")).collect();
        assert!(j.contains(&"-4 route replace default dev hytun table 2026".to_string()));
        let server = j.iter().position(|x| x.contains("to 31.76.76.228/32 lookup main pref 8900")).unwrap();
        let lan = j.iter().position(|x| x.contains("to 192.168.0.0/16 lookup main pref 8900")).unwrap();
        let all = j.iter().position(|x| x == "-4 rule add lookup 2026 pref 8910").unwrap();
        assert!(server < all && lan < all);
    }

    /// Against a real hysteria server (run by hand):
    /// HY2_CERT_TEST="1.2.3.4:443 <sha256hex>" cargo test -- --ignored cert_pin
    #[test]
    #[ignore]
    fn cert_pin_from_server() {
        let v = std::env::var("HY2_CERT_TEST").unwrap();
        let (addr, want) = v.split_once(' ').unwrap();
        let a: std::net::SocketAddr = addr.parse().unwrap();
        let got = quic_cert_sha256(a.ip(), a.port(), "lab.test").unwrap();
        assert_eq!(got, want.to_lowercase());
    }
}
