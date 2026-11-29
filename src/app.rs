//! Application state, connection supervisor and the event loop.

use crate::core::{self, app_log, Level, LogLine};
use crate::dns::{DnsEvent, DnsServer};
use crate::traffic::{self, Traffic};
use crate::net::{self, DnsGuard};
use crate::store::{Paths, Profile, Store};
use crate::uri::Hy2Uri;
use crate::ui;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const HIST: usize = 600; // samples kept (500 ms each → 5 min)
const SAMPLE_EVERY: Duration = Duration::from_millis(500);
const LOG_MAX: usize = 500;
const DNS_MAX: usize = 2000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab { Overview, Connections, Dns, Log }

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Overview, Tab::Connections, Tab::Dns, Tab::Log];
    pub fn idx(self) -> usize { Tab::ALL.iter().position(|t| *t == self).unwrap() }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen { Profiles, Dashboard }

#[derive(Clone, PartialEq, Eq)]
pub enum Status { Disconnected, Connecting, Connected, Reconnecting(u32), Failed(String) }

#[derive(Clone)]
pub enum InputKind { AddUri, Bandwidth(usize), Rename(usize) }

pub enum Popup {
    None,
    /// DNS server manager: selection, text being added, reset armed
    Dns { sel: usize, adding: Option<String>, reset_armed: bool },
    Input { kind: InputKind, title: String, hint: String, buf: String },
    Confirm { text: String, idx: usize },
    Help,
    /// notToVPN white list: sites that skip the VPN
    Direct { sel: usize, adding: Option<String> },
    /// health check: is everything protected?
    Health,
    /// traffic: view 0 = hours, 1 = days, 2 = months; opened at frame
    Usage { view: u8, since: u64 },
    /// speed test (running or result)
    Speed,
    /// engine (Xray / hysteria), core downloads with progress
    Engine,
}

pub struct Session {
    pub profile: Profile,
    pub uri: Hy2Uri,
    pub server_ips: Vec<IpAddr>,
    pub cfg_path: PathBuf,
    pub child: Option<Child>,
    pub started: Instant,
    pub connected_at: Option<Instant>,
    pub restarts: u32,
    pub reconnects: u64,
    pub next_restart: Option<Instant>,
    pub dns: Option<DnsGuard>,
    pub dns_server: Option<DnsServer>,
    pub mixed: Option<crate::mixed::MixedProxy>,
    pub bypass: Option<Arc<crate::split::Bypass>>,
    pub sysctl_restore: Vec<(String, String)>,
    /// UDP 443 (QUIC) rejected on the TUN while connected
    pub quic_blocked: Option<String>,
    pub engine: Engine,
    /// our routes into Xray's TUN (hysteria routes by itself)
    pub xray_routes: Option<crate::xray::Routes>,
}

/// Which core carries the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Hysteria,
    /// Xray-core, configured like v2rayNG
    Xray,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            core::stop(&mut c);
        }
        self.xray_routes.take();
        if let Some(mut d) = self.dns.take() {
            d.restore();
        }
        if self.bypass.take().is_some() {
            crate::split::Bypass::cleanup_all();
        }
        self.dns_server.take();
        net::restore_sysctl(&self.sysctl_restore);
        if let Some(t) = self.quic_blocked.take() {
            net::quic_block(&t, false);
        }
        let _ = std::fs::remove_file(&self.cfg_path);
    }
}

#[derive(Default)]
pub struct Stats {
    pub down: VecDeque<f64>, // bytes/s
    pub up: VecDeque<f64>,
    pub down_now: f64,
    pub up_now: f64,
    pub down_peak: f64,
    pub up_peak: f64,
    pub down_total: u64,
    pub up_total: u64,
    last: Option<(traffic::IfStats, Instant)>,
    last_proxy: Option<(u64, u64, Instant)>,
    pub rx_pps: VecDeque<u64>,
    pub tx_pps: VecDeque<u64>,
    pub rx_pps_now: u64,
    pub tx_pps_now: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub if_errors: u64,
    pub if_dropped: u64,
    pub conn_rate: VecDeque<u64>,
    pub dns_queries: u64,
    pub dns_fail: u64,
    pub dns_ms_sum: u64,
    pub lat: VecDeque<u64>,
    pub latency: Option<u64>,
    pub lat_fail: u32,
    /// the last few probe results (None = failed), to spot a crawling link
    pub lat_recent: VecDeque<Option<u64>>,
    pub public_ip: Option<String>,
    pub cpu: f64,
    pub rss_kb: u64,
    last_cpu: Option<(u64, Instant)>,
}

enum Probe { Latency(Option<u64>), Ip(Option<String>), Apps(std::collections::HashMap<u16, String>), DnsTimes(Vec<(String, Option<u64>)>), Ipv6(Option<bool>), DnsBench(Vec<(String, String, Option<u64>)>), Key(Result<String, String>, bool), Speed(Result<f64, String>), Udp((bool, bool)), Voice(Option<(f64, f64, f64)>), Discord(Result<String, String>), Throughput(Option<f64>), CoreUpdate(Vec<(bool, String)>), XrayReady(Result<Option<String>, String>) }

pub struct App {
    pub paths: Paths,
    pub store: Store,
    pub core_path: Option<PathBuf>,
    pub core_version: String,
    pub screen: Screen,
    pub popup: Popup,
    pub sel: usize,
    pub status: Status,
    pub session: Option<Session>,
    pub stats: Stats,
    pub logs: VecDeque<LogLine>,
    pub log_scroll: usize,
    pub toast: Option<(String, bool, Instant)>,
    pub quit: bool,
    pub tab: Tab,
    pub traffic: Traffic,
    pub dns_log: VecDeque<DnsEvent>,
    pub conn_scroll: usize,
    pub dns_scroll: usize,
    pub only_open: bool,
    /// animation state
    pub frame: u64,
    pub flow_down: f64,
    pub flow_up: f64,
    pub disp_down: f64,
    pub disp_up: f64,
    dns_tx: Sender<DnsEvent>,
    dns_rx: Receiver<DnsEvent>,
    probing_apps: bool,
    /// measured round-trip per DNS server (D → t)
    pub dns_times: std::collections::HashMap<String, Option<u64>>,
    pub dns_probing: bool,
    /// all presets tested (D → b): (provider, ip, ms), fastest first
    pub dns_bench: Vec<(String, String, Option<u64>)>,
    pub dns_benching: bool,
    auto_repaired: bool,
    /// watchdog: when the last automatic repair ran, and how many in a row
    last_repair: Option<Instant>,
    /// UDP through the tunnel works? (checked once per connection)
    pub udp_ok: Option<(bool, bool)>,
    /// voice quality through the tunnel: (loss %, rtt ms, jitter ms); testing?
    pub voice: Option<(f64, f64, f64)>,
    pub voice_testing: bool,
    pub discord: Option<Result<String, String>>,
    udp_checked: bool,
    /// speed test: running?, last result (Mbit/s)
    pub speed_running: bool,
    pub speed: Option<Result<f64, String>>,
    pub speed_progress: Arc<crate::extras::SpeedProgress>,
    /// traffic per day (kept on disk) and the counters already counted
    pub usage: crate::extras::Usage,
    usage_mark: (u64, u64),
    usage_saved: Instant,
    /// key API request running; when the last one started
    key_busy: bool,
    last_key: Option<Instant>,
    /// when the current key arrived (to tell how long a port lasted)
    key_got: Option<Instant>,
    /// "is the link crawling?" download test: running, last run, bad results in a row
    thr_probing: bool,
    thr_last: Option<Instant>,
    thr_strikes: u8,
    /// Xray failed here: use hysteria until then
    xray_off_until: Option<Instant>,
    xray_installing: bool,
    /// shown in the health check: which engine and why
    pub engine_note: String,
    pub xray_ver: String,
    xray_fail_note: Option<String>,
    /// live core downloads for the progress bars: (name, progress, started)
    pub downloads: Vec<(String, Arc<crate::download::Progress>, Instant)>,
    xray_retry_at: Option<Instant>,
    /// installed Xray version (cached: the UI must not run a process per frame)
    pub xray_installed: Option<String>,
    /// automatic reconnects this run and the last reason (health check)
    pub auto_reconnects: u32,
    pub last_auto: Option<(String, String)>,
    /// download has been ~0 since then (the only in-session repair signal)
    zero_down_since: Option<Instant>,
    /// when Xray exited during sessions (2 in 2 min → hysteria for a while)
    xray_exits: Vec<Instant>,
    upd_running: bool,
    upd_last: Option<Instant>,
    /// exit-IP lookup failed at: retry later, not in a loop
    ip_failed: Option<Instant>,
    repairs: u32,
    /// physical default route ("wlan0 via 192.168.1.1"), to notice Wi-Fi changes
    net_sig: Option<String>,
    net_changed_at: Option<Instant>,
    last_watch: Instant,
    /// connect failed for lack of network: (profile, next try)
    retry_connect: Option<(usize, Instant)>,
    last_proxy_addr: String,
    last_apps: Instant,
    log_tx: Sender<LogLine>,
    log_rx: Receiver<LogLine>,
    probe_tx: Sender<Probe>,
    probe_rx: Receiver<Probe>,
    probing_lat: bool,
    probing_ip: bool,
    last_lat: Option<Instant>,
    last_ip: Option<Instant>,
    last_sample: Instant,
    last_dns_check: Instant,
    clk: f64,
}

impl App {
    pub fn new(paths: Paths, store: Store, core_path: Option<PathBuf>) -> Self {
        let (log_tx, log_rx) = channel();
        let (probe_tx, probe_rx) = channel();
        let (dns_tx, dns_rx) = channel();
        let core_version = core_path.as_deref().map(core::core_version).unwrap_or_else(|| "not found".into());
        let last_proxy_addr = if store.settings.proxy.trim().is_empty() { "127.0.0.1:2080".to_string() } else { store.settings.proxy.trim().to_string() };
        let sel = store.last_used.unwrap_or(0).min(store.profiles.len().saturating_sub(1));
        App {
            paths, store, core_path, core_version,
            screen: Screen::Profiles, popup: Popup::None, sel,
            status: Status::Disconnected, session: None, stats: Stats::default(),
            logs: VecDeque::new(), log_scroll: 0, toast: None, quit: false,
            tab: Tab::Overview, traffic: Traffic::default(), dns_log: VecDeque::new(),
            conn_scroll: 0, dns_scroll: 0, only_open: false,
            frame: 0, flow_down: 0.0, flow_up: 0.0, disp_down: 0.0, disp_up: 0.0,
            dns_tx, dns_rx, probing_apps: false, dns_times: Default::default(), dns_probing: false, dns_bench: vec![], dns_benching: false, auto_repaired: false, voice: None, voice_testing: false, discord: None, udp_ok: None, udp_checked: false, speed_running: false, speed: None, speed_progress: Default::default(), usage: crate::extras::Usage::default(), usage_mark: (0, 0), usage_saved: Instant::now(), key_busy: false, last_key: None, key_got: None, thr_probing: false, thr_last: None, thr_strikes: 0, xray_off_until: None, xray_installing: false, engine_note: String::new(), xray_ver: String::new(), xray_fail_note: None, downloads: vec![], xray_retry_at: None, xray_installed: None, auto_reconnects: 0, last_auto: None, zero_down_since: None, xray_exits: vec![], upd_running: false, upd_last: None, ip_failed: None, last_repair: None, repairs: 0, net_sig: net::default_route(), net_changed_at: None, last_watch: Instant::now(), retry_connect: None, last_proxy_addr, last_apps: Instant::now(),
            log_tx, log_rx, probe_tx, probe_rx,
            probing_lat: false, probing_ip: false, last_lat: None, last_ip: None,
            last_sample: Instant::now(), last_dns_check: Instant::now(), clk: net::clk_tck(),
        }
    }

    pub fn log(&mut self, level: Level, msg: impl Into<String>) {
        self.push_log(app_log(level, msg));
    }
    #[cfg(test)]
    pub fn push_test_log(&mut self, l: LogLine) { self.push_log(l) }
    fn push_log(&mut self, l: LogLine) {
        self.logs.push_back(l);
        while self.logs.len() > LOG_MAX {
            self.logs.pop_front();
        }
    }
    pub fn toast(&mut self, msg: impl Into<String>, err: bool) {
        self.toast = Some((msg.into(), err, Instant::now()));
    }
    fn save(&mut self) {
        if let Err(e) = self.store.save(&self.paths) {
            self.toast(format!("save failed: {e}"), true);
        }
    }

    // ------------------------------------------------------------ profiles

    pub fn add_text(&mut self, text: &str) {
        let (ok, bad) = self.store.add_from_text(text);
        if !ok.is_empty() {
            self.save();
            self.sel = self.store.profiles.len() - 1;
            self.toast(format!("Added: {}", ok.join(", ")), false);
        } else if let Some(e) = bad.first() {
            self.toast(format!("Not a valid hy2:// link: {e}"), true);
        } else {
            self.toast("Clipboard has no hy2:// / hysteria2:// link", true);
        }
    }

    // ------------------------------------------------------------ connect

    pub fn connect(&mut self, idx: usize) {
        self.disconnect();
        let Some(core_path) = self.core_path.clone() else {
            self.toast("Hysteria core not found — run: hy2tui install-core", true);
            return;
        };
        let Some(profile) = self.store.profiles.get(idx).cloned() else { return };
        let uri = match Hy2Uri::parse(&profile.uri) {
            Ok(u) => u,
            Err(e) => return self.toast(format!("Bad link: {e}"), true),
        };
        // Resolve now, before DNS is redirected into the tunnel.
        let server_ips = match net::resolve(&uri.host) {
            Ok(v) if !v.is_empty() => v,
            Ok(_) | Err(_) => {
                // no network yet (Wi-Fi off, still connecting…): keep trying
                self.retry_connect = Some((idx, Instant::now() + Duration::from_secs(4)));
                self.store.last_used = Some(idx);
                self.status = Status::Failed("waiting for network…".into());
                self.toast(format!("Cannot resolve {} — waiting for the network, will retry", uri.host), true);
                return;
            }
        };
        self.retry_connect = None;
        let s = self.store.settings.clone();
        let want_proxy = !s.proxy.trim().is_empty();
        if !s.tun && !want_proxy {
            return self.toast("Both TUN and the proxy are off — press [m] to choose a mode", true);
        }
        if s.tun && !crate::store::is_root() {
            return self.toast("TUN mode needs root: restart with sudo hy2tui — or press [m] for proxy-only (no root)", true);
        }
        let mut pre_log = vec![];
        if s.tun {
            match net::tun_preflight(&s.tun_name, &["cybervpn"]) {
                Ok(l) => pre_log = l,
                Err(e) => return self.toast(format!("{e:#}"), true),
            }
        }
        // notToVPN: listed sites go straight out — in TUN (via our DNS) and
        // in the browser proxy; their DNS is the router's (Wi-Fi / modem)
        let direct_dns: Vec<String> = if s.direct_dns_wifi {
            let w = net::system_dns();
            if w.is_empty() { s.direct_dns.clone() } else { w }
        } else {
            s.direct_dns.clone()
        };
        let mut bypass: Option<Arc<crate::split::Bypass>> = None;
        if s.not_to_vpn {
            if s.tun && !s.override_dns {
                pre_log.push("notToVPN in TUN mode needs \"override_dns = true\" (it works through hy2tui's DNS)".into());
            } else {
                let b = Arc::new(crate::split::Bypass::new(&s.not_to_vpn_domains, &direct_dns));
                pre_log.push(format!("notToVPN: {} go direct (DNS {})", b.patterns().join(", "), direct_dns.join(", ")));
                bypass = Some(b);
            }
        }
        // mixed SOCKS5+HTTP port for browsers
        let mut mixed = None;
        let mut proxy_ports = None;
        if want_proxy {
            let (sp, hp) = (crate::mixed::free_port(), crate::mixed::free_port());
            match crate::mixed::MixedProxy::start(s.proxy.trim(), sp, hp, bypass.clone()) {
                Ok(m) => {
                    mixed = Some(m);
                    proxy_ports = Some((sp, hp));
                }
                Err(e) => {
                    return self.toast(format!("Cannot open proxy {}: {e} (is nekoray still running?)", s.proxy.trim()), true);
                }
            }
        }
        // engine: Xray like v2rayNG when we can, else the hysteria core
        let (engine, pin) = self.pick_engine(&uri, &server_ips);
        let cfg = match engine {
            Engine::Xray => crate::xray::build_config(&profile, &uri, &s, &server_ips[0], proxy_ports, pin.as_deref()),
            Engine::Hysteria => core::build_config(&profile, &uri, &s, &server_ips, proxy_ports),
        };
        let cfg_path = match core::write_config(&cfg) {
            Ok(p) => p,
            Err(e) => return self.toast(format!("Cannot write core config: {e}"), true),
        };

        self.logs.clear();
        self.stats = Stats::default();
        self.thr_strikes = 0;
        self.thr_last = None;
        self.traffic = Traffic::default();
        self.dns_log.clear();
        self.tab = Tab::Overview;
        self.log(Level::Info, format!(
            "connecting to {} → {} (sni {})",
            uri.server_with(&uri.host),
            server_ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
            uri.sni_or_host()
        ));
        match (profile.up_mbps, profile.down_mbps) {
            (None, None) => self.log(Level::Warn, "bandwidth not set → BBR congestion control. Press [b] on the profile to set your line speed (Brutal)."),
            (u, d) => self.log(Level::Info, format!("bandwidth up {:?} / down {:?} Mbit/s (Brutal)", u, d)),
        }

        for m in pre_log {
            self.log(Level::Warn, m);
        }
        if let Some(m) = self.xray_fail_note.take() {
            self.log(Level::Warn, m);
        }
        if let Some(m) = &mixed {
            self.log(Level::Info, format!("browser proxy ready: SOCKS5 + HTTP on {}", m.listen));
        }
        if !s.tun {
            self.log(Level::Info, "proxy-only mode: no TUN, routes and DNS unchanged — only apps using the proxy go through the VPN");
        }
        let mut sysctl_restore = vec![];
        if s.tune_sysctl && crate::store::is_root() {
            let (msgs, restore) = net::tune_sysctl();
            for m in msgs {
                self.log(Level::Info, m);
            }
            sysctl_restore = restore;
        }

        let spawned = match engine {
            Engine::Xray => crate::xray::spawn(&crate::xray::path(&self.paths), &cfg_path, self.log_tx.clone()),
            Engine::Hysteria => core::spawn(&core_path, &cfg_path, self.log_tx.clone()),
        };
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                net::restore_sysctl(&sysctl_restore);
                if engine == Engine::Xray {
                    return self.xray_failed(idx, &format!("{e:#}"));
                }
                return self.toast(format!("{e:#}"), true);
            }
        };
        // Xray only makes the TUN; the routes into it are ours
        let mut xray_routes = None;
        if engine == Engine::Xray {
            if s.tun {
                let (mut v4, mut v6): (Vec<String>, Vec<String>) = (vec![], vec![]);
                if s.bypass_lan {
                    v4.extend(core::LAN_V4.iter().map(|x| x.to_string()));
                    v6.extend(core::LAN_V6.iter().map(|x| x.to_string()));
                }
                for e in &s.exclude {
                    if e.contains(':') { v6.push(e.clone()) } else { v4.push(e.clone()) }
                }
                match crate::xray::Routes::up(&s.tun_name, &server_ips, &v4, &v6) {
                    Ok(rt) => xray_routes = Some(rt),
                    Err(e) => {
                        core::stop(&mut child);
                        net::restore_sysctl(&sysctl_restore);
                        return self.xray_failed(idx, &format!("{e:#}"));
                    }
                }
            }
            let via = if s.tun { None } else { mixed.as_ref().map(|m| m.listen) };
            crate::xray::watch_ready(self.log_tx.clone(), via, Duration::from_secs(20));
        }

        let mut dns_server = None;
        let dns = if s.tun && s.override_dns {
            // our forwarder logs every query and maps IPs → domains
            let started = if s.dns_forwarder {
                DnsServer::start(&s.dns, self.dns_tx.clone(), bypass.clone().filter(|_| s.tun), s.ipv6 == "on", s.block_quic)
            } else {
                // like the phone: apps ask the DNS servers directly; nothing
                // hides IPv6 then, so switch it off while connected
                for k in ["net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.default.disable_ipv6"] {
                    if let Ok(old) = std::fs::read_to_string(format!("/proc/sys/{}", k.replace('.', "/"))) {
                        sysctl_restore.push((k.to_string(), old.trim().to_string()));
                    }
                }
                net::restore_sysctl(&[("net.ipv6.conf.all.disable_ipv6".to_string(), "1".to_string()), ("net.ipv6.conf.default.disable_ipv6".to_string(), "1".to_string())]);
                Err(std::io::Error::other("hy2tui DNS switched off ([f] in L)"))
            };
            let servers = match started {
                Ok(srv) => {
                    dns_server = Some(srv);
                    vec![crate::dns::LISTEN_IP.to_string()]
                }
                Err(e) => {
                    self.log(Level::Warn, format!("DNS logger unavailable ({e}); using {} directly", s.dns.join(", ")));
                    s.dns.clone()
                }
            };
            match DnsGuard::apply(&servers) {
                Ok(g) => {
                    self.log(Level::Info, format!("DNS → {} (through tunnel){}", s.dns.join(", "),
                        if dns_server.is_some() { ", queries logged" } else { "" }));
                    Some(g)
                }
                Err(e) => {
                    self.log(Level::Warn, format!("DNS override failed: {e}"));
                    None
                }
            }
        } else {
            None
        };

        self.session = Some(Session {
            profile, uri, server_ips, cfg_path, child: Some(child),
            started: Instant::now(), connected_at: None, restarts: 0, reconnects: 0,
            next_restart: None, dns, dns_server, mixed, bypass, sysctl_restore,
            quic_blocked: (s.tun && s.block_quic && net::quic_block(&s.tun_name, true)).then(|| s.tun_name.clone()),
            engine, xray_routes,
        });
        self.status = Status::Connecting;
        self.screen = Screen::Dashboard;
        self.store.last_used = Some(idx);
        self.save();
    }

    fn spawn_core_update(&mut self) {
        let ours = self.core_path.as_deref() == Some(self.paths.data_dir.join("bin/hysteria").as_path());
        let xray = !self.xray_installing && (self.store.settings.engine == "xray" || crate::xray::path(&self.paths).is_file());
        let hy = ours.then(|| self.dl_opts("hysteria"));
        let xr = xray.then(|| self.dl_opts("Xray update"));
        let (tx, paths) = (self.probe_tx.clone(), self.paths.clone());
        std::thread::spawn(move || {
            let mut out = vec![];
            if let Some(dl) = hy {
                match crate::updater::update_hysteria(&paths, &dl) {
                    Ok(Some(v)) => out.push((false, format!("hysteria core updated to {v} — used from the next connect"))),
                    Ok(None) => {}
                    Err(e) => out.push((true, format!("hysteria core update: {e:#}"))),
                }
            }
            if let Some(dl) = xr {
                match crate::updater::update_xray(&paths, &dl) {
                    Ok(Some(v)) => out.push((false, format!("Xray updated to {v} — used from the next connect"))),
                    Ok(None) => {}
                    Err(e) => out.push((true, format!("Xray update: {e:#}"))),
                }
            }
            let _ = tx.send(Probe::CoreUpdate(out));
        });
    }

    /// Xray (like v2rayNG) if it's installed and didn't fail recently;
    /// links with insecure=1 get their certificate pinned first, as v2rayNG
    /// does (current Xray has no "skip verification").
    fn pick_engine(&mut self, uri: &Hy2Uri, ips: &[IpAddr]) -> (Engine, Option<String>) {
        let s = &self.store.settings;
        if s.engine != "xray" {
            self.engine_note = "hysteria core (engine = \"hysteria\" in settings)".into();
            return (Engine::Hysteria, None);
        }
        if let Some(t) = self.xray_off_until.filter(|t| Instant::now() < *t) {
            self.engine_note = format!("hysteria core — Xray failed, retrying it in {} min", t.saturating_duration_since(Instant::now()).as_secs() / 60 + 1);
            return (Engine::Hysteria, None);
        }
        let bin = crate::xray::path(&self.paths);
        if !self.xray_installing && crate::xray::version(&bin).is_none() && crate::embedded::xray_version().is_some() {
            // built into hy2tui: unpack now (a second), no download needed
            match crate::embedded::extract_xray(&self.paths) {
                Ok(_) => self.xray_installed = crate::xray::version(&bin),
                Err(e) => self.log(Level::Warn, format!("built-in Xray: {e:#}")),
            }
        }
        let Some(ver) = crate::xray::version(&bin) else {
            self.start_xray_install();
            self.engine_note = "hysteria core — downloading Xray, switching when ready".into();
            return (Engine::Hysteria, None);
        };
        let mut pin = None;
        if uri.insecure && uri.pin_sha256.is_none() {
            let port = uri.ports.split([',', '-']).next().and_then(|p| p.trim().parse().ok()).unwrap_or(443);
            match crate::xray::quic_cert_sha256(ips[0], port, uri.sni_or_host()) {
                Ok(h) => {
                    self.log(Level::Info, format!("server certificate pinned for Xray: {}…", &h[..16]));
                    pin = Some(h);
                }
                Err(e) => {
                    self.engine_note = format!("hysteria core — cannot read the server certificate for Xray ({e})");
                    return (Engine::Hysteria, None);
                }
            }
        }
        self.engine_note = format!("Xray {ver} — like v2rayNG (Chrome-like QUIC)");
        self.xray_ver = ver;
        (Engine::Xray, pin)
    }

    /// Xray could not do it: hysteria for the next 30 min, connect again
    /// right away (from the watchdog, once this attempt's ports are freed).
    fn xray_failed(&mut self, idx: usize, why: &str) {
        self.xray_off_until = Some(Instant::now() + Duration::from_secs(30 * 60));
        self.session = None;
        self.xray_fail_note = Some(format!("Xray engine failed ({why}) — using the hysteria core for 30 min"));
        self.status = Status::Connecting;
        self.retry_connect = Some((idx, Instant::now()));
    }

    /// Download Xray in the background (first use).
    fn start_xray_install(&mut self) {
        if self.xray_installing {
            return;
        }
        self.xray_installing = true;
        let (tx, paths) = (self.probe_tx.clone(), self.paths.clone());
        // built into hy2tui: unpack it, nothing to download
        if let Some(v) = crate::embedded::xray_version() {
            std::thread::spawn(move || {
                let r = crate::embedded::extract_xray(&paths).map(|_| Some(v.to_string())).map_err(|e| format!("built-in Xray: {e:#}"));
                let _ = tx.send(Probe::XrayReady(r));
            });
            return;
        }
        let dl = self.dl_opts("Xray");
        std::thread::spawn(move || {
            let r = crate::updater::update_xray(&paths, &dl).map_err(|e| format!("{e:#}"));
            let _ = tx.send(Probe::XrayReady(r));
        });
    }

    /// A download with a progress bar in the TUI, by the chosen route.
    fn dl_opts(&mut self, name: &str) -> crate::updater::Dl {
        let p = Arc::new(crate::download::Progress::default());
        self.downloads.retain(|(n, _, _)| n != name);
        self.downloads.push((name.to_string(), p.clone(), Instant::now()));
        crate::updater::Dl { via_vpn: self.store.settings.download_via != "direct", progress: Some(p) }
    }

    /// [e] popup: switch the engine (reconnects when connected).
    pub fn set_engine(&mut self, engine: &str) {
        if self.store.settings.engine == engine {
            return;
        }
        self.store.settings.engine = engine.to_string();
        self.xray_off_until = None;
        self.save();
        self.toast(format!("Engine: {}", if engine == "xray" { "Xray (like v2rayNG)" } else { "hysteria core" }), false);
        if engine == "xray" && crate::xray::version(&crate::xray::path(&self.paths)).is_none() {
            self.start_xray_install();
        }
        if self.session.is_some() {
            if let Some(i) = self.store.last_used {
                self.disconnect();
                self.connect(i);
            }
        }
    }

    /// [u] in the engine popup: check and download both cores now.
    pub fn update_cores_now(&mut self) {
        if self.upd_running {
            return self.toast("Already updating the cores…", false);
        }
        self.upd_running = true;
        self.upd_last = Some(Instant::now());
        self.spawn_core_update();
    }

    /// First connect failure: tear the session down, reset leftover network
    /// state (DNS, TUN devices, routes — e.g. after CyberVPN was closed) and
    /// try once more, like `hy2tui reset` + reconnect by hand.
    fn auto_repair(&mut self) {
        self.repair_because("could not reach the server");
    }

    /// Tear down, reset leftover network state (TUN devices, routes, DNS)
    /// and reconnect. Used by the watchdog; spaced out 15 s → 2 min.
    fn repair_because(&mut self, why: &str) {
        let Some(idx) = self.store.last_used else { return };
        self.auto_reconnects += 1;
        self.last_auto = Some((crate::core::now_hms(), why.to_string()));
        self.auto_repaired = true;
        self.last_repair = Some(Instant::now());
        self.repairs += 1;
        self.disconnect();
        let mut msgs = vec![format!("{why} — resetting network state and reconnecting")];
        if crate::store::is_root() {
            msgs.extend(net::network_reset(&self.store.settings.tun_name));
        }
        self.connect(idx); // clears the log, so add the messages after
        for m in msgs {
            self.log(Level::Warn, m);
        }
        self.toast("Connection failed — network reset, retrying…", false);
    }

    pub fn disconnect(&mut self) {
        self.retry_connect = None;
        self.udp_checked = false;
        self.udp_ok = None;
        self.count_usage(true);
        if self.session.take().is_some() {
            self.log(Level::Info, "disconnected; DNS and routes restored");
            self.toast("Disconnected", false);
        }
        self.status = Status::Disconnected;
    }

    // ------------------------------------------------------------ extras

    /// Add new traffic to today's total (saved every minute and on disconnect).
    fn count_usage(&mut self, save: bool) {
        let (d, u) = (self.stats.down_total, self.stats.up_total);
        if d < self.usage_mark.0 || u < self.usage_mark.1 {
            self.usage_mark = (0, 0); // counters restarted (new session)
        }
        let (dd, du) = (d - self.usage_mark.0, u - self.usage_mark.1);
        if dd + du > 0 {
            self.usage.add(dd, du);
            self.usage_mark = (d, u);
        }
        if save || self.usage_saved.elapsed() > Duration::from_secs(60) {
            self.usage_saved = Instant::now();
            self.usage.save();
            self.paths.give_back(&self.paths.data_dir.join("usage.tsv"));
        }
    }

    /// [s]: how fast is the VPN right now?
    pub fn start_speed_test(&mut self) {
        self.popup = Popup::Speed;
        if self.speed_running {
            return;
        }
        if self.session.is_none() {
            self.speed = Some(Err("connect first (Enter on a profile)".into()));
            return;
        }
        self.speed_running = true;
        self.speed = None;
        let via = if self.store.settings.tun { None } else { self.session.as_ref().and_then(|s| s.mixed.as_ref()).map(|m| m.listen) };
        let tx = self.probe_tx.clone();
        let p = Arc::new(crate::extras::SpeedProgress::default());
        self.speed_progress = p.clone();
        std::thread::spawn(move || { let _ = tx.send(Probe::Speed(crate::extras::speed_test(via, p))); });
    }

    /// Measure call quality (loss, jitter) through the tunnel.
    pub fn start_voice_test(&mut self) {
        if self.voice_testing || self.session.is_none() || !self.store.settings.tun {
            return;
        }
        self.voice_testing = true;
        let tx = self.probe_tx.clone();
        let tun = self.store.settings.tun_name.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Probe::Discord(net::discord_check(&tun)));
            let _ = tx.send(Probe::Voice(crate::dns::voice_quality()));
        });
    }

    /// [q] in the health check: web HTTP/3 → TCP on/off, live.
    fn toggle_quic(&mut self) {
        let st = &mut self.store.settings;
        st.block_quic = !st.block_quic;
        let on = st.block_quic;
        let tun = st.tun_name.clone();
        self.save();
        if let Some(sess) = self.session.as_mut().filter(|_| self.store.settings.tun) {
            sess.quic_blocked = (on && net::quic_block(&tun, true)).then(|| tun.clone());
            if !on {
                net::quic_block(&tun, false);
            }
        }
        self.toast(if on { "Web HTTP/3 → TCP on" } else { "Web HTTP/3 → TCP off (all UDP passes)" }, false);
    }

    /// [b] on Connections/DNS: the site in the top row goes direct (notToVPN).
    fn bypass_top(&mut self) {
        let name = match self.tab {
            Tab::Dns => self.dns_log.iter().rev().skip(self.dns_scroll).map(|e| e.name.clone()).next(),
            _ => self
                .traffic
                .conns
                .iter()
                .rev()
                .filter(|c| !self.only_open || c.is_open())
                .skip(self.conn_scroll)
                .find_map(|c| c.domain.clone()),
        };
        let Some(name) = name else { return self.toast("No site in the top row — scroll to the site you want", true) };
        // "www.ozon.ru" → "ozon.ru": the whole site, not just one host
        let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
        let site = if labels.len() > 2 { labels[labels.len() - 2..].join(".") } else { labels.join(".") };
        let st = &mut self.store.settings;
        if !st.not_to_vpn_domains.iter().any(|d| d == &site) {
            st.not_to_vpn_domains.push(site.clone());
        }
        st.not_to_vpn = true;
        self.save();
        let live = self.session.as_ref().and_then(|s| s.bypass.as_ref()).map(|b| b.add_pattern(&site)).is_some();
        self.toast(
            if live { format!("{site} now goes direct (notToVPN)") } else { format!("{site} added to notToVPN — reconnect to apply") },
            false,
        );
    }

    // ------------------------------------------------------------ key API

    /// Ask the SocioCyberneering API for this computer's key (fresh = new
    /// password/port). Runs in the background; the tunnel is down meanwhile.
    pub fn request_key(&mut self, fresh: bool, connect_after: bool) {
        if self.key_busy {
            return;
        }
        let st = &self.store.settings;
        if st.user_id.is_empty() {
            self.store.settings.user_id = crate::store::new_uuid();
            self.save();
        }
        let st = &self.store.settings;
        let (base, key, id) = (st.api_url.clone(), st.api_key.clone(), st.user_id.clone());
        self.key_busy = true;
        self.last_key = Some(Instant::now());
        self.log(Level::Info, if fresh { "asking the server for a fresh key…" } else { "getting this computer's key from the server…" });
        let tx = self.probe_tx.clone();
        std::thread::spawn(move || {
            let r = if fresh {
                crate::api::recreate(&base, &key, &id).or_else(|_| crate::api::create(&base, &key, &id))
            } else {
                crate::api::obtain(&base, &key, &id)
            };
            let _ = tx.send(Probe::Key(r.map(|k| k.url).map_err(|e| format!("{e:#}")), connect_after));
        });
    }

    /// [R]: get a fresh key now and connect with it.
    fn renew_key(&mut self) {
        if self.key_busy {
            return self.toast("Already asking the server for a key…", false);
        }
        self.disconnect();
        self.status = Status::Connecting;
        self.screen = Screen::Dashboard;
        self.request_key(true, true);
        self.toast("Re-creating your key…", false);
    }

    fn on_api_key(&mut self, r: Result<String, String>, connect_after: bool) {
        self.key_busy = false;
        match r {
            Ok(url) => {
                let idx = self.store.set_managed(&url);
                self.store.last_used = Some(idx);
                self.save();
                let port = crate::uri::Hy2Uri::parse(&url).map(|u| u.ports.clone()).unwrap_or_default();
                self.log(Level::Info, format!("new key received (port {port})"));
                self.key_got = Some(Instant::now());
                if self.store.settings.notify {
                    net::notify("hy2tui", "A fresh VPN key was received — connecting");
                }
                self.toast("Fresh key received", false);
                if connect_after && self.session.is_none() {
                    self.sel = idx;
                    self.connect(idx);
                }
            }
            Err(e) => {
                self.log(Level::Warn, format!("key API: {e}"));
                self.toast("Could not get a key from the server — will retry", true);
                // try again a bit later (the network may be coming up)
                if connect_after {
                    if let Some(i) = self.store.managed() {
                        self.retry_connect = Some((i, Instant::now() + Duration::from_secs(20)));
                        self.store.last_used = Some(i);
                    }
                }
            }
        }
    }

    /// A voice/video call is running through the tunnel: a steady stream of
    /// packets both ways (voice ≈ 50/s each way) although little is
    /// downloaded. The link works for it — never "repair" it then.
    pub fn call_active(&self) -> bool {
        self.stats.rx_pps_now >= 25 && self.stats.tx_pps_now >= 25
    }

    // ------------------------------------------------------------ watchdog

    /// Keeps the VPN working on its own, like toggling Wi-Fi by hand did:
    ///  * the TUN device is missing although the core runs,
    ///  * stuck "connecting" for 25 s,
    ///  * connected but nothing gets through for ~15 s,
    ///  * the network changed (Wi-Fi off/on, other network) → fresh connect,
    ///  * no network at start → wait for it, then connect.
    fn watchdog(&mut self) {
        if self.last_watch.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last_watch = Instant::now();
        let now = Instant::now();
        // Xray still missing (a download failed): try again — connected or not
        if self.store.settings.engine == "xray" && !self.xray_installing
            && self.xray_retry_at.is_some_and(|t| Instant::now() >= t)
        {
            self.xray_retry_at = None;
            if crate::xray::version(&crate::xray::path(&self.paths)).is_none() {
                self.start_xray_install();
            }
        }

        // network change?
        let sig = net::default_route();
        if sig != self.net_sig {
            let had = self.net_sig.is_some();
            self.net_sig = sig.clone();
            if had || sig.is_some() {
                self.net_changed_at = Some(now);
                self.log(Level::Info, match &sig {
                    Some(s) => format!("network: {s}"),
                    None => "network: offline".to_string(),
                });
            }
        }

        // waiting for the network to come up
        if let Some((idx, at)) = self.retry_connect {
            if self.session.is_none() && now >= at && self.net_sig.is_some() {
                self.connect(idx);
            } else if self.net_sig.is_none() {
                self.retry_connect = Some((idx, now + Duration::from_secs(2)));
            }
            return;
        }
        if !self.store.settings.auto_reconnect {
            return;
        }
        let Some(sess) = &self.session else { return };
        // our own key (from the SocioCyberneering API) that doesn't connect
        // within 10 s: the server was rebuilt or the key changed — get a fresh one
        let managed = self.store.last_used.and_then(|i| self.store.profiles.get(i)).is_some_and(|p| p.managed);
        if managed && self.store.settings.auto_key && !self.key_busy && self.net_sig.is_some() && sess.engine == Engine::Hysteria
            && sess.connected_at.is_none() && sess.started.elapsed() > Duration::from_secs(10)
            && self.last_key.is_none_or(|t| t.elapsed() > Duration::from_secs(60))
        {
            self.log(Level::Warn, "the key did not connect within 10 s — asking the server for a fresh one");
            self.disconnect();
            self.request_key(true, true);
            return;
        }
        // a successful hour resets the back-off
        if self.status == Status::Connected && self.last_repair.is_some_and(|t| t.elapsed() > Duration::from_secs(120)) {
            self.repairs = 0;
        }
        let gap = Duration::from_secs((15u64 << self.repairs.min(3)).min(120));
        if self.last_repair.is_some_and(|t| t.elapsed() < gap) {
            return;
        }
        if self.net_sig.is_none() {
            return; // offline: nothing to repair until the network is back
        }
        let tun = self.store.settings.tun;
        let up = sess.started.elapsed();
        let why = if self.net_changed_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
            self.net_changed_at = None;
            (up > Duration::from_secs(3)).then_some("the network changed")
        } else if tun && sess.child.is_some() && up > Duration::from_secs(6) && !net::iface_exists(&self.store.settings.tun_name) {
            Some("the TUN device was not created")
        } else if matches!(self.status, Status::Connecting | Status::Reconnecting(_)) && up > Duration::from_secs(25) && sess.connected_at.is_none() {
            Some("still not connected after 25 s")
        } else if self.status == Status::Connected
            && self.zero_down_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(10))
            && (self.stats.lat_fail >= 2 || self.stats.latency.is_some_and(|ms| ms > 3000))
        {
            // the ONLY reason to touch a working session: nothing has come
            // in for 10 s AND the ping fails or is very high. A quiet but
            // healthy link (ping fine) or a busy one is never touched.
            Some("0 KB/s for 10 s and the ping fails")
        } else {
            None
        };
        if let Some(why) = why {
            self.stats.lat_fail = 0;
            self.stats.lat_recent.clear();
            self.thr_strikes = 0;
            self.zero_down_since = None;
            // failing again soon after a reconnect: the ISP blocks/throttles
            // this port, a reconnect won't help — get a fresh key (new port)
            // a crawling port (the user saw: "very slow, then a new key fixed
            // it") goes straight to a fresh key; a dead link first gets a
            // plain reconnect (could be a Wi-Fi hiccup)
            let again = self.last_repair.is_some_and(|t| t.elapsed() < Duration::from_secs(180));
            if managed && self.store.settings.auto_key && again && !self.key_busy && self.last_key.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                let lasted = self.key_got.map(|t| format!(" (this port lasted {} min)", t.elapsed().as_secs() / 60)).unwrap_or_default();
                self.auto_reconnects += 1;
                self.last_auto = Some((crate::core::now_hms(), format!("{why} → fresh key")));
                self.last_repair = Some(Instant::now());
                self.repairs += 1;
                self.disconnect();
                self.log(Level::Warn, format!("{why} — the ISP is blocking/throttling this port{lasted}; getting a fresh key (new port)"));
                self.toast("Port blocked by the ISP — switching to a fresh key", true);
                self.request_key(true, true);
                return;
            }
            self.repair_because(why);
        }
    }

    // ------------------------------------------------------------ periodic

    pub fn tick(&mut self) {
        let mut repair = false;
        // core logs
        while let Ok(l) = self.log_rx.try_recv() {
            if l.msg == "connected to server" {
                if let Some(sess) = &mut self.session {
                    if sess.connected_at.is_none() {
                        sess.connected_at = Some(Instant::now());
                    }
                    sess.reconnects = l.count.unwrap_or(1).saturating_sub(1);
                    if sess.reconnects == 0 && self.store.settings.notify && self.status != Status::Connected {
                        net::notify("hy2tui — protected", &format!("Connected to {}", sess.profile.name));
                    }
                    sess.restarts = 0;
                }
                self.status = Status::Connected;
                self.auto_repaired = false;
                self.last_ip = None; // refresh exit IP now
                // does UDP get through? (voice calls, Discord, games)
                if self.store.settings.tun {
                    sess_udp_check(&self.probe_tx, &mut self.udp_checked);
                }
                // does the server have IPv6? if not, hide IPv6 addresses
                if self.store.settings.ipv6 == "auto" && self.session.as_ref().is_some_and(|s| s.dns_server.is_some()) {
                    let tx = self.probe_tx.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(800));
                        let _ = tx.send(Probe::Ipv6(crate::dns::ipv6_works()));
                    });
                }
            }
            if self.traffic.on_log(&l) {
                continue; // connection event → connections tab
            }
            if l.msg == "xray: no traffic gets through"
                && self.session.as_ref().is_some_and(|s| s.engine == Engine::Xray && s.connected_at.is_none())
            {
                if let Some(i) = self.store.last_used {
                    self.push_log(l);
                    self.xray_failed(i, "nothing got through in 20 s");
                    return;
                }
            }
            if l.msg == "failed to initialize client" && self.session.is_some() && !self.auto_repaired {
                repair = true;
            }
            if l.level == Level::Debug {
                continue; // other debug noise
            }
            if l.level == Level::Error {
                self.toast(format!("core: {} {}", l.msg, l.fields), true);
            }
            self.push_log(l);
        }
        if repair {
            self.auto_repair();
        }
        self.watchdog();
        // DNS queries
        while let Ok(ev) = self.dns_rx.try_recv() {
            self.stats.dns_queries += 1;
            self.stats.dns_ms_sum += ev.ms;
            if ev.status != "NOERROR" { self.stats.dns_fail += 1; }
            if !ev.ips.is_empty() { self.traffic.learn_dns(&ev.name, &ev.ips); }
            self.dns_log.push_back(ev);
            if self.dns_log.len() > DNS_MAX { self.dns_log.pop_front(); }
        }
        // probes
        while let Ok(p) = self.probe_rx.try_recv() {
            match p {
                Probe::Latency(v) => {
                    self.probing_lat = false;
                    self.stats.latency = v;
                    self.stats.lat_recent.push_back(v);
                    if self.stats.lat_recent.len() > 6 {
                        self.stats.lat_recent.pop_front();
                    }
                    match v {
                        Some(ms) => {
                            self.stats.lat_fail = 0;
                            self.stats.lat.push_back(ms);
                            if self.stats.lat.len() > 120 {
                                self.stats.lat.pop_front();
                            }
                        }
                        None => self.stats.lat_fail += 1,
                    }
                }
                Probe::Ip(v) => {
                    self.probing_ip = false;
                    if v.is_some() {
                        self.stats.public_ip = v;
                        self.ip_failed = None;
                    } else {
                        // ip-api once per connection; on failure a few retries, spaced out
                        self.last_ip = None;
                        self.ip_failed = Some(Instant::now());
                    }
                }
                Probe::Apps(m) => {
                    self.probing_apps = false;
                    self.traffic.set_apps(&m);
                }
                Probe::DnsTimes(v) => {
                    self.dns_probing = false;
                    self.dns_times.extend(v);
                }
                Probe::Key(r, ca) => self.on_api_key(r, ca),
                Probe::XrayReady(res) => {
                    self.xray_installing = false;
                    self.xray_installed = crate::xray::version(&crate::xray::path(&self.paths));
                    self.downloads.retain(|(n, _, _)| n != "Xray");
                    match res {
                        Ok(v) => {
                            let v = v.or_else(|| crate::xray::version(&crate::xray::path(&self.paths))).unwrap_or_default();
                            let how = if crate::embedded::xray_version() == Some(v.as_str()) { "unpacked from hy2tui" } else { "downloaded" };
                            self.log(Level::Info, format!("Xray {v} {how} (sha256 ok)"));
                            // on the stand-in hysteria core right now: switch while the link is quiet
                            let on_stand_in = self.session.as_ref().is_some_and(|s| s.engine == Engine::Hysteria)
                                && self.store.settings.engine == "xray" && self.xray_off_until.is_none();
                            if on_stand_in && self.disp_down < 20.0 * 1024.0 {
                                if let Some(i) = self.store.last_used {
                                    self.toast(format!("Xray {v} ready — switching the tunnel to it"), false);
                                    self.disconnect();
                                    self.connect(i);
                                }
                            } else if on_stand_in {
                                self.toast(format!("Xray {v} ready — used from the next connect"), false);
                            }
                        }
                        Err(e) => {
                            self.log(Level::Warn, format!("Xray download failed: {e} — retrying in 1 min (press e to change the route: VPN / noVPN)"));
                            self.xray_retry_at = Some(Instant::now() + Duration::from_secs(60));
                        }
                    }
                }
                Probe::CoreUpdate(msgs) => {
                    self.upd_running = false;
                    self.xray_installed = crate::xray::version(&crate::xray::path(&self.paths));
                    if let Some(c) = &self.core_path {
                        self.core_version = core::core_version(c);
                    }
                    self.downloads.retain(|(n, _, _)| n != "hysteria" && n != "Xray update");
                    if msgs.is_empty() {
                        self.toast("Cores are up to date", false);
                    }
                    for (warn, m) in msgs {
                        self.log(if warn { Level::Warn } else { Level::Info }, m);
                    }
                }
                Probe::Throughput(v) => {
                    self.thr_probing = false;
                    const SLOW: f64 = 48.0 * 1024.0;
                    match v {
                        Some(bps) if bps >= SLOW => self.thr_strikes = 0,
                        _ => {
                            self.thr_strikes += 1;
                            self.log(Level::Warn, match v {
                                Some(bps) => format!("link test: {:.0} KB/s — very slow (ISP throttling?)", bps / 1024.0),
                                None => "link test: nothing could be downloaded".to_string(),
                            });
                        }
                    }
                }
                Probe::Discord(d) => {
                    match &d {
                        Ok(m) => self.log(Level::Info, format!("Discord: {m}")),
                        Err(e) => self.log(Level::Warn, format!("Discord: {e}")),
                    }
                    self.discord = Some(d);
                }
                Probe::Voice(v) => {
                    self.voice_testing = false;
                    self.voice = v;
                    if let Some((loss, rtt, jit)) = v {
                        self.log(Level::Info, format!("voice test: loss {loss:.0}%, round trip {rtt:.0} ms, jitter {jit:.0} ms"));
                    }
                }
                Probe::Udp((dns, stun)) => {
                    self.udp_ok = Some((dns, stun));
                    if stun {
                        self.start_voice_test();
                    }
                    match (dns, stun) {
                        (_, true) => self.log(Level::Info, "UDP works through the server (voice calls, Discord, games)"),
                        (true, false) => {
                            self.log(Level::Warn, "the server passes UDP only for DNS: voice calls / Discord RTC can't connect — allow all UDP for this key on the server (3x-ui routing/outbound)");
                            self.toast("Server passes UDP only for DNS — Discord voice can't connect (server setting)", true);
                        }
                        (false, false) => {
                            self.log(Level::Warn, "UDP does NOT get through the server: voice calls, Discord voice/streams and games won't work — enable UDP for this key on the server");
                            self.toast("Server doesn't pass UDP: Discord voice/calls won't work (server setting)", true);
                        }
                    }
                }
                Probe::Speed(r) => {
                    self.speed_running = false;
                    if let Ok(m) = &r {
                        self.log(Level::Info, format!("speed test: {m:.1} Mbit/s"));
                    }
                    self.speed = Some(r);
                }
                Probe::DnsBench(v) => {
                    self.dns_benching = false;
                    for (_, ip, t) in &v {
                        self.dns_times.insert(ip.clone(), *t);
                    }
                    self.dns_bench = v;
                }
                Probe::Ipv6(v) => {
                    let Some(srv) = self.session.as_ref().and_then(|s| s.dns_server.as_ref()) else { continue };
                    match v {
                        Some(true) => {
                            if !srv.ipv6_on() {
                                srv.set_ipv6(true);
                                self.log(Level::Info, "IPv6 works through the server — IPv6 enabled");
                            }
                        }
                        Some(false) => {
                            srv.set_ipv6(false);
                            self.log(Level::Info, "server has no IPv6 — sites use IPv4 (IPv6 addresses hidden, nothing leaks)");
                        }
                        None => {}
                    }
                }
            }
        }

        self.supervise();

        if self.last_sample.elapsed() >= SAMPLE_EVERY {
            self.count_usage(false);
            self.last_sample = Instant::now();
            self.sample();
        }

        if self.last_dns_check.elapsed() >= Duration::from_secs(3) {
            self.last_dns_check = Instant::now();
            let fixed = self.session.as_ref().and_then(|s| s.dns.as_ref()).map(|d| d.ensure()).unwrap_or(false);
            if fixed {
                self.log(Level::Warn, "resolv.conf was rewritten by the system — DNS override re-applied");
            }
        }

        // animations
        self.frame = self.frame.wrapping_add(1);
        self.disp_down += (self.stats.down_now - self.disp_down) * 0.35;
        // "0 KB/s" timer for the repair rule (raw rate, not the smoothed one)
        if self.status == Status::Connected && self.stats.down_now < 1024.0 {
            self.zero_down_since.get_or_insert_with(Instant::now);
        } else {
            self.zero_down_since = None;
        }
        self.disp_up += (self.stats.up_now - self.disp_up) * 0.35;
        let speed = |b: f64| if b < 512.0 { 0.0 } else { 0.25 + (b / 1024.0).log10().max(0.0) * 0.35 };
        self.flow_down += speed(self.disp_down);
        self.flow_up += speed(self.disp_up);

        // which app owns new connections (once a second, in background)
        if !self.probing_apps && self.last_apps.elapsed() >= Duration::from_secs(1) {
            self.last_apps = Instant::now();
            let ports = self.traffic.pending_app_ports();
            if !ports.is_empty() {
                self.probing_apps = true;
                // proxy connections: the core sees our relay socket; look up the browser's port instead
                let map: std::collections::HashMap<u16, u16> = self
                    .session
                    .as_ref()
                    .and_then(|s| s.mixed.as_ref())
                    .map(|m| m.c.ports.lock().unwrap().clone())
                    .unwrap_or_default();
                let tx = self.probe_tx.clone();
                std::thread::spawn(move || {
                    let real: Vec<u16> = ports.iter().map(|p| *map.get(p).unwrap_or(p)).collect();
                    let found = traffic::apps_for_ports(&real);
                    let back = ports
                        .iter()
                        .filter_map(|p| found.get(map.get(p).unwrap_or(p)).map(|a| (*p, a.clone())))
                        .collect();
                    let _ = tx.send(Probe::Apps(back));
                });
            }
        }

        if let Some((_, _, t)) = &self.toast {
            if t.elapsed() > Duration::from_secs(6) {
                self.toast = None;
            }
        }
    }

    /// Watch the core process; restart it with backoff if it dies.
    fn supervise(&mut self) {
        let auto = self.store.settings.auto_reconnect;
        let core_path = self.core_path.clone();
        let tx = self.log_tx.clone();
        let mut new_status = None;
        let mut msgs: Vec<(Level, String)> = vec![];
        let mut xray_exit: Option<(bool, String)> = None;
        if let Some(sess) = &mut self.session {
            if let Some(child) = &mut sess.child {
                if let Ok(Some(st)) = child.try_wait() {
                    sess.child = None;
                    msgs.push((Level::Error, format!("core exited ({st})")));
                    if sess.engine == Engine::Xray {
                        // never worked → Xray can't do it here; worked → start over
                        xray_exit = Some((sess.connected_at.is_none(), format!("Xray exited ({st})")));
                    } else if auto {
                        sess.restarts += 1;
                        let delay = (2u64 << sess.restarts.min(4)).min(30);
                        sess.next_restart = Some(Instant::now() + Duration::from_secs(delay));
                        msgs.push((Level::Warn, format!("restarting in {delay}s (attempt {})", sess.restarts)));
                        new_status = Some(Status::Reconnecting(sess.restarts));
                    } else {
                        new_status = Some(Status::Failed("core stopped".into()));
                    }
                    sess.connected_at = None;
                }
            } else if let (Some(t), Some(core)) = (sess.next_restart, core_path) {
                if Instant::now() >= t {
                    sess.next_restart = None;
                    match core::spawn(&core, &sess.cfg_path, tx) {
                        Ok(c) => {
                            sess.child = Some(c);
                            new_status = Some(Status::Reconnecting(sess.restarts));
                        }
                        Err(e) => {
                            sess.restarts += 1;
                            sess.next_restart = Some(Instant::now() + Duration::from_secs(10));
                            msgs.push((Level::Error, format!("{e:#}")));
                        }
                    }
                }
            }
        }
        for (l, m) in msgs {
            self.log(l, m);
        }
        if let Some(s) = new_status {
            self.status = s;
        }
        if let (Some((never_worked, why)), Some(i)) = (xray_exit, self.store.last_used) {
            self.xray_exits.retain(|t| t.elapsed() < Duration::from_secs(120));
            self.xray_exits.push(Instant::now());
            if never_worked || self.xray_exits.len() >= 2 {
                // never worked, or keeps dying: hysteria for 30 min
                self.xray_failed(i, &why);
            } else if auto {
                // once: start again in 3 s (not instantly, never in a loop)
                self.session = None;
                self.auto_reconnects += 1;
                self.last_auto = Some((crate::core::now_hms(), why.clone()));
                self.log(Level::Warn, format!("{why} — starting it again in 3 s"));
                self.status = Status::Reconnecting(1);
                self.retry_connect = Some((i, Instant::now() + Duration::from_secs(3)));
            } else {
                self.session = None;
                self.status = Status::Failed("core stopped".into());
            }
        }
    }

    fn sample(&mut self) {
        let Some(sess) = &self.session else { return };
        let tun = self.store.settings.tun_name.clone();
        let now = Instant::now();
        let st = &mut self.stats;
        if let Some(cur) = traffic::if_stats(&tun) {
            if let Some((l, lt)) = st.last {
                let dt = now.duration_since(lt).as_secs_f64().max(0.001);
                // counters reset when the core recreates the TUN device
                let d = |a: u64, b: u64| if a >= b { a - b } else { a };
                let (drx, dtx) = (d(cur.rx_bytes, l.rx_bytes), d(cur.tx_bytes, l.tx_bytes));
                let (prx, ptx) = (d(cur.rx_packets, l.rx_packets), d(cur.tx_packets, l.tx_packets));
                st.down_total += drx;
                st.up_total += dtx;
                st.rx_packets += prx;
                st.tx_packets += ptx;
                st.down_now = drx as f64 / dt;
                st.up_now = dtx as f64 / dt;
                st.rx_pps_now = (prx as f64 / dt) as u64;
                st.tx_pps_now = (ptx as f64 / dt) as u64;
            }
            st.if_errors = cur.errors;
            st.if_dropped = cur.dropped;
            st.last = Some((cur, now));
        } else {
            st.down_now = 0.0;
            st.up_now = 0.0;
            st.rx_pps_now = 0;
            st.tx_pps_now = 0;
            st.last = None;
        }
        // browser proxy traffic does not pass the TUN device: add it
        if let Some(m) = &sess.mixed {
            use std::sync::atomic::Ordering::Relaxed;
            let (d, u) = (m.c.down.load(Relaxed), m.c.up.load(Relaxed));
            if let Some((ld, lu, lt)) = st.last_proxy {
                let dt = now.duration_since(lt).as_secs_f64().max(0.001);
                st.down_total += d - ld;
                st.up_total += u - lu;
                st.down_now += (d - ld) as f64 / dt;
                st.up_now += (u - lu) as f64 / dt;
            }
            st.last_proxy = Some((d, u, now));
        }
        st.rx_pps.push_back(st.rx_pps_now);
        st.tx_pps.push_back(st.tx_pps_now);
        st.conn_rate.push_back(std::mem::take(&mut self.traffic.new_since_sample));
        while st.rx_pps.len() > HIST { st.rx_pps.pop_front(); st.tx_pps.pop_front(); }
        while st.conn_rate.len() > HIST { st.conn_rate.pop_front(); }
        st.down_peak = st.down_peak.max(st.down_now);
        st.up_peak = st.up_peak.max(st.up_now);
        st.down.push_back(st.down_now);
        st.up.push_back(st.up_now);
        while st.down.len() > HIST {
            st.down.pop_front();
            st.up.pop_front();
        }

        if let Some(pid) = sess.child.as_ref().map(|c| c.id()) {
            if let Some(ps) = net::proc_sample(pid) {
                if let Some((lt, lw)) = st.last_cpu {
                    let dt = now.duration_since(lw).as_secs_f64().max(0.001);
                    st.cpu = (ps.cpu_ticks.saturating_sub(lt)) as f64 / self.clk / dt * 100.0;
                }
                st.last_cpu = Some((ps.cpu_ticks, now));
                st.rss_kb = ps.rss_kb;
            }
        }

        let connected = self.status == Status::Connected;
        let via = if self.store.settings.tun { None } else { sess.mixed.as_ref().map(|m| m.listen) };
        let (sess_started, sess_conn) = (sess.started, sess.connected_at);
        if connected && !self.probing_lat && self.last_lat.is_none_or(|t| t.elapsed() >= Duration::from_secs(3)) {
            self.probing_lat = true;
            self.last_lat = Some(now);
            let tx = self.probe_tx.clone();
            std::thread::spawn(move || { let _ = tx.send(Probe::Latency(net::latency_ms(via))); });
        }
        // fresh cores in the background (applied on the next connect)
        if connected && self.store.settings.auto_update_core && !self.upd_running
            && sess_conn.is_some_and(|t| t.elapsed() > Duration::from_secs(60))
            && self.upd_last.is_none_or(|t| t.elapsed() > Duration::from_secs(6 * 3600))
        {
            self.upd_running = true;
            self.upd_last = Some(now);
            self.spawn_core_update();
        }
        // apps want data but little comes in: check whether the link crawls
        let demand: u64 = self.stats.conn_rate.iter().rev().take(20).sum();
        if connected && self.store.settings.tun && !self.thr_probing && sess_started.elapsed() > Duration::from_secs(20)
            && self.thr_last.is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
            && self.disp_down < 48.0 * 1024.0 && demand >= 4 && !self.call_active() && false
        {
            self.thr_probing = true;
            self.thr_last = Some(now);
            let tx = self.probe_tx.clone();
            std::thread::spawn(move || { let _ = tx.send(Probe::Throughput(crate::extras::quick_throughput())); });
        }
        if connected && !self.probing_ip && self.last_ip.is_none() && self.ip_failed.is_none_or(|t| t.elapsed() >= Duration::from_secs(45)) {
            self.probing_ip = true;
            self.last_ip = Some(now);
            let tx = self.probe_tx.clone();
            std::thread::spawn(move || { let _ = tx.send(Probe::Ip(net::public_ip(via))); });
        }
    }

    // ------------------------------------------------------------ input

    pub fn on_paste(&mut self, text: String) {
        match &mut self.popup {
            Popup::Input { buf, .. } => buf.push_str(text.trim()),
            Popup::Direct { adding: Some(buf), .. } | Popup::Dns { adding: Some(buf), .. } => {
                if !buf.is_empty() && !buf.ends_with(' ') {
                    buf.push(' ');
                }
                buf.push_str(&text.split_whitespace().collect::<Vec<_>>().join(" "));
            }
            _ => self.add_text(&text),
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) {
        // Repeat too: holding Backspace or an arrow keeps working
        if k.kind == KeyEventKind::Release {
            return;
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) && matches!(k.code, KeyCode::Char('c') | KeyCode::Char('q')) {
            self.quit = true;
            return;
        }
        // popups first
        match std::mem::replace(&mut self.popup, Popup::None) {
            Popup::Engine => {
                match k.code {
                    KeyCode::Char('1') | KeyCode::Char('x') => self.set_engine("xray"),
                    KeyCode::Char('2') | KeyCode::Char('h') => self.set_engine("hysteria"),
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab => {
                        let next = if self.store.settings.engine == "xray" { "hysteria" } else { "xray" };
                        self.set_engine(next);
                    }
                    KeyCode::Char('v') => {
                        let s = &mut self.store.settings;
                        s.download_via = if s.download_via == "direct" { "vpn".into() } else { "direct".into() };
                        let m = if s.download_via == "direct" { "downloads: noVPN (straight over Wi-Fi/Ethernet)" } else { "downloads: through the VPN" };
                        self.save();
                        self.toast(m, false);
                    }
                    KeyCode::Char('u') | KeyCode::Char('d') => {
                        if self.store.settings.engine == "xray" && crate::xray::version(&crate::xray::path(&self.paths)).is_none() {
                            self.xray_retry_at = None;
                            self.start_xray_install();
                        } else {
                            self.update_cores_now();
                        }
                    }
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('e') | KeyCode::Enter => return,
                    _ => {}
                }
                self.popup = Popup::Engine;
                return;
            }
            Popup::Health => {
                if k.code == KeyCode::Char('q') {
                    self.toggle_quic();
                    self.popup = Popup::Health;
                } else if k.code == KeyCode::Char('v') {
                    self.start_voice_test();
                    self.popup = Popup::Health;
                } else if k.code == KeyCode::Char('f') {
                    let on = !self.store.settings.dns_forwarder;
                    self.store.settings.dns_forwarder = on;
                    self.save();
                    self.toast(if on { "hy2tui DNS on — reconnecting" } else { "hy2tui DNS off: apps ask 1.1.1.1 directly (like the phone) — reconnecting" }, false);
                    if self.session.is_some() {
                        if let Some(i) = self.store.last_used {
                            self.disconnect();
                            self.connect(i);
                        }
                    }
                    self.popup = Popup::Health;
                }
                return;
            }
            Popup::Usage { view, .. } => {
                let v = match k.code {
                    KeyCode::Char('h') => Some(0),
                    KeyCode::Char('d') => Some(1),
                    KeyCode::Char('m') => Some(2),
                    KeyCode::Right | KeyCode::Tab | KeyCode::Char('l') => Some((view + 1) % 3),
                    KeyCode::Left | KeyCode::BackTab => Some((view + 2) % 3),
                    _ => None,
                };
                if let Some(v) = v {
                    self.popup = Popup::Usage { view: v, since: self.frame };
                }
                return;
            }
            Popup::Help => return,
            Popup::Direct { sel, adding } => {
                self.key_direct(k, sel, adding);
                return;
            }
            Popup::Speed => {
                if k.code == KeyCode::Char('s') {
                    self.start_speed_test(); // again
                }
                return;
            }
            Popup::Dns { sel, adding, reset_armed } => {
                self.key_dns(k, sel, adding, reset_armed);
                return;
            }
            Popup::Confirm { text, idx } => {
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        let name = self.store.profiles.remove(idx).name;
                        if self.store.last_used == Some(idx) { self.store.last_used = None; }
                        self.sel = self.sel.min(self.store.profiles.len().saturating_sub(1));
                        self.save();
                        self.toast(format!("Deleted {name}"), false);
                    }
                    KeyCode::Char('n') | KeyCode::Esc => {}
                    _ => self.popup = Popup::Confirm { text, idx },
                }
                return;
            }
            Popup::Input { kind, title, hint, mut buf } => {
                match k.code {
                    KeyCode::Esc => {}
                    KeyCode::Enter => self.submit_input(kind, buf),
                    _ => {
                        edit(&mut buf, &k);
                        self.popup = Popup::Input { kind, title, hint, buf };
                    }
                }
                return;
            }
            Popup::None => {}
        }

        // global keys
        match k.code {
            KeyCode::Char('q') => { self.quit = true; return; }
            KeyCode::Char('?') | KeyCode::F(1) => { self.popup = Popup::Help; return; }
            KeyCode::Tab => {
                self.screen = if self.screen == Screen::Profiles { Screen::Dashboard } else { Screen::Profiles };
                return;
            }
            _ => {}
        }

        match self.screen {
            Screen::Profiles => self.key_profiles(k),
            Screen::Dashboard => self.key_dashboard(k),
        }
    }

    fn key_profiles(&mut self, k: KeyEvent) {
        let n = self.store.profiles.len();
        match k.code {
            KeyCode::Up | KeyCode::Char('k') => self.sel = self.sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => if n > 0 { self.sel = (self.sel + 1).min(n - 1) },
            KeyCode::Home | KeyCode::Char('g') => self.sel = 0,
            KeyCode::End | KeyCode::Char('G') => self.sel = n.saturating_sub(1),
            KeyCode::Enter | KeyCode::Char('c') => if n > 0 { self.connect(self.sel) },
            KeyCode::Char('x') => self.disconnect(),
            KeyCode::Char('R') => self.renew_key(),
            KeyCode::Char('L') => self.popup = Popup::Health,
            KeyCode::Char('e') => self.popup = Popup::Engine,
            KeyCode::Char('u') => self.popup = Popup::Usage { view: 0, since: self.frame },
            KeyCode::Char('D') => self.popup = Popup::Dns { sel: 0, adding: None, reset_armed: false },
            KeyCode::Char('v') | KeyCode::Char('p') => match net::read_clipboard() {
                Some(t) => self.add_text(&t),
                None => self.toast("Clipboard tool not available (install wl-clipboard) — use Ctrl+Shift+V or [a]", true),
            },
            KeyCode::Char('m') => {
                // cycle: TUN + proxy → proxy only → TUN only → …
                let st = &mut self.store.settings;
                if !st.proxy.trim().is_empty() {
                    self.last_proxy_addr = st.proxy.trim().to_string();
                }
                let (tun, proxy) = match (st.tun, !st.proxy.trim().is_empty()) {
                    (true, true) => (false, true),
                    (false, _) => (true, false),
                    (true, false) => (true, true),
                };
                st.tun = tun;
                st.proxy = if proxy { self.last_proxy_addr.clone() } else { String::new() };
                let msg = match (tun, proxy) {
                    (true, true) => format!("Mode: TUN (whole system) + browser proxy {}", self.last_proxy_addr),
                    (false, _) => format!("Mode: proxy only on {} — no root needed", self.last_proxy_addr),
                    _ => "Mode: TUN only (no browser proxy)".to_string(),
                };
                self.save();
                self.toast(msg + " — reconnect to apply", false);
            }
            KeyCode::Char('N') => {
                let st = &mut self.store.settings;
                st.not_to_vpn = !st.not_to_vpn;
                let msg = if st.not_to_vpn {
                    format!("notToVPN on: {} bypass the tunnel — reconnect to apply", st.not_to_vpn_domains.join(", "))
                } else {
                    "notToVPN off: everything goes through the tunnel — reconnect to apply".to_string()
                };
                self.save();
                self.toast(msg, false);
            }
            KeyCode::Char('n') => self.open_white_list(false),
            KeyCode::Char('+') => self.open_white_list(true),
            KeyCode::Char('a') => {
                self.popup = Popup::Input {
                    kind: InputKind::AddUri,
                    title: " Add profile ".into(),
                    hint: "Paste a hy2:// link (Ctrl+Shift+V or Ctrl+V), Enter to save, Esc to cancel".into(),
                    buf: String::new(),
                }
            }
            KeyCode::Char('b') if n > 0 => {
                let p = &self.store.profiles[self.sel];
                let cur = match (p.up_mbps, p.down_mbps) {
                    (Some(u), Some(d)) => format!("{u} {d}"),
                    _ => String::new(),
                };
                self.popup = Popup::Input {
                    kind: InputKind::Bandwidth(self.sel),
                    title: " Bandwidth (Mbit/s) ".into(),
                    hint: "\"UP DOWN\", e.g. \"50 200\" = your real line speed. Empty = auto (BBR)".into(),
                    buf: cur,
                };
            }
            KeyCode::Char('r') if n > 0 => {
                self.popup = Popup::Input {
                    kind: InputKind::Rename(self.sel),
                    title: " Rename ".into(),
                    hint: "New name, Enter to save".into(),
                    buf: self.store.profiles[self.sel].name.clone(),
                }
            }
            KeyCode::Char('d') | KeyCode::Delete if n > 0 => {
                self.popup = Popup::Confirm {
                    text: format!("Delete \"{}\"?  [y/N]", self.store.profiles[self.sel].name),
                    idx: self.sel,
                }
            }
            _ => {}
        }
    }

    fn key_dashboard(&mut self, k: KeyEvent) {
        let scroll = |v: &mut usize, d: i64, max: usize| *v = (*v as i64 + d).clamp(0, max as i64) as usize;
        match k.code {
            KeyCode::Char('x') | KeyCode::Char('d') => self.disconnect(),
            KeyCode::Char('R') => self.renew_key(),
            KeyCode::Char('s') => self.start_speed_test(),
            KeyCode::Char('n') => self.open_white_list(false),
            KeyCode::Char('+') => self.open_white_list(true),
            KeyCode::Char('L') => self.popup = Popup::Health,
            KeyCode::Char('e') => self.popup = Popup::Engine,
            KeyCode::Char('u') => self.popup = Popup::Usage { view: 0, since: self.frame },
            KeyCode::Char('b') if matches!(self.tab, Tab::Connections | Tab::Dns) => self.bypass_top(),
            KeyCode::Char('D') => self.popup = Popup::Dns { sel: 0, adding: None, reset_armed: false },
            KeyCode::Char('r') => if let Some(i) = self.store.last_used { self.connect(i) },
            KeyCode::Char('i') => self.last_ip = None,
            KeyCode::Char('1') => self.tab = Tab::Overview,
            KeyCode::Char('2') => self.tab = Tab::Connections,
            KeyCode::Char('3') => self.tab = Tab::Dns,
            KeyCode::Char('4') => self.tab = Tab::Log,
            KeyCode::Right | KeyCode::Char('l') => self.tab = Tab::ALL[(self.tab.idx() + 1) % 4],
            KeyCode::Left | KeyCode::Char('h') => self.tab = Tab::ALL[(self.tab.idx() + 3) % 4],
            KeyCode::Char('o') => { self.only_open = !self.only_open; self.conn_scroll = 0; }
            KeyCode::Char('C') => match self.tab {
                Tab::Dns => { self.dns_log.clear(); self.dns_scroll = 0; }
                Tab::Connections => { self.traffic.conns.retain(|c| c.is_open()); self.conn_scroll = 0; }
                _ => { self.logs.clear(); self.log_scroll = 0; }
            },
            KeyCode::Up | KeyCode::Char('k') | KeyCode::PageUp => {
                let d = if k.code == KeyCode::PageUp { 15 } else { 1 };
                match self.tab {
                    Tab::Connections => scroll(&mut self.conn_scroll, d, self.traffic.conns.len()),
                    Tab::Dns => scroll(&mut self.dns_scroll, d, self.dns_log.len()),
                    _ => scroll(&mut self.log_scroll, d, self.logs.len()),
                }
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::PageDown => {
                let d = if k.code == KeyCode::PageDown { -15 } else { -1 };
                match self.tab {
                    Tab::Connections => scroll(&mut self.conn_scroll, d, self.traffic.conns.len()),
                    Tab::Dns => scroll(&mut self.dns_scroll, d, self.dns_log.len()),
                    _ => scroll(&mut self.log_scroll, d, self.logs.len()),
                }
            }
            KeyCode::End => { self.conn_scroll = 0; self.dns_scroll = 0; self.log_scroll = 0; }
            KeyCode::Esc => self.screen = Screen::Profiles,
            _ => {}
        }
    }

    /// [n] the white list; [+] straight to typing a site. An empty list
    /// opens ready to type.
    fn open_white_list(&mut self, add: bool) {
        let empty = self.store.settings.not_to_vpn_domains.is_empty();
        self.popup = Popup::Direct { sel: 0, adding: (add || empty).then(String::new) };
    }

    /// notToVPN white list manager.
    fn key_direct(&mut self, k: KeyEvent, mut sel: usize, adding: Option<String>) {
        let live = |app: &App| app.session.as_ref().and_then(|s| s.bypass.clone());
        if let Some(mut buf) = adding {
            match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    let mut added = vec![];
                    for tok in buf.split([',', ' ', ';', '\n']).map(str::trim).filter(|t| !t.is_empty()) {
                        if let Some(n) = crate::split::normalize(tok) {
                            if !self.store.settings.not_to_vpn_domains.iter().any(|d| crate::split::normalize(d).as_deref() == Some(n.as_str())) {
                                self.store.settings.not_to_vpn_domains.push(n.clone());
                                if let Some(b) = live(self) {
                                    b.add_pattern(&n);
                                }
                                added.push(n);
                            }
                        }
                    }
                    if !added.is_empty() {
                        self.store.settings.not_to_vpn = true;
                        sel = self.store.settings.not_to_vpn_domains.len() - 1;
                        self.save();
                        let how = if live(self).is_some() { "now direct" } else { "direct from the next connect" };
                        self.toast(format!("{} — {how}", added.join(", ")), false);
                    }
                }
                _ => {
                    edit(&mut buf, &k);
                    self.popup = Popup::Direct { sel, adding: Some(buf) };
                    return;
                }
            }
            self.popup = Popup::Direct { sel, adding: None };
            return;
        }
        let n = self.store.settings.not_to_vpn_domains.len();
        match k.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => return,
            KeyCode::Up | KeyCode::Char('k') => sel = sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => sel = (sel + 1).min(n.saturating_sub(1)),
            KeyCode::Char('a') | KeyCode::Insert => {
                self.popup = Popup::Direct { sel, adding: Some(String::new()) };
                return;
            }
            KeyCode::Char('d') | KeyCode::Delete if sel < n => {
                let gone = self.store.settings.not_to_vpn_domains.remove(sel);
                if let Some(b) = live(self) {
                    b.remove_pattern(&gone);
                }
                sel = sel.min(self.store.settings.not_to_vpn_domains.len().saturating_sub(1));
                self.save();
                self.toast(format!("{gone} goes through the VPN again"), false);
            }
            KeyCode::Char('N') | KeyCode::Char(' ') => {
                let st = &mut self.store.settings;
                st.not_to_vpn = !st.not_to_vpn;
                let on = st.not_to_vpn;
                self.save();
                self.toast(if on { "notToVPN on — reconnect to apply" } else { "notToVPN off — everything through the VPN after reconnect" }, false);
            }
            _ => {}
        }
        self.popup = Popup::Direct { sel, adding: None };
    }

    /// Save the DNS list and hand it to the running forwarder (no reconnect needed).
    fn apply_dns(&mut self) {
        self.save();
        let list = self.store.settings.dns.clone();
        let live = self.session.as_ref().and_then(|s| s.dns_server.as_ref()).map(|srv| srv.set_upstreams(&list)).is_some();
        if live {
            self.log(Level::Info, format!("DNS servers now: {} (applied live)", list.join(" → ")));
        }
    }

    fn key_dns(&mut self, k: KeyEvent, mut sel: usize, adding: Option<String>, reset_armed: bool) {
        // typing a new server
        if let Some(mut buf) = adding {
            match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    let mut added = vec![];
                    let mut bad = vec![];
                    for tok in buf.split([',', ' ', ';']).map(str::trim).filter(|t| !t.is_empty()) {
                        let lower = tok.to_lowercase();
                        if let Some((_, ips)) = crate::dns::PRESETS.iter().find(|(n, _)| *n == lower) {
                            added.extend(ips.iter().map(|s| s.to_string()));
                        } else if tok.parse::<std::net::IpAddr>().is_ok() {
                            added.push(tok.to_string());
                        } else {
                            bad.push(tok.to_string());
                        }
                    }
                    let list = &mut self.store.settings.dns;
                    let mut n = 0;
                    for a in added {
                        if !list.contains(&a) {
                            list.push(a);
                            n += 1;
                        }
                    }
                    if !bad.is_empty() {
                        self.toast(format!("not an IP address or known provider: {}", bad.join(", ")), true);
                    } else if n > 0 {
                        self.toast(format!("added {n} DNS server(s) at the end — move them up with K"), false);
                    }
                    if n > 0 {
                        sel = self.store.settings.dns.len() - 1;
                        self.apply_dns();
                    }
                }
                _ => {
                    edit(&mut buf, &k);
                    self.popup = Popup::Dns { sel, adding: Some(buf), reset_armed: false };
                    return;
                }
            }
            self.popup = Popup::Dns { sel, adding: None, reset_armed: false };
            return;
        }
        let n = self.store.settings.dns.len();
        let shift = k.modifiers.contains(KeyModifiers::SHIFT);
        let mut keep = true;
        let mut armed = false;
        match k.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => keep = false,
            KeyCode::Up if shift => self.dns_move(&mut sel, -1),
            KeyCode::Down if shift => self.dns_move(&mut sel, 1),
            KeyCode::Char('K') | KeyCode::Char('+') => self.dns_move(&mut sel, -1),
            KeyCode::Char('J') | KeyCode::Char('-') => self.dns_move(&mut sel, 1),
            KeyCode::Up | KeyCode::Char('k') => sel = sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => sel = (sel + 1).min(n.saturating_sub(1)),
            KeyCode::Char('a') | KeyCode::Insert => {
                self.popup = Popup::Dns { sel, adding: Some(String::new()), reset_armed: false };
                return;
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if n <= 1 {
                    self.toast("at least one DNS server is needed — add another first, or reset with r", true);
                } else if sel < n {
                    let gone = self.store.settings.dns.remove(sel);
                    sel = sel.min(self.store.settings.dns.len() - 1);
                    self.apply_dns();
                    self.toast(format!("removed {gone}"), false);
                }
            }
            KeyCode::Char('r') => {
                if reset_armed {
                    self.store.settings.dns = crate::dns::DEFAULT_SERVERS.iter().map(|s| s.to_string()).collect();
                    sel = 0;
                    self.apply_dns();
                    self.toast(format!("DNS servers reset to defaults: {}", crate::dns::DEFAULT_SERVERS.join(", ")), false);
                } else {
                    armed = true;
                    self.toast("press r again to reset DNS servers to defaults (1.1.1.1, 8.8.8.8)", false);
                }
            }
            KeyCode::Char('b') => {
                if !self.dns_benching {
                    self.dns_benching = true;
                    let tx = self.probe_tx.clone();
                    std::thread::spawn(move || { let _ = tx.send(Probe::DnsBench(crate::dns::bench_presets())); });
                }
            }
            KeyCode::Char('f') => {
                // the two fastest answering providers, both their addresses ordered by speed
                let best: Vec<String> = self.dns_bench.iter().filter(|(_, _, t)| t.is_some()).take(2).map(|(_, ip, _)| ip.clone()).collect();
                if best.is_empty() {
                    self.toast("press b first to test the providers", true);
                } else {
                    self.store.settings.dns = best.clone();
                    sel = 0;
                    self.apply_dns();
                    self.toast(format!("using the fastest: {}", best.join(" → ")), false);
                }
            }
            KeyCode::Char('t') => {
                if !self.dns_probing {
                    self.dns_probing = true;
                    let list = self.store.settings.dns.clone();
                    let tx = self.probe_tx.clone();
                    std::thread::spawn(move || {
                        let handles: Vec<_> = list.into_iter().map(|s| std::thread::spawn(move || { let t = crate::dns::probe(&s); (s, t) })).collect();
                        let res = handles.into_iter().filter_map(|h| h.join().ok()).collect();
                        let _ = tx.send(Probe::DnsTimes(res));
                    });
                }
            }
            _ => {}
        }
        if keep {
            self.popup = Popup::Dns { sel, adding: None, reset_armed: armed };
        }
    }

    fn dns_move(&mut self, sel: &mut usize, dir: i32) {
        let list = &mut self.store.settings.dns;
        let to = *sel as i32 + dir;
        if to < 0 || to as usize >= list.len() {
            return;
        }
        list.swap(*sel, to as usize);
        *sel = to as usize;
        self.apply_dns();
    }

    fn submit_input(&mut self, kind: InputKind, buf: String) {
        match kind {
            InputKind::AddUri => self.add_text(&buf),
            InputKind::Rename(i) => {
                let name = buf.trim();
                if !name.is_empty() {
                    self.store.profiles[i].name = name.to_string();
                    self.save();
                }
            }
            InputKind::Bandwidth(i) => {
                let nums: Vec<u32> = buf
                    .split(|c: char| !c.is_ascii_digit())
                    .filter_map(|x| x.parse().ok())
                    .filter(|x| *x > 0)
                    .collect();
                let p = &mut self.store.profiles[i];
                match nums.as_slice() {
                    [] => { p.up_mbps = None; p.down_mbps = None; }
                    [both] => { p.up_mbps = Some(*both); p.down_mbps = Some(*both); }
                    [u, d, ..] => { p.up_mbps = Some(*u); p.down_mbps = Some(*d); }
                }
                let msg = match (p.up_mbps, p.down_mbps) {
                    (Some(u), Some(d)) => format!("Bandwidth ↑{u} ↓{d} Mbit/s — reconnect to apply"),
                    _ => "Bandwidth: auto (BBR)".into(),
                };
                self.save();
                self.toast(msg, false);
            }
        }
    }
}

// ---------------------------------------------------------------- run loop

pub fn run(paths: Paths, store: Store, core_path: Option<PathBuf>, autoconnect: Option<usize>) -> Result<()> {
    let term_flag = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGHUP, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, Arc::clone(&term_flag))?;
    }

    let mut app = App::new(paths, store, core_path);
    app.xray_installed = crate::xray::version(&crate::xray::path(&app.paths));
    // the Xray engine needs Xray: the built-in one (or a download) right away;
    // a copy older than the built-in one is replaced
    let older = match (&app.xray_installed, crate::embedded::xray_version()) {
        (Some(have), Some(built)) => crate::embedded::newer(built, have),
        _ => false,
    };
    if app.store.settings.engine == "xray" && (app.xray_installed.is_none() || older) {
        if crate::embedded::xray_version().is_some() {
            // ~1 s, before the first connect: no race with it
            match crate::embedded::extract_xray(&app.paths) {
                Ok(p) => app.xray_installed = crate::xray::version(&p),
                Err(e) => app.log(Level::Warn, format!("built-in Xray: {e:#}")),
            }
        } else {
            app.start_xray_install();
        }
    }
    app.usage = crate::extras::Usage::load(app.paths.data_dir.join("usage.tsv"));
    // start from a clean network: leftovers of crashes or of a closed CyberVPN
    if crate::store::is_root() {
        let tun = app.store.settings.tun_name.clone();
        for m in net::network_reset(&tun) {
            app.log(Level::Warn, m);
        }
    }
    if app.core_path.is_none() {
        app.toast("Hysteria core not found — quit and run: hy2tui install-core", true);
    }
    if app.store.settings.user_id.is_empty() {
        app.store.settings.user_id = crate::store::new_uuid(); // made once, kept forever
        app.save();
    }
    // first run: this computer's own key from the SocioCyberneering server
    let want_connect = autoconnect.is_some() || app.store.profiles.is_empty();
    if app.store.settings.auto_key && app.store.managed().is_none() {
        app.request_key(false, want_connect);
    } else if app.store.profiles.is_empty() {
        app.toast("No profiles yet: copy a hy2:// link and press [v]", false);
    }

    let mut terminal = ui::setup_terminal()?;
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        ui::restore_terminal_raw();
        prev_hook(info);
    }));

    if let Some(i) = autoconnect.filter(|_| !app.key_busy) {
        if i < app.store.profiles.len() {
            app.sel = i;
            app.connect(i);
        }
    }

    let res = (|| -> Result<()> {
        while !app.quit && !term_flag.load(Ordering::Relaxed) {
            app.tick();
            terminal.draw(|f| ui::draw(f, &app))?;
            if event::poll(Duration::from_millis(70))? {
                match event::read()? {
                    Event::Key(k) => app.on_key(k),
                    Event::Paste(t) => app.on_paste(t),
                    _ => {}
                }
            }
        }
        Ok(())
    })();

    app.disconnect(); // kills core, restores DNS + sysctl
    ui::restore_terminal(&mut terminal)?;
    res
}

/// Start the one-per-connection UDP check (after the tunnel is up).
fn sess_udp_check(tx: &Sender<Probe>, done: &mut bool) -> bool {
    if *done {
        return false;
    }
    *done = true;
    let tx = tx.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1200));
        let _ = tx.send(Probe::Udp(crate::dns::udp_works()));
    });
    true
}

/// Text field editing that works in every terminal: Backspace (also sent as
/// Ctrl+H or DEL by some terminals), Delete, Ctrl+W (word), Ctrl+U (all),
/// Ctrl+V (clipboard), typing. Returns true when the key was used.
pub fn edit(buf: &mut String, k: &KeyEvent) -> bool {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    match k.code {
        KeyCode::Backspace | KeyCode::Delete => { buf.pop(); }
        KeyCode::Char('h') if ctrl => { buf.pop(); }
        KeyCode::Char('\u{7f}') | KeyCode::Char('\u{8}') => { buf.pop(); }
        KeyCode::Char('w') if ctrl => {
            let t = buf.trim_end().len();
            buf.truncate(t);
            let cut = buf.rfind([' ', ',', '/', '.']).map(|i| i + 1).unwrap_or(0);
            buf.truncate(cut);
        }
        KeyCode::Char('u') if ctrl => buf.clear(),
        KeyCode::Char('v') if ctrl => {
            if let Some(c) = net::read_clipboard() {
                buf.push_str(c.trim());
            }
        }
        KeyCode::Char(c) if !ctrl => buf.push(c),
        _ => return false,
    }
    true
}
