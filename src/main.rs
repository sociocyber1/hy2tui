//! hy2tui — Hysteria2 full-system VPN (TUN) with a btop-like terminal UI.

mod api;
mod app;
mod core;
mod dns;
mod traffic;
mod download;
mod embedded;
mod extras;
mod mixed;
mod split;
mod net;
mod store;
mod ui;
mod uri;
mod xray;
mod updater;

use anyhow::{bail, Result};
use std::io::Write;
use std::os::unix::process::CommandExt;
use store::{is_root, Paths, Store};

const HELP: &str = "\
hy2tui — Hysteria2 VPN in your terminal (TUN mode, all traffic)

USAGE
  hy2tui                   open the TUI (asks for sudo when TUN mode is on)
  hy2tui connect [N]       open the TUI and connect to profile N (default: last used)
  hy2tui --proxy-only      switch to proxy-only mode (no root): browsers use
                           SOCKS5/HTTP 127.0.0.1:2080, nothing else changes
  hy2tui update [direct]   download the newest hysteria and Xray cores now
                           (direct: around the VPN, straight over Wi-Fi)
                           (connected, hy2tui also does it in the background)
  hy2tui plain [xray] [N]  A/B test for calls: the bare core in TUN mode,
                           without hy2tui's DNS, rules and watchdog;
                           xray = exactly the phone's (v2rayNG) setup
  hy2tui add [LINK…]       add hy2:// links (no args = read clipboard)
  hy2tui list              list profiles
  hy2tui install-core [-j N] [--proxy URL] [--force] [--embedded]
                           download/update the hysteria core: parallel streams,
                           continues after a broken connection or Ctrl-C;
                           --embedded = use the core built into hy2tui (offline)
  hy2tui reset             clean up after crashes / a closed CyberVPN: DNS,
                           leftover TUN devices and routes (also runs automatically)
  hy2tui key               get a fresh key for this computer from the server
  hy2tui id                show this computer's id (USER_ID)
  hy2tui direct add D…     sites that skip the VPN (notToVPN), e.g. ozon.ru kz
  hy2tui direct rm D…      remove them again
  hy2tui direct list       show the list
  hy2tui help

Config: ~/.config/hy2tui/config.toml
";

/// TUN, routes and resolv.conf need root: re-run ourselves through sudo,
/// keeping the environment (Wayland/X11 clipboard variables).
fn elevate() -> Result<()> {
    if is_root() {
        return Ok(());
    }
    eprintln!("hy2tui needs root for TUN mode — asking sudo…");
    let exe = std::env::current_exe()?;
    let err = std::process::Command::new("sudo")
        .arg("-E")
        .arg(exe)
        .args(std::env::args_os().skip(1))
        .exec();
    bail!("cannot run sudo: {err}")
}

fn ensure_core(paths: &Paths, store: &Store) -> Result<Option<std::path::PathBuf>> {
    if let Some(p) = core::find_core(paths, &store.settings) {
        return Ok(Some(p));
    }
    // built-in core: no network needed
    if let Some(v) = embedded::version() {
        match embedded::extract(paths) {
            Ok(p) => {
                eprintln!("Using the built-in hysteria core {v}");
                return Ok(Some(p));
            }
            Err(e) => eprintln!("built-in core: {e:#}"),
        }
    }
    print!("Hysteria core not found. Download the official one from GitHub now? [Y/n] ");
    std::io::stdout().flush()?;
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans)?;
    if ans.trim().is_empty() || ans.trim().eq_ignore_ascii_case("y") {
        match core::install_core(paths, &core::InstallOpts::default()) {
            Ok(p) => return Ok(Some(p)),
            Err(e) => eprintln!("install failed: {e:#}"),
        }
    }
    Ok(None)
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths = Paths::detect();
    match args.first().map(String::as_str) {
        Some("help") | Some("-h") | Some("--help") => print!("{HELP}"),
        Some("add") => {
            let text = if args.len() > 1 {
                args[1..].join(" ")
            } else {
                net::read_clipboard().ok_or_else(|| anyhow::anyhow!("clipboard empty/unavailable; pass the link as an argument"))?
            };
            let mut store = Store::load(&paths)?;
            let (ok, bad) = store.add_from_text(&text);
            if !ok.is_empty() { store.save(&paths)?; }
            for n in &ok { println!("added: {n}"); }
            for e in &bad { eprintln!("skipped: {e}"); }
            if ok.is_empty() { bail!("no valid hy2:// link found"); }
        }
        Some("id") => {
            let mut store = Store::load(&paths)?;
            if store.settings.user_id.is_empty() {
                store.settings.user_id = store::new_uuid();
                store.save(&paths)?;
            }
            println!("{}", store.settings.user_id);
        }
        Some("key") => {
            let mut store = Store::load(&paths)?;
            if store.settings.user_id.is_empty() {
                store.settings.user_id = store::new_uuid();
            }
            let st = store.settings.clone();
            let k = if store.managed().is_some() {
                api::recreate(&st.api_url, &st.api_key, &st.user_id).or_else(|_| api::create(&st.api_url, &st.api_key, &st.user_id))?
            } else {
                api::obtain(&st.api_url, &st.api_key, &st.user_id)?
            };
            let i = store.set_managed(&k.url);
            store.last_used = Some(i);
            store.save(&paths)?;
            println!("fresh key saved as profile {} ({})", i + 1, store.profiles[i].name);
        }
        Some("direct") => {
            let mut store = Store::load(&paths)?;
            let list = &mut store.settings.not_to_vpn_domains;
            match args.get(1).map(String::as_str) {
                Some("add") => {
                    for d in &args[2..] {
                        match split::normalize(d) {
                            Some(n) if !list.contains(&n) => { list.push(n.clone()); println!("added: {n}"); }
                            Some(n) => println!("already there: {n}"),
                            None => eprintln!("skipped: {d}"),
                        }
                    }
                    store.settings.not_to_vpn = true;
                    store.save(&paths)?;
                    println!("notToVPN is on — applies on the next connect (or press b on a site in hy2tui)");
                }
                Some("rm") | Some("remove") => {
                    let gone: Vec<String> = args[2..].iter().filter_map(|d| split::normalize(d)).collect();
                    list.retain(|x| !gone.contains(x) && !gone.contains(&split::normalize(x).unwrap_or_default()));
                    store.save(&paths)?;
                    println!("removed: {}", gone.join(", "));
                }
                _ => {
                    println!("notToVPN is {}", if store.settings.not_to_vpn { "on" } else { "off" });
                    for d in &store.settings.not_to_vpn_domains {
                        println!("  {d}");
                    }
                }
            }
        }
        Some("list") => {
            let store = Store::load(&paths)?;
            for (i, p) in store.profiles.iter().enumerate() {
                let addr = uri::Hy2Uri::parse(&p.uri).map(|u| format!("{}:{}", u.host, u.ports)).unwrap_or_else(|e| e.to_string());
                println!("{:>2}  {:<40} {}", i + 1, p.name, addr);
            }
            if store.profiles.is_empty() { println!("no profiles — copy a hy2:// link and run: hy2tui add"); }
        }
        Some("install-core") => {
            let mut o = core::InstallOpts::default();
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-j" | "--jobs" => o.jobs = it.next().and_then(|v| v.parse().ok()).ok_or_else(|| anyhow::anyhow!("-j needs a number"))?,
                    "--proxy" => o.proxy = Some(it.next().cloned().ok_or_else(|| anyhow::anyhow!("--proxy needs a URL"))?),
                    "--base" => o.base = it.next().cloned().ok_or_else(|| anyhow::anyhow!("--base needs a URL"))?,
                    "-f" | "--force" => o.force = true,
                    "--embedded" => {
                        let p = embedded::extract(&paths)?;
                        println!("built-in core {} installed: {}", embedded::version().unwrap_or("?"), p.display());
                        return Ok(());
                    }
                    x => bail!("unknown option {x}"),
                }
            }
            if let Err(e) = core::install_core(&paths, &o) {
                if let Some(v) = embedded::version() {
                    bail!("{e:#}\n\nDownload failed. This hy2tui has the core {v} built in — install it with:\n  hy2tui install-core --embedded");
                }
                return Err(e);
            }
        }
        Some("restore") | Some("reset") => {
            elevate()?;
            let store = Store::load(&paths).unwrap_or_default();
            let log = net::network_reset(&store.settings.tun_name);
            if log.is_empty() {
                println!("network is clean — nothing to reset");
            }
            for l in log {
                println!("{l}");
            }
        }
        Some("update") => {
            // both cores now (the TUI also does this in the background)
            // "hy2tui update direct" = around the VPN (noVPN)
            let dl = updater::Dl { via_vpn: args.get(1).map(String::as_str) != Some("direct"), progress: None };
            for (name, r) in [("hysteria", updater::update_hysteria(&paths, &dl)), ("Xray", updater::update_xray(&paths, &dl))] {
                match r {
                    Ok(Some(v)) => println!("{name}: updated to {v} (sha256 ok)"),
                    Ok(None) => println!("{name}: up to date"),
                    Err(e) => println!("{name}: {e:#}"),
                }
            }
        }
        Some("plain") => {
            // A/B test: the bare hysteria core in TUN mode with nothing of
            // hy2tui around it — no DNS forwarder, no QUIC/notToVPN rules,
            // no watchdog. If calls work here but not in hy2tui, it's us.
            // "hy2tui plain xray": the phone's setup (Xray, v2rayNG config)
            elevate()?;
            let store = Store::load(&paths)?;
            let use_xray = args.iter().any(|a| a == "xray");
            let idx = args.iter().skip(1).find_map(|n| n.parse::<usize>().ok()).map(|n| n.saturating_sub(1)).or(store.last_used).unwrap_or(0);
            let Some(profile) = store.profiles.get(idx).cloned() else { bail!("no profile #{} (hy2tui list)", idx + 1) };
            let uri = uri::Hy2Uri::parse(&profile.uri)?;
            let ips = net::resolve(&uri.host)?;
            let mut s = store.settings.clone();
            s.tun = true;
            let (core_path, cfg) = if use_xray {
                let bin = xray::path(&paths);
                if xray::version(&bin).is_none() {
                    embedded::extract_xray(&paths)?;
                }
                let port = uri.ports.split([',', '-']).next().and_then(|p| p.trim().parse().ok()).unwrap_or(443);
                let pin = if uri.insecure && uri.pin_sha256.is_none() { Some(xray::quic_cert_sha256(ips[0], port, uri.sni_or_host())?) } else { None };
                (bin, xray::build_config(&profile, &uri, &s, &ips[0], None, pin.as_deref()))
            } else {
                let Some(c) = ensure_core(&paths, &store)? else { bail!("no hysteria core") };
                (c, core::build_config(&profile, &uri, &s, &ips, None))
            };
            let cfg_path = core::write_config(&cfg)?;
            let dns = net::DnsGuard::apply(&["1.1.1.1".to_string(), "8.8.8.8".to_string()])
                .map_err(|e| eprintln!("warning: cannot set DNS ({e}); keeping the system DNS"))
                .ok();
            // hy2tui hides IPv6 when the server has none; the bare core
            // doesn't, so apps would try IPv6 into a dead end and hang.
            // Switch IPv6 off for the test, back on afterwards.
            let v6keys = ["net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.default.disable_ipv6"];
            let v6old: Vec<(String, String)> = v6keys.iter().filter_map(|k| {
                let p = format!("/proc/sys/{}", k.replace('.', "/"));
                std::fs::read_to_string(p).ok().map(|v| (k.to_string(), v.trim().to_string()))
            }).collect();
            net::restore_sysctl(&v6keys.iter().map(|k| (k.to_string(), "1".to_string())).collect::<Vec<_>>());
            eprintln!("plain mode: bare {} core, profile \"{}\", DNS 1.1.1.1 through the tunnel, IPv6 off for the test.", if use_xray { "Xray (v2rayNG config)" } else { "hysteria" }, profile.name);
            eprintln!("Try the Discord call now. Ctrl+C to stop (DNS is restored).\n");
            unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN); }
            let mut cmd = std::process::Command::new(&core_path);
            if use_xray {
                cmd.args(["run", "-c"]).arg(&cfg_path);
            } else {
                cmd.args(["client", "-c"]).arg(&cfg_path).env("HYSTERIA_DISABLE_UPDATE_CHECK", "true");
            }
            unsafe {
                cmd.pre_exec(|| {
                    libc::signal(libc::SIGINT, libc::SIG_DFL);
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    Ok(())
                });
            }
            let mut child = cmd.spawn()?;
            // Xray only makes the TUN: route into it (hysteria routes by itself)
            let routes = if use_xray {
                let (mut v4, mut v6): (Vec<String>, Vec<String>) = (vec![], vec![]);
                if s.bypass_lan {
                    v4.extend(core::LAN_V4.iter().map(|x| x.to_string()));
                    v6.extend(core::LAN_V6.iter().map(|x| x.to_string()));
                }
                match xray::Routes::up(&s.tun_name, &ips, &v4, &v6) {
                    Ok(r) => Some(r),
                    Err(e) => { eprintln!("{e:#}"); let _ = child.kill(); None }
                }
            } else {
                None
            };
            let st = child.wait();
            drop(routes);
            drop(dns);
            net::restore_sysctl(&v6old);
            let _ = std::fs::remove_file(&cfg_path);
            eprintln!("\nstopped ({}); DNS and IPv6 restored", st.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string()));
        }
        Some("connect") | Some("--proxy-only") | None => {
            let mut store = Store::load(&paths)?;
            if args.iter().any(|a| a == "--proxy-only") {
                store.settings.tun = false;
                if store.settings.proxy.trim().is_empty() {
                    store.settings.proxy = "127.0.0.1:2080".into();
                }
                store.save(&paths)?;
                eprintln!("proxy-only mode: SOCKS5/HTTP on {} (saved; press m in hy2tui to change)", store.settings.proxy);
            }
            // only TUN needs root; proxy-only runs as your user
            if store.settings.tun {
                elevate()?;
            }
            let auto = if args.first().map(String::as_str) == Some("connect") {
                match args.get(1).and_then(|n| n.parse::<usize>().ok()) {
                    Some(n) if n >= 1 => Some(n - 1),
                    _ => store.last_used.or(Some(0)),
                }
            } else {
                None
            };
            let core = ensure_core(&paths, &store)?;
            app::run(paths, store, core, auto)?;
        }
        Some(other) => {
            eprint!("unknown command '{other}'\n\n{HELP}");
            std::process::exit(2);
        }
    }
    Ok(())
}
