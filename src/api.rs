//! SocioCyberneering key API: every computer has its own id (USER_ID, a
//! UUID made once). On the first run hy2tui asks the API for a key; when the
//! key stops working (server rebuilt, port changed…) it asks for a fresh one.
//! Calls go straight out (the tunnel is down when we need a new key).

use anyhow::{bail, Context, Result};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Key {
    pub url: String,
}

fn call(base: &str, api_key: &str, path: &str, body: serde_json::Value) -> Result<Key> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .no_proxy() // never through our own (possibly dead) tunnel proxy
            .user_agent(concat!("hy2tui/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let base = base.trim_end_matches('/');
        // https first; the API also answers on http
        let mut urls = vec![format!("{base}{path}")];
        if let Some(rest) = base.strip_prefix("https://") {
            urls.push(format!("http://{rest}{path}"));
        }
        let mut last = String::new();
        for u in urls {
            let req = client.post(&u).header("X-API-Key", api_key).header("Content-Type", "application/json").body(body.to_string());
            match req.send().await {
                Ok(r) => {
                    let st = r.status();
                    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap_or_default()).unwrap_or_default();
                    if v["success"] == true {
                        if let Some(link) = v["hysteria2_url"].as_str() {
                            return Ok(Key { url: link.to_string() });
                        }
                        last = "answer has no hysteria2_url".into();
                    } else {
                        last = format!("HTTP {st}: {}", v["error"].as_str().or(v["msg"].as_str()).unwrap_or("refused"));
                    }
                }
                Err(e) => last = format!("{e}"),
            }
        }
        bail!("key API: {last}")
    })
}

/// First run: a key for this computer.
pub fn create(base: &str, api_key: &str, user_id: &str) -> Result<Key> {
    call(base, api_key, "/api/create-client", serde_json::json!({ "email": user_id, "days": 0 })).context("create key")
}

/// The key stopped working: a fresh one (new password/port).
pub fn recreate(base: &str, api_key: &str, user_id: &str) -> Result<Key> {
    call(base, api_key, "/api/recreate-client", serde_json::json!({ "email": user_id })).context("re-create key")
}

/// Create, and if this id already exists on the server, re-create instead.
pub fn obtain(base: &str, api_key: &str, user_id: &str) -> Result<Key> {
    create(base, api_key, user_id).or_else(|_| recreate(base, api_key, user_id))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    /// A fake key API: create answers once per id, recreate always.
    #[test]
    fn create_then_recreate() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut n = 0;
            for s in l.incoming().flatten() {
                let mut s = s;
                let mut b = vec![0u8; 4096];
                let k = s.read(&mut b).unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..k]).to_string();
                assert!(req.contains("X-API-Key: k1") || req.contains("x-api-key: k1"), "{req}");
                n += 1;
                let port = 33000 + n;
                let body = if req.contains("/api/create-client") && n > 1 {
                    r#"{"success":false,"msg":"client exists"}"#.to_string()
                } else {
                    format!(r#"{{"success":true,"password":"pw{n}","hysteria2_url":"hysteria2://pw{n}@vpn.test:{port}?obfs=salamander&obfs-password=o&sni=vpn.test&alpn=h3#cybervpn-ID-ID"}}"#)
                };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let base = format!("http://127.0.0.1:{port}");
        let k = super::create(&base, "k1", "ID").unwrap();
        assert!(k.url.contains("vpn.test:33001"));
        // create again fails → obtain falls back to recreate
        let k = super::obtain(&base, "k1", "ID").unwrap();
        assert!(k.url.contains("vpn.test:33003"), "{}", k.url);
        let u = crate::uri::Hy2Uri::parse(&k.url).unwrap();
        assert_eq!(u.host, "vpn.test");
        // the store keeps exactly one managed key, replaced in place
        let mut st = crate::store::Store::default();
        st.add_from_text("hy2://mine@my.host:443#Mine");
        assert_eq!(st.set_managed("hysteria2://a@vpn.test:1#cybervpn-x"), 0);
        assert_eq!(st.set_managed(&k.url), 0);
        assert_eq!(st.profiles.len(), 2);
        assert!(st.profiles[0].managed && st.profiles[0].uri.contains("33003"));
        assert_eq!(crate::store::new_uuid().len(), 36);
    }
}
