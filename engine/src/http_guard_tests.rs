//! Wire-level tests for the browser guard (augmem 0.3.2): real `Store`, real sockets, the real `handle_with_policy`
//! with the real route table and a hash encoder behind /save, so "writes nothing" means the node count stays 0 and
//! "writes" means a node is really there. wire.rs declares this module:
//!     #[cfg(test)] #[path = "http_guard_tests.rs"] mod http_guard_tests;
//!
//! Requirement map (v0.3.1 browser guard review, H2)
//!   cross-origin text/plain POST /save writes ... cross_origin_text_plain_save_writes_nothing
//!   DNS-rebinding Host reads /node and /context . rebinding_host_reads_nothing
//!   no CORS allow headers, no preflight ......... no_cors_headers_and_preflight_is_refused
//!   writes need application/json ................ writes_need_application_json_even_without_an_origin
//!   the honest client still works ............... the_sdk_shaped_save_and_reads_still_work
//!   token mode ................................... a_token_does_not_let_a_foreign_origin_in

use super::save_reply_tests::{fresh_started_store, serial, set_resident};
use super::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, RwLock};

const SECRET_TEXT: &str = "the vault code is blue-heron-7731";

struct Rig {
    store: Arc<Mutex<Store>>,
    idx: Arc<RwLock<Option<Served>>>,
    dir: std::path::PathBuf,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        let (store, idx, dir) = fresh_started_store(tag);
        set_resident(Some(crate::encode::HashEncoder::new(16)));
        Rig { store, idx, dir }
    }

    fn nodes(&self) -> usize {
        self.store
            .lock()
            .unwrap()
            .node_ids()
            .map(|v| v.len())
            .unwrap_or(0)
    }

    /// One request over a real socket. `req` gets the listening port to fill its Host / Origin.
    fn send(
        &self,
        policy: crate::http_auth::BindPolicy,
        req: impl FnOnce(u16) -> String,
    ) -> (u16, String) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (store, idx) = (Arc::clone(&self.store), Arc::clone(&self.idx));
        let rb = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let th = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let _ = handle_with_policy(&store, &idx, s, None, &rb, &policy);
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(req(port).as_bytes()).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        th.join().unwrap();
        let code = out
            .strip_prefix("HTTP/1.1 ")
            .and_then(|r| r.get(..3))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, out)
    }

    fn open(&self, req: impl FnOnce(u16) -> String) -> (u16, String) {
        self.send(crate::http_auth::BindPolicy::loopback_default(), req)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        set_resident(None);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn post(path: &str, headers: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn save_body(text: &str) -> String {
    serde_json::json!({"namespace": "guard", "content": text}).to_string()
}

fn get(path: &str, headers: &str) -> String {
    format!("GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n")
}

fn body_of(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("")
}

#[test]
fn the_sdk_shaped_save_and_reads_still_work() {
    let _g = serial();
    let rig = Rig::new("guard-honest");
    let (c, r) = rig.open(|p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nContent-Type: application/json\r\n"),
            &save_body(SECRET_TEXT),
        )
    });
    assert_eq!(c, 200, "{r}");
    assert_eq!(rig.nodes(), 1);
    let id = serde_json::from_str::<serde_json::Value>(body_of(&r)).unwrap()["id"]
        .as_u64()
        .unwrap();
    for host in ["127.0.0.1:{p}", "localhost:{p}", "[::1]:{p}", "127.0.0.1"] {
        let (c, r) = rig.open(|p| {
            get(
                &format!("/node/{id}"),
                &format!("Host: {}\r\n", host.replace("{p}", &p.to_string())),
            )
        });
        assert_eq!(c, 200, "{host}: {r}");
        assert!(body_of(&r).contains("blue-heron-7731"), "{host}");
    }
    // a same-origin browser page (own Origin) is served too
    let (c, _) = rig.open(|p| {
        get(
            "/alive",
            &format!("Host: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:{p}\r\n"),
        )
    });
    assert_eq!(c, 200);
}

#[test]
fn cross_origin_text_plain_save_writes_nothing() {
    let _g = serial();
    let rig = Rig::new("guard-csrf");
    // the exact request a web page can send without a preflight
    let (c, r) = rig.open(|p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\nContent-Type: text/plain\r\n"),
            &save_body("planted by a web page"),
        )
    });
    assert_eq!(c, 403, "{r}");
    assert_eq!(rig.nodes(), 0, "a refused write must leave nothing");
    // an own-looking Origin of another port is just as foreign
    let (c, _) = rig.open(|p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Type: text/plain\r\n", p ^ 1),
            &save_body("planted from another local port"),
        )
    });
    assert_eq!(c, 403);
    assert_eq!(rig.nodes(), 0);
}

#[test]
fn writes_need_application_json_even_without_an_origin() {
    let _g = serial();
    let rig = Rig::new("guard-ct");
    for ct in [
        "Content-Type: text/plain\r\n",
        "",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        "Content-Type: application/jsonp\r\n",
    ] {
        let (c, r) = rig.open(|p| {
            post(
                "/save",
                &format!("Host: 127.0.0.1:{p}\r\n{ct}"),
                &save_body("no json type"),
            )
        });
        assert_eq!(c, 415, "{ct:?}: {r}");
        assert!(
            r.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"),
            "{r}"
        );
    }
    assert_eq!(rig.nodes(), 0);
    let (c, r) = rig.open(|p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nContent-Type: application/json; charset=utf-8\r\n"),
            &save_body("with a charset"),
        )
    });
    assert_eq!(c, 200, "{r}");
    assert_eq!(rig.nodes(), 1);
    // the other POST routes sit behind the same gate (they refuse before the route runs)
    for path in [
        "/ingest",
        "/context",
        "/relations-load",
        "/prune",
        "/retire",
        "/lock",
        "/channels",
    ] {
        let (c, r) = rig.open(|p| {
            post(
                path,
                &format!("Host: 127.0.0.1:{p}\r\nContent-Type: text/plain\r\n"),
                "{}",
            )
        });
        assert_eq!(c, 415, "{path}: {r}");
    }
}

#[test]
fn rebinding_host_reads_nothing() {
    let _g = serial();
    let rig = Rig::new("guard-rebind");
    let (c, r) = rig.open(|p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nContent-Type: application/json\r\n"),
            &save_body(SECRET_TEXT),
        )
    });
    assert_eq!(c, 200, "{r}");
    let id = serde_json::from_str::<serde_json::Value>(body_of(&r)).unwrap()["id"]
        .as_u64()
        .unwrap();
    for host in [
        "evil.example:{p}",
        "evil.example",
        "127.0.0.1.evil.example:{p}",
        "0.0.0.0:{p}",
        "",
    ] {
        for path in [
            format!("/node/{id}"),
            "/context?q=vault&k=3".to_string(),
            "/query?q=vault&k=3".to_string(),
            "/census".to_string(),
        ] {
            let (c, r) = rig.open(|p| {
                let h = host.replace("{p}", &p.to_string());
                // the attacker's page is on that name, so its Origin is that name too
                let o = if h.is_empty() {
                    String::new()
                } else {
                    format!("Origin: http://{h}\r\n")
                };
                get(&path, &format!("Host: {h}\r\n{o}"))
            });
            assert!(c == 400 || c == 403, "{host:?} {path}: {c} {r}");
            assert!(!r.contains("blue-heron"), "{host:?} {path} leaked: {r}");
        }
    }
    // no Host at all on HTTP/1.1
    let (c, r) = rig.open(|_| "GET /census HTTP/1.1\r\nConnection: close\r\n\r\n".to_string());
    assert_eq!(c, 400, "{r}");
}

#[test]
fn no_cors_headers_and_preflight_is_refused() {
    let _g = serial();
    let rig = Rig::new("guard-cors");
    let (c, r) = rig.open(|p| {
        format!(
            "OPTIONS /save HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type\r\nConnection: close\r\n\r\n"
        )
    });
    assert_eq!(c, 403, "{r}");
    for req in [
        Box::new(|p: u16| {
            get(
                "/alive",
                &format!("Host: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:{p}\r\n"),
            )
        }) as Box<dyn FnOnce(u16) -> String>,
        Box::new(|p: u16| {
            get(
                "/alive",
                &format!("Host: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\n"),
            )
        }),
        Box::new(|p: u16| {
            post(
                "/save",
                &format!("Host: 127.0.0.1:{p}\r\nContent-Type: text/plain\r\n"),
                "{}",
            )
        }),
    ] {
        let (_, r) = rig.open(req);
        assert!(!r.to_ascii_lowercase().contains("access-control-"), "{r}");
    }
    assert_eq!(rig.nodes(), 0);
}

#[test]
fn a_token_does_not_let_a_foreign_origin_in() {
    let _g = serial();
    let rig = Rig::new("guard-token");
    let secret = "deadbeefcafebabe0123456789abcdef";
    let tok = Arc::new(crate::http_auth::HttpAuthToken::from_raw(secret).unwrap());
    let policy =
        crate::http_auth::BindPolicy::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(tok)).unwrap();
    let (c, r) = rig.send(policy.clone(), |p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nAuthorization: Bearer {secret}\r\n"),
            &save_body("token holder on a foreign page"),
        )
    });
    assert_eq!(c, 403, "{r}");
    assert_eq!(rig.nodes(), 0);
    let (c, r) = rig.send(policy, |p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nContent-Type: application/json\r\nAuthorization: Bearer {secret}\r\n"),
            &save_body("honest token client"),
        )
    });
    assert_eq!(c, 200, "{r}");
    assert_eq!(rig.nodes(), 1);
}

// ---- 0.3.2 delta: whitespace before the colon, and the refusal drain --------------------------------------------

#[test]
fn whitespace_before_the_colon_is_a_400_and_never_reaches_a_route() {
    let _g = serial();
    let rig = Rig::new("guard-ows");
    for line in [
        "Host : 127.0.0.1:{p}",
        "Host\t: 127.0.0.1:{p}",
        "Ho st: 127.0.0.1:{p}",
    ] {
        let (c, r) = rig.open(|p| {
            get(
                "/alive",
                &format!("{}\r\n", line.replace("{p}", &p.to_string())),
            )
        });
        assert_eq!(c, 400, "{line:?}: {r}");
        // the same line next to a good Host must not slip through either
        let (c, r) = rig.open(|p| {
            get(
                "/alive",
                &format!(
                    "Host: 127.0.0.1:{p}\r\n{}\r\n",
                    line.replace("{p}", &p.to_string())
                ),
            )
        });
        assert_eq!(c, 400, "{line:?} beside a good Host: {r}");
    }
    // a space-padded name on a write can not smuggle the JSON type either, and nothing is written
    let (c, r) = rig.open(|p| {
        post(
            "/save",
            &format!("Host: 127.0.0.1:{p}\r\nContent-Type : application/json\r\n"),
            &save_body("never written"),
        )
    });
    assert_eq!(c, 400, "{r}");
    assert_eq!(rig.nodes(), 0);
    // and a clean request still works
    let (c, r) = rig.open(|p| get("/alive", &format!("Host: 127.0.0.1:{p}\r\n")));
    assert_eq!(c, 200, "{r}");
}

fn timed(rig: &Rig, req: impl FnOnce(u16) -> String) -> (u16, String, std::time::Duration) {
    let t = std::time::Instant::now();
    let (c, r) = rig.open(req);
    (c, r, t.elapsed())
}

// The client below never half-closes (it sends the request, then reads), like a keep-alive HTTP client.
#[test]
fn a_refusal_does_not_wait_when_nothing_more_is_coming() {
    let _g = serial();
    let rig = Rig::new("guard-nowait");
    // refused GET, no body at all
    let (c, r, t) = timed(&rig, |p| {
        format!("GET /alive HTTP/1.1\r\nHost: evil.example:{p}\r\n\r\n")
    });
    assert_eq!(c, 403, "{r}");
    assert!(
        t < std::time::Duration::from_millis(100),
        "refused GET took {t:?}"
    );
    // refused POST whose whole declared body has already arrived
    let body = save_body("not written");
    let (c, r, t) = timed(&rig, |p| {
        format!(
            "POST /save HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    });
    assert_eq!(c, 415, "{r}");
    assert!(
        t < std::time::Duration::from_millis(100),
        "refused POST took {t:?}"
    );
    assert_eq!(rig.nodes(), 0);
}

#[test]
fn a_refusal_still_delivers_its_answer_when_a_big_body_is_in_flight() {
    let _g = serial();
    let rig = Rig::new("guard-bigbody");
    let big = "x".repeat(600 * 1024);
    let (c, r) = rig.open(|p| {
        format!("POST /save HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{big}", big.len())
    });
    assert_eq!(
        c,
        415,
        "the 415 must survive the unread body (no RST): {}",
        &r[..r.len().min(200)]
    );
    assert_eq!(rig.nodes(), 0);
}

// The body arrives in pieces AFTER the server has decided to refuse: a server that closes at once answers the next
// piece with RST, and the client then loses the 415 it was about to read. Reading the declared body prevents that.
#[test]
fn a_refusal_survives_a_body_that_keeps_arriving_after_it() {
    let _g = serial();
    let rig = Rig::new("guard-slowbody");
    let policy = crate::http_auth::BindPolicy::loopback_default();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (store, idx) = (Arc::clone(&rig.store), Arc::clone(&rig.idx));
    let rb = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let th = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let _ = handle_with_policy(&store, &idx, s, None, &rb, &policy);
    });
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let piece = vec![b'x'; 64 * 1024];
    let total = 8 * piece.len();
    c.write_all(
        format!("POST /save HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: text/plain\r\nContent-Length: {total}\r\n\r\n").as_bytes(),
    )
    .unwrap();
    for _ in 0..8 {
        std::thread::sleep(std::time::Duration::from_millis(15));
        c.write_all(&piece)
            .expect("the server must still be reading the declared body");
    }
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    th.join().unwrap();
    assert!(
        out.starts_with("HTTP/1.1 415"),
        "the 415 was lost to a reset: {:?}",
        &out[..out.len().min(120)]
    );
    assert_eq!(rig.nodes(), 0);
}

#[test]
fn a_refusal_with_a_chunked_body_keeps_the_old_bounded_drain() {
    let _g = serial();
    let rig = Rig::new("guard-chunked");
    let (c, r, t) = timed(&rig, |p| {
        format!("POST /save HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    });
    assert_eq!(c, 415, "{r}");
    assert!(
        t < std::time::Duration::from_secs(2),
        "chunked refusal took {t:?}"
    );
    assert_eq!(rig.nodes(), 0);
}
