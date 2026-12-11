//! /save reply-contract tests. wire.rs declares this module:
//!     #[cfg(test)] #[path = "save_reply_tests.rs"] mod save_reply_tests;
//!
//! No encoder, no model. Real `Store` (open_native in a temp dir), real `route()` for the paths that return before the encoder
//! (validation, warming up, /health), real sockets for Retry-After and hangup. Serialised among themselves (env vars).
//!
//! Requirement map
//!   200 only with a positive id ................ a_200_always_carries_a_positive_id, save_reply_final_never_lets_a_200_without_an_id_out
//!   400 refusal + reason ....................... refusals_are_400_with_a_reason_and_not_retryable, a_real_store_refusal_is_a_400_and_leaves_nothing_staged
//!   409 idempotency conflict ................... receipt_lookup_maps_duplicate_conflict_and_garbage
//!   transient / Busy -> 503 + Retry-After ...... backend_errors_are_503_with_retry_after, a_second_opener_is_a_transient_503, retry_after_is_a_real_header
//!   poisoned -> 503 store_poisoned ............. poisoned_is_503_store_poisoned_and_requires_restart, a_poisoned_store_mutex_is_a_503_not_a_panic
//!   /health store_poisoned ..................... health_reports_store_poisoned
//!   /save hangup-aware locks ................... save_lock_store_ends_at_client_hangup_before_any_write, save_read_idx_ends_at_client_hangup, save_locks_are_capped
//!   whole-route shapes ......................... route_validation_and_warming_replies_carry_the_contract

use super::save_reply::*;
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::store::StoreError as E;

static SERIAL: Mutex<()> = Mutex::new(());

pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("mf-save-{tag}-{}-{nanos}", std::process::id()))
}

fn node(id: u64, title: &str, content: &str, class: crate::node::Class) -> crate::node::Node {
    crate::node::Node::new(id, title, content, "project/mf-save", class, "test", 2)
}

fn store_fixture(tag: &str) -> (Arc<Mutex<Store>>, std::path::PathBuf) {
    let dir = tmp(tag);
    let st = Store::open_native(&dir).unwrap();
    (Arc::new(Mutex::new(st)), dir)
}

fn no_index() -> Arc<RwLock<Option<Served>>> {
    Arc::new(RwLock::new(None))
}

fn route_save(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    body: &serde_json::Value,
) -> (u16, serde_json::Value) {
    let bytes = body.to_string().into_bytes();
    let len = Some(bytes.len());
    let rb = Arc::new(AtomicBool::new(false));
    route(
        store,
        idx,
        "/save",
        &rb,
        &len,
        &mut std::io::Cursor::new(bytes),
    )
}

// ------------------------------------------------------------------------------------------ 200 only with a positive id

#[test]
fn a_200_always_carries_a_positive_id() {
    let (c, b) = save_saved_reply(7, false, serde_json::json!({"era": "x", "queryable": true}));
    assert_eq!(
        (c, &b["saved"], &b["id"]),
        (200, &serde_json::json!(true), &serde_json::json!(7))
    );
    assert_eq!(b["era"], "x");
    assert!(b.get("duplicate").is_none());
    // a duplicate with no extras is exactly the pre-MF shape
    assert_eq!(
        save_saved_reply(7, true, serde_json::Value::Null),
        (
            200,
            serde_json::json!({"saved": true, "id": 7, "duplicate": true})
        )
    );
    // extras can never forge or override saved / id
    let (_, f) = save_saved_reply(7, false, serde_json::json!({"saved": false, "id": 99}));
    assert_eq!(
        (f["saved"].clone(), f["id"].clone()),
        (serde_json::json!(true), serde_json::json!(7))
    );
    // id 0 is never acknowledged: structured 500, saved:false, no `id` key at all
    for dup in [false, true] {
        let (c0, b0) = save_saved_reply(0, dup, serde_json::json!({"commit_stamp": 5}));
        assert_eq!(c0, 500);
        assert_eq!(
            (
                b0["saved"].clone(),
                b0["reason"].clone(),
                b0["retryable"].clone()
            ),
            (
                serde_json::json!(false),
                serde_json::json!("no_valid_id"),
                serde_json::json!(true)
            )
        );
        assert!(b0.get("id").is_none(), "{b0}");
        assert!(b0.get("commit_stamp").is_none(), "{b0}");
    }
    // property over ids
    for id in 0u64..=3 {
        let (c, b) = save_saved_reply(id, false, serde_json::Value::Null);
        if c == 200 {
            assert!(b["id"].as_u64().unwrap() > 0);
        }
    }
}

#[test]
fn save_reply_final_never_lets_a_200_without_an_id_out() {
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"saved": true}),
        serde_json::json!({"saved": true, "id": 0}),
        serde_json::json!({"saved": true, "id": null}),
        serde_json::json!({"saved": true, "id": "7"}),
        serde_json::json!({"saved": false, "id": 5}),
        serde_json::json!({"id": 5}),
    ] {
        let (c, b) = save_reply_final((200, bad.clone()));
        assert_eq!(c, 500, "{bad}");
        assert_eq!(b["reason"], "no_valid_id", "{bad}");
        assert_eq!(b["saved"], false);
        assert!(b.get("id").is_none());
    }
    let ok = serde_json::json!({"saved": true, "id": 7, "queryable": false});
    assert_eq!(save_reply_final((200, ok.clone())), (200, ok));
}

#[test]
fn save_reply_final_normalises_older_failure_literals() {
    // the arm's pre-existing early returns carry only {"error":..}
    let (c, b) = save_reply_final((400, serde_json::json!({"error": "invalid source"})));
    assert_eq!(c, 400);
    assert_eq!(
        (
            b["saved"].clone(),
            b["retryable"].clone(),
            b["reason"].clone()
        ),
        (
            serde_json::json!(false),
            serde_json::json!(false),
            serde_json::json!("invalid_request")
        )
    );
    let (c, b) = save_reply_final((
        409,
        serde_json::json!({"error": "idempotency key reused with different content"}),
    ));
    assert_eq!(
        (c, b["retryable"].clone(), b["reason"].clone()),
        (
            409,
            serde_json::json!(false),
            serde_json::json!("idempotency_conflict")
        )
    );
    let (c, b) = save_reply_final((
        503,
        serde_json::json!({"error": "encoder unavailable, save refused: x"}),
    ));
    assert_eq!(
        (c, b["retryable"].clone(), b["retry_after_s"].clone()),
        (503, serde_json::json!(true), serde_json::json!(5))
    );
    let (c, b) = save_reply_final((500, serde_json::json!({"error": "commit failed: x"})));
    assert_eq!((c, b["retryable"].clone()), (500, serde_json::json!(true)));
    // values the arm already set are kept
    let (_, b) = save_reply_final(save_fail(503, "store_busy", "x".into(), Some(2)));
    assert_eq!(
        (b["reason"].clone(), b["retry_after_s"].clone()),
        (serde_json::json!("store_busy"), serde_json::json!(2))
    );
    // retryable is true exactly when status >= 500 (499 is the client-gone exception, also retryable)
    for (code, want) in [
        (400u16, false),
        (409, false),
        (499, true),
        (500, true),
        (503, true),
    ] {
        let (_, b) = save_reply_final((code, serde_json::json!({"error": "x"})));
        assert_eq!(b["retryable"], want, "{code}");
    }
}

// ------------------------------------------------------------------------------------------ 400 refusals

#[test]
fn refusals_are_400_with_a_reason_and_not_retryable() {
    for (e, reason) in [
        (E::SecretRefused, "secret_refused"),
        (E::TitleRequired, "title_required"),
        (E::BlockLocked(5), "block_locked"),
        (E::LockedNode { id: 5 }, "locked_node"),
    ] {
        let (c, b) = save_error_reply("store write failed", &e, false);
        assert_eq!(c, 400, "{e}");
        assert_eq!(b["reason"], reason);
        assert_eq!(
            (b["saved"].clone(), b["retryable"].clone()),
            (serde_json::json!(false), serde_json::json!(false))
        );
        assert!(b.get("retry_after_s").is_none());
        assert_eq!(
            response_extra_headers(c, &b),
            "",
            "a 400 has no Retry-After"
        );
        // a refusal wins even if the handle is poisoned: it is about THIS request
        assert_eq!(save_error_reply("x", &e, true).0, 400);
    }
}

/// The real store raises the refusals: a secret-class node and a titleless node. Nothing stays staged, so the NEXT save on the
/// same handle works and the refused id was never written.
#[test]
fn a_real_store_refusal_is_a_400_and_leaves_nothing_staged() {
    let _g = serial();
    let (store, dir) = store_fixture("refuse");
    {
        let mut s = store.lock().unwrap();
        let id = s.alloc_ids(1);
        let r = save_commit_locked(
            &mut s,
            &node(id, "t", "secret body", crate::node::Class::Secret),
            None,
        )
        .unwrap_err();
        assert_eq!(
            (r.0, r.1["reason"].clone()),
            (400, serde_json::json!("secret_refused")),
            "{}",
            r.1
        );
        let id2 = s.alloc_ids(1);
        let r2 = save_commit_locked(
            &mut s,
            &node(id2, "", "titleless body", crate::node::Class::Memory),
            None,
        )
        .unwrap_err();
        assert_eq!(
            (r2.0, r2.1["reason"].clone()),
            (400, serde_json::json!("title_required")),
            "{}",
            r2.1
        );
        assert!(
            s.get_node(id).unwrap().is_none() && s.get_node(id2).unwrap().is_none(),
            "refused rows were not written"
        );
        // the handle is healthy: a normal save commits and moves the stamp
        let before = s.change_stamp().unwrap();
        let id3 = s.alloc_ids(1);
        save_commit_locked(
            &mut s,
            &node(id3, "ok", "fine body", crate::node::Class::Memory),
            Some((b"mf-key", "fp1")),
        )
        .unwrap();
        assert!(s.change_stamp().unwrap() > before);
        assert!(s.get_node(id3).unwrap().is_some());
        // node and receipt are ONE commit: the retry of the same key is a duplicate with the same id
        assert_eq!(
            save_receipt_lookup(&s, b"mf-key", "fp1").unwrap(),
            Some(id3)
        );
    }
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------------------------------ 409 / receipts

#[test]
fn receipt_lookup_maps_duplicate_conflict_and_garbage() {
    let _g = serial();
    let (store, dir) = store_fixture("receipt");
    {
        let mut s = store.lock().unwrap();
        assert_eq!(save_receipt_lookup(&s, b"absent", "fp").unwrap(), None);
        s.put_raw("meta", b"k-ok", br#"{"id":42,"fingerprint":"fp"}"#)
            .unwrap();
        s.put_raw("meta", b"k-noid", br#"{"fingerprint":"fp"}"#)
            .unwrap();
        s.put_raw("meta", b"k-zero", br#"{"id":0,"fingerprint":"fp"}"#)
            .unwrap();
        s.put_raw("meta", b"k-null", br#"{"id":null,"fingerprint":"fp"}"#)
            .unwrap();
        s.put_raw("meta", b"k-junk", b"not json").unwrap();
        s.commit().unwrap();
        assert_eq!(save_receipt_lookup(&s, b"k-ok", "fp").unwrap(), Some(42));
        let conflict = save_receipt_lookup(&s, b"k-ok", "other").unwrap_err();
        assert_eq!(
            (
                conflict.0,
                conflict.1["reason"].clone(),
                conflict.1["retryable"].clone()
            ),
            (
                409,
                serde_json::json!("idempotency_conflict"),
                serde_json::json!(false)
            )
        );
        for k in [&b"k-noid"[..], b"k-zero", b"k-null"] {
            let r = save_receipt_lookup(&s, k, "fp").unwrap_err();
            assert_eq!(
                (r.0, r.1["reason"].clone()),
                (500, serde_json::json!("invalid_receipt")),
                "{}",
                String::from_utf8_lossy(k)
            );
            assert!(r.1.get("id").is_none());
        }
        let junk = save_receipt_lookup(&s, b"k-junk", "fp").unwrap_err();
        assert_eq!(
            (junk.0, junk.1["reason"].clone()),
            (500, serde_json::json!("invalid_receipt"))
        );
    }
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------------------------------ 503 + Retry-After

#[test]
fn backend_errors_are_503_with_retry_after() {
    for e in [
        E::Backend("disk I/O error".into()),
        E::Codec("bad page".into()),
    ] {
        let (c, b) = save_error_reply("commit failed", &e, false);
        assert_eq!(c, 503, "{e}");
        assert_eq!(
            (
                b["reason"].clone(),
                b["retry_after_s"].clone(),
                b["retryable"].clone()
            ),
            (
                serde_json::json!("store_unavailable"),
                serde_json::json!(5),
                serde_json::json!(true)
            )
        );
        assert_eq!(response_extra_headers(c, &b), "Retry-After: 5\r\n");
    }
    // Native I/O classification emits typed Busy, independent of platform wording.
    for msg in [
        "operation would block",
        "Resource temporarily unavailable",
        "timed out",
        "database is locked",
        "interrupted system call",
    ] {
        let (c, b) = save_error_reply("store write failed", &E::Busy(msg.into()), false);
        assert_eq!(
            (c, b["reason"].clone(), b["retry_after_s"].clone()),
            (503, serde_json::json!("store_busy"), serde_json::json!(2)),
            "{msg}"
        );
        assert_eq!(response_extra_headers(c, &b), "Retry-After: 2\r\n");
    }
    // a Codec error is a data error, never "busy" even if its text says so
    assert_eq!(
        save_error_reply("x", &E::Codec("locked".into()), false).1["reason"],
        "store_unavailable"
    );
    // an incompatible store is a 500, never a 4xx and not a 503 loop
    let (c, b) = save_error_reply("open", &E::NotOurStore, false);
    assert_eq!(
        (c, b["reason"].clone()),
        (500, serde_json::json!("store_incompatible"))
    );
    assert_eq!(response_extra_headers(c, &b), "");
    // NEVER a 4xx for a server-side condition
    for e in [
        E::Backend("x".into()),
        E::Codec("x".into()),
        E::NotOurStore,
        E::FormatMismatch {
            found: 9,
            expected: 1,
        },
    ] {
        assert!(save_error_reply("s", &e, false).0 >= 500, "{e}");
    }
}

/// A REAL transient failure: a second opener of a live native store gets the OS "operation would block"
/// (tests/wire_staleness.rs asserts that text from the CLI). It must map to 503 store_busy, not a 4xx.
#[test]
fn a_second_opener_is_a_transient_503() {
    let _g = serial();
    let (store, dir) = store_fixture("second");
    let e = Store::open_native(&dir)
        .err()
        .expect("a second writer must not open a live native store");
    assert!(save_err_is_transient(&e), "{e}");
    let (c, b) = save_error_reply("store write failed", &e, false);
    assert_eq!(
        (c, b["reason"].clone()),
        (503, serde_json::json!("store_busy"))
    );
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn poisoned_is_503_store_poisoned_and_requires_restart() {
    let (c, b) = save_error_reply("commit failed", &E::Backend("fsync failed".into()), true);
    assert_eq!(c, 503);
    assert_eq!(
        (
            b["reason"].clone(),
            b["requires_restart"].clone(),
            b["retry_after_s"].clone()
        ),
        (
            serde_json::json!("store_poisoned"),
            serde_json::json!(true),
            serde_json::json!(30)
        )
    );
    assert_eq!(response_extra_headers(c, &b), "Retry-After: 30\r\n");
    assert_eq!(save_poisoned_reply().0, 503);
}

#[test]
fn retry_after_is_a_real_header() {
    // the helper: only 503/429 with an integer in 1..=3600
    let b = serde_json::json!({"retry_after_s": 7});
    assert_eq!(response_extra_headers(503, &b), "Retry-After: 7\r\n");
    assert_eq!(response_extra_headers(429, &b), "Retry-After: 7\r\n");
    assert_eq!(response_extra_headers(200, &b), "");
    assert_eq!(response_extra_headers(400, &b), "");
    for bad in [
        serde_json::json!({"retry_after_s": 0}),
        serde_json::json!({"retry_after_s": 3601}),
        serde_json::json!({"retry_after_s": "7"}),
        serde_json::json!({}),
    ] {
        assert_eq!(response_extra_headers(503, &bad), "", "{bad}");
    }
    // the wire: respond() puts it between Content-Length and Connection
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cli = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut srv, _) = l.accept().unwrap();
    let body = save_fail(503, "store_busy", "busy".into(), Some(2)).1;
    respond(&mut srv, 503, &body).unwrap();
    drop(srv);
    let mut got = String::new();
    cli.read_to_string(&mut got).unwrap();
    let (head, payload) = got.split_once("\r\n\r\n").expect("header block");
    assert!(
        head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{head}"
    );
    assert!(head.lines().any(|l| l == "Retry-After: 2"), "{head}");
    assert!(head.lines().any(|l| l == "Connection: close"), "{head}");
    let cl: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(cl, payload.len());
    // a 200 carries none
    let mut cli = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut srv, _) = l.accept().unwrap();
    respond(&mut srv, 200, &serde_json::json!({"saved": true, "id": 1})).unwrap();
    drop(srv);
    let mut ok = String::new();
    cli.read_to_string(&mut ok).unwrap();
    assert!(!ok.contains("Retry-After"), "{ok}");
}

// ------------------------------------------------------------------------------------------ poison

#[test]
fn a_poisoned_store_mutex_is_a_503_not_a_panic() {
    let _g = serial();
    let (store, dir) = store_fixture("poison");
    assert!(!store.is_poisoned());
    let m2 = Arc::clone(&store);
    let _ = std::thread::spawn(move || {
        let _held = m2.lock().unwrap();
        panic!("poison the store mutex (test)");
    })
    .join();
    assert!(store.is_poisoned());
    match save_lock_store(&store) {
        Err((c, b)) => {
            assert_eq!(c, 503);
            assert_eq!(
                (b["reason"].clone(), b["requires_restart"].clone()),
                (serde_json::json!("store_poisoned"), serde_json::json!(true))
            );
        }
        Ok(_) => panic!("a poisoned store lock must not be handed out"),
    }
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn health_reports_store_poisoned() {
    let _g = serial();
    let (store, dir) = store_fixture("health");
    let idx = no_index();
    let rb = Arc::new(AtomicBool::new(false));
    let get = |store: &Arc<Mutex<Store>>| {
        route(
            store,
            &idx,
            "/health",
            &rb,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        )
    };
    let (c, b) = get(&store);
    assert_eq!(c, 200, "{b}");
    assert_eq!(b["store_poisoned"], false, "{b}");
    assert_eq!(b["alive"], true);
    let m2 = Arc::clone(&store);
    let _ = std::thread::spawn(move || {
        let _held = m2.lock().unwrap();
        panic!("poison the store mutex (test)");
    })
    .join();
    let (c, b) = get(&store);
    assert_eq!(c, 200, "/health stays 200 so a watchdog can read it: {b}");
    assert_eq!(b["store_poisoned"], true, "{b}");
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------------------------------ hangup-aware /save locks

fn connected_pair_with_peer_installed() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let cli = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (srv, _) = l.accept().unwrap();
    (cli, srv)
}

#[test]
fn save_lock_store_ends_at_client_hangup_before_any_write() {
    let _g = serial();
    let (store, dir) = store_fixture("lockgone");
    let holder = {
        let s = Arc::clone(&store);
        std::thread::spawn(move || {
            let _held = s.lock().unwrap();
            std::thread::sleep(Duration::from_secs(3));
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    let (mut cli, mut srv) = connected_pair_with_peer_installed();
    let _scope = hangup::install(&srv);
    cli.write_all(b"POST /save HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = [0u8; 64];
    let _ = srv.read(&mut buf).unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(cli);
    });
    let t = Instant::now();
    match save_lock_store(&store) {
        Err((c, b)) => {
            assert_eq!(c, 499, "{b}");
            assert_eq!(
                (
                    b["saved"].clone(),
                    b["reason"].clone(),
                    b["retryable"].clone()
                ),
                (
                    serde_json::json!(false),
                    serde_json::json!("client_gone"),
                    serde_json::json!(true)
                )
            );
            assert!(
                t.elapsed() < Duration::from_secs(2),
                "the wait must end at the hangup, took {:?}",
                t.elapsed()
            );
        }
        Ok(_) => panic!("lock handed out while another writer held it"),
    }
    closer.join().unwrap();
    holder.join().unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn save_read_idx_ends_at_client_hangup() {
    let _g = serial();
    let idx = no_index();
    // uncontended: the guard comes back at once
    assert!(save_read_idx(&idx).is_ok());
    let holder = {
        let i = Arc::clone(&idx);
        std::thread::spawn(move || {
            let _w = i.write().unwrap();
            std::thread::sleep(Duration::from_secs(3));
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    let (mut cli, mut srv) = connected_pair_with_peer_installed();
    let _scope = hangup::install(&srv);
    cli.write_all(b"POST /save HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = [0u8; 64];
    let _ = srv.read(&mut buf).unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(cli);
    });
    let t = Instant::now();
    match save_read_idx(&idx) {
        Err((c, b)) => {
            assert_eq!(c, 499, "{b}");
            assert!(
                t.elapsed() < Duration::from_secs(2),
                "took {:?}",
                t.elapsed()
            );
        }
        Ok(_) => panic!("read guard handed out while a writer held the index"),
    }
    closer.join().unwrap();
    holder.join().unwrap();
}

#[test]
fn save_locks_are_capped() {
    let _g = serial();
    std::env::set_var("SUBSTRATE_SAVE_LOCK_WAIT_MS", "150");
    std::env::set_var("SUBSTRATE_INDEX_READ_WAIT_MS", "150");
    let (store, dir) = store_fixture("cap");
    let idx = no_index();
    let (s2, i2) = (Arc::clone(&store), Arc::clone(&idx));
    let holder = std::thread::spawn(move || {
        let _a = s2.lock().unwrap();
        let _b = i2.write().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
    });
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    match save_lock_store(&store) {
        Err((c, b)) => {
            assert_eq!(
                (c, b["reason"].clone(), b["retry_after_s"].clone()),
                (503, serde_json::json!("store_busy"), serde_json::json!(2))
            );
        }
        Ok(_) => panic!("lock handed out while held"),
    }
    assert!(
        t.elapsed() >= Duration::from_millis(140) && t.elapsed() < Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
    let t = Instant::now();
    match save_read_idx(&idx) {
        Err((c, b)) => {
            assert_eq!(
                (c, b["reason"].clone(), b["retry_after_s"].clone()),
                (503, serde_json::json!("index_busy"), serde_json::json!(1))
            );
        }
        Ok(_) => panic!("read guard handed out while a writer held the index"),
    }
    assert!(
        t.elapsed() >= Duration::from_millis(140) && t.elapsed() < Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
    holder.join().unwrap();
    std::env::remove_var("SUBSTRATE_SAVE_LOCK_WAIT_MS");
    std::env::remove_var("SUBSTRATE_INDEX_READ_WAIT_MS");
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------------------------------ whole route, before the encoder

/// Through the real `route()` (so through `save_reply_final`): validation 400s that are old literals, and the warming-up 503
/// (no index installed), each with the full contract and, for 503, a Retry-After value.
#[test]
fn route_validation_and_warming_replies_carry_the_contract() {
    let _g = serial();
    let (store, dir) = store_fixture("route");
    let idx = no_index();
    // missing namespace: an old literal, normalised by save_reply_final
    let (c, b) = route_save(&store, &idx, &serde_json::json!({"content": "x"}));
    assert_eq!(c, 400, "{b}");
    assert_eq!(
        (
            b["saved"].clone(),
            b["retryable"].clone(),
            b["reason"].clone()
        ),
        (
            serde_json::json!(false),
            serde_json::json!(false),
            serde_json::json!("invalid_request")
        )
    );
    assert!(b.get("id").is_none());
    // no body at all
    let rb = Arc::new(AtomicBool::new(false));
    let (c, b) = route(
        &store,
        &idx,
        "/save",
        &rb,
        &None,
        &mut std::io::Cursor::new(Vec::<u8>::new()),
    );
    assert_eq!(
        (c, b["saved"].clone()),
        (400, serde_json::json!(false)),
        "{b}"
    );
    // a valid request with no index yet: warming up -> 503 + Retry-After 5, retryable
    let (c, b) = route_save(
        &store,
        &idx,
        &serde_json::json!({"namespace": "project/mf-save", "content": "hello warming"}),
    );
    assert_eq!(c, 503, "{b}");
    assert_eq!(
        (
            b["reason"].clone(),
            b["retryable"].clone(),
            b["retry_after_s"].clone(),
            b["saved"].clone()
        ),
        (
            serde_json::json!("warming_up"),
            serde_json::json!(true),
            serde_json::json!(5),
            serde_json::json!(false)
        )
    );
    assert_eq!(response_extra_headers(c, &b), "Retry-After: 5\r\n");
    assert!(
        b.get("id").is_none() && b.get("commit_stamp").is_none(),
        "{b}"
    );
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------ fresh store: the first save must not hang for ever

/// `augmem start` on a brand-new store: the startup index is built (current, no vectors) and the store has no era record.
pub(super) fn fresh_started_store(
    tag: &str,
) -> (
    Arc<Mutex<Store>>,
    Arc<RwLock<Option<Served>>>,
    std::path::PathBuf,
) {
    let (store, dir) = store_fixture(tag);
    let (stamp, ix) = {
        let st = store.lock().unwrap();
        (
            st.change_stamp().unwrap(),
            crate::index::Index::build(&st).unwrap(),
        )
    };
    (store, Arc::new(RwLock::new(Some((stamp, ix)))), dir)
}

pub(super) fn set_resident(enc: Option<crate::encode::HashEncoder>) {
    let cell = RESIDENT_ENCODER.get_or_init(|| Mutex::new(None));
    let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
    *g = enc.map(|e| {
        let era = crate::encode::Encoder::era(&e).id();
        (era, Box::new(e) as Box<dyn crate::encode::Encoder>)
    });
}

#[test]
fn first_save_on_a_fresh_store_writes_the_era_and_succeeds() {
    let _g = serial();
    let (store, idx, dir) = fresh_started_store("fresh-era");
    assert!(
        sole_era_in(&store.lock().unwrap()).is_none(),
        "precondition: no era record"
    );
    let enc = crate::encode::HashEncoder::new(16);
    let era_id = crate::encode::Encoder::era(&enc).id();
    set_resident(Some(enc));
    let (code, body) = route_save(
        &store,
        &idx,
        &serde_json::json!({"namespace": "default", "content": "my dog is called Biscuit"}),
    );
    set_resident(None);
    assert_eq!(
        code, 200,
        "first save on a fresh store must succeed, got {body}"
    );
    assert_eq!(body["saved"], serde_json::json!(true), "{body}");
    assert!(body["id"].as_u64().unwrap_or(0) > 0, "{body}");
    assert_eq!(
        sole_era_in(&store.lock().unwrap()),
        Some(era_id),
        "the era record is durable after the first save"
    );
    // the second save takes the now-known era (no special path)
    set_resident(Some(crate::encode::HashEncoder::new(16)));
    let (code2, body2) = route_save(
        &store,
        &idx,
        &serde_json::json!({"namespace": "default", "content": "the standup is at nine"}),
    );
    set_resident(None);
    assert_eq!(
        (code2, body2["saved"].clone()),
        (200, serde_json::json!(true)),
        "{body2}"
    );
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn first_save_with_no_encoder_fails_once_and_says_what_to_do() {
    let _g = serial();
    let (store, idx, dir) = fresh_started_store("fresh-noenc");
    set_resident(None);
    let prev = std::env::var("AUGMEM_ENCODER").ok();
    std::env::set_var("AUGMEM_ENCODER", "none");
    let (code, body) = route_save(
        &store,
        &idx,
        &serde_json::json!({"namespace": "default", "content": "my dog is called Biscuit"}),
    );
    match prev {
        Some(v) => std::env::set_var("AUGMEM_ENCODER", v),
        None => std::env::remove_var("AUGMEM_ENCODER"),
    }
    assert_eq!(body["saved"], serde_json::json!(false), "{body}");
    assert_eq!(
        body["reason"],
        serde_json::json!("no_encoder"),
        "not a fake warm-up: {body}"
    );
    assert_eq!(
        body["retryable"],
        serde_json::json!(false),
        "a client must not retry for 5 minutes: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("fetch-models"),
        "actionable message: {body}"
    );
    assert!(
        sole_era_in(&store.lock().unwrap()).is_none(),
        "nothing written when no encoder opens"
    );
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------ fresh store: classify the store's eras BEFORE opening an encoder
// (review of the first-save fix: an existing store must keep its old, retryable answers when no model is loaded)

fn with_no_encoder<T>(f: impl FnOnce() -> T) -> T {
    set_resident(None);
    let prev = std::env::var("AUGMEM_ENCODER").ok();
    std::env::set_var("AUGMEM_ENCODER", "none");
    let out = f();
    match prev {
        Some(v) => std::env::set_var("AUGMEM_ENCODER", v),
        None => std::env::remove_var("AUGMEM_ENCODER"),
    }
    out
}

/// Counts era keys from the store's directory, so an era whose page cannot be decoded still counts.
fn era_records(st: &Store) -> usize {
    st.raw_keys("meta")
        .unwrap()
        .iter()
        .filter(|k| k.len() == 12 && k.starts_with(b"era:"))
        .count()
}

#[test]
fn existing_store_with_two_eras_and_no_model_stays_a_retryable_warm_up() {
    let _g = serial();
    let (store, idx, dir) = fresh_started_store("two-eras-noenc");
    {
        let mut st = store.lock().unwrap();
        let a = crate::encode::HashEncoder::new(16);
        let b = crate::encode::HashEncoder::new(32);
        crate::encode::store_era(&mut st, crate::encode::Encoder::era(&a)).unwrap();
        crate::encode::store_era(&mut st, crate::encode::Encoder::era(&b)).unwrap();
        assert_eq!(era_records(&st), 2, "precondition: two era records");
    }
    let (_code, body) = with_no_encoder(|| {
        route_save(
            &store,
            &idx,
            &serde_json::json!({"namespace": "default", "content": "my dog is called Biscuit"}),
        )
    });
    assert_eq!(body["saved"], serde_json::json!(false), "{body}");
    assert_eq!(
        body["reason"],
        serde_json::json!("warming_up"),
        "an existing store is not a new store: {body}"
    );
    assert_eq!(body["retryable"], serde_json::json!(true), "{body}");
    assert_eq!(era_records(&store.lock().unwrap()), 2, "nothing written");
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn unreadable_era_record_is_a_store_error_not_a_new_store() {
    let _g = serial();
    let (store, idx, dir) = fresh_started_store("bad-era");
    {
        let mut st = store.lock().unwrap();
        st.put_raw(
            "meta",
            b"era:\x01\x02\x03\x04\x05\x06\x07\x08",
            b"{not an era",
        )
        .unwrap();
        st.commit().unwrap();
        assert_eq!(
            era_records(&st),
            1,
            "precondition: one (corrupt) era record"
        );
    }
    // no model: must not claim "new store, fetch models"
    let (_c1, b1) = with_no_encoder(|| {
        route_save(
            &store,
            &idx,
            &serde_json::json!({"namespace": "default", "content": "first"}),
        )
    });
    assert_eq!(b1["saved"], serde_json::json!(false), "{b1}");
    assert_ne!(b1["reason"], serde_json::json!("no_encoder"), "{b1}");
    assert_eq!(b1["retryable"], serde_json::json!(true), "{b1}");
    // with a model: must not write a second era next to the unreadable one
    set_resident(Some(crate::encode::HashEncoder::new(16)));
    let (_c2, b2) = route_save(
        &store,
        &idx,
        &serde_json::json!({"namespace": "default", "content": "second"}),
    );
    set_resident(None);
    assert_eq!(b2["saved"], serde_json::json!(false), "{b2}");
    assert_eq!(
        era_records(&store.lock().unwrap()),
        1,
        "no second era written"
    );
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn unreadable_native_era_page_is_a_retryable_store_error_with_no_writes() {
    let _g = serial();
    let (store, idx, dir) = fresh_started_store("bad-era-page");
    let era_key = {
        let mut st = store.lock().unwrap();
        let enc = crate::encode::HashEncoder::new(16);
        let id = crate::encode::Encoder::era(&enc).id();
        crate::encode::store_era(&mut st, crate::encode::Encoder::era(&enc)).unwrap();
        let mut key = b"era:".to_vec();
        key.extend_from_slice(&id.0);
        key
    };
    crate::store::db2_store_tests::corrupt_last_data_page_containing(
        &dir.join("store.mdbx"),
        &era_key,
    );
    {
        let st = store.lock().unwrap();
        assert!(
            st.get_raw_strict("meta", &era_key).is_err(),
            "setup: the era page is unreadable"
        );
        assert_eq!(
            era_records(&st),
            1,
            "setup: the directory still lists the era"
        );
    }
    let expect_store_error = |b: &serde_json::Value| {
        assert_eq!(b["saved"], serde_json::json!(false), "{b}");
        assert_eq!(b["reason"], serde_json::json!("store_unavailable"), "{b}");
        assert_eq!(b["retryable"], serde_json::json!(true), "{b}");
    };
    // no model: must not answer "new store, fetch models"
    let (_c1, b1) = with_no_encoder(|| {
        route_save(
            &store,
            &idx,
            &serde_json::json!({"namespace": "default", "content": "first"}),
        )
    });
    expect_store_error(&b1);
    // with a model: must not write a second era next to the unreadable one
    set_resident(Some(crate::encode::HashEncoder::new(32)));
    let (_c2, b2) = route_save(
        &store,
        &idx,
        &serde_json::json!({"namespace": "default", "content": "second"}),
    );
    set_resident(None);
    expect_store_error(&b2);
    {
        let st = store.lock().unwrap();
        assert_eq!(era_records(&st), 1, "no second era written");
        assert_eq!(st.node_ids().unwrap(), Vec::<u64>::new(), "no node written");
    }
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn two_simultaneous_first_saves_write_exactly_one_era() {
    let _g = serial();
    let (store, idx, dir) = fresh_started_store("fresh-race");
    set_resident(Some(crate::encode::HashEncoder::new(16)));
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|i| {
            let (s, x, b) = (store.clone(), idx.clone(), barrier.clone());
            std::thread::spawn(move || {
                b.wait();
                route_save(
                    &s,
                    &x,
                    &serde_json::json!({"namespace": "default", "content": format!("save number {i}")}),
                )
            })
        })
        .collect();
    let replies: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    set_resident(None);
    for (code, body) in &replies {
        assert_eq!(*code, 200, "both first saves succeed: {body}");
    }
    assert_eq!(
        era_records(&store.lock().unwrap()),
        1,
        "exactly one era record"
    );
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}
