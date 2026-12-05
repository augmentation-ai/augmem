//! Actual route -> context worker -> Index -> hydration -> rerank dispatch.
//! Encoder and scorer are deterministic TEST substitutes: this validates wiring, not model quality.
use super::*;
use crate::encode::{Encoder, HashEncoder};

#[test]
fn rm3_recency_preserves_admissions_in_real_routes() {
    for (armed, acl) in [(false, false), (true, false), (false, true), (true, true)] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wire::rm3_wire_tests::isolated_recency_admissions",
                "--ignored",
                "--nocapture",
            ])
            .env("RM3_FRESH_CHILD", "1")
            .env("SUBSTRATE_LEX_VARIANT_LANE", if armed { "1" } else { "0" })
            .env("SUBSTRATE_LEX_VARIANT_CAP", "4")
            .env("SUBSTRATE_RM3_STAGE_MS", "2000")
            .env("SUBSTRATE_RECENCY", "1")
            .env("SUBSTRATE_RECENCY_PRIOR", "0")
            .env("SUBSTRATE_RECENCY_SLOTS", "1")
            .env("SUBSTRATE_RECENCY_WIDE", "40")
            .env("SUBSTRATE_RERANK_POOL", "1")
            .env("AUGMEM_ENGINE_RERANK", "1")
            .env("SUBSTRATE_CTX_WORKERS", "1")
            .env("SUBSTRATE_ACL", if acl { "1" } else { "0" })
            .env_remove("SUBSTRATE_CLAUSE_REPR")
            .env_remove("SUBSTRATE_PARTIAL_SLICE")
            .env_remove("SUBSTRATE_RECALL_V2")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "armed={armed}, acl={acl}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
#[ignore = "Isolated environment and deterministic scorer; no model-quality claim"]
fn isolated_recency_admissions() {
    assert_eq!(std::env::var("RM3_FRESH_CHILD").as_deref(), Ok("1"));
    let armed = std::env::var("SUBSTRATE_LEX_VARIANT_LANE").unwrap() == "1";
    let acl = std::env::var("SUBSTRATE_ACL").unwrap() == "1";
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("rm3-fresh-{}-{nonce}", std::process::id()));
    let mut st = Store::open_native(&path).unwrap();
    let mut enc = HashEncoder::new(4);
    let era = enc.era_id();
    crate::encode::store_era(&mut st, enc.era()).unwrap();
    for id in 1..=62 {
        let (ns, body, created) = if id == 60 {
            ("project/alpha", "beacon deployed report".to_string(), 1)
        } else if id == 61 {
            (
                "project/foreign",
                "beacon deployed report foreign".to_string(),
                2,
            )
        } else if id == 62 {
            (
                "project/alpha",
                "beacon deployed report private".to_string(),
                2,
            )
        } else {
            (
                "project/alpha",
                format!("what did the beacon deploy report decoy{id}"),
                2,
            )
        };
        let mut node = crate::node::Node::new(
            id,
            "record",
            body,
            ns,
            crate::node::Class::Memory,
            "fixture",
            created,
        );
        if id == 62 {
            node.owner_space = Some("foreign-owner".into());
        }
        node.representation = Some(enc.encode(&["identical vector"]).unwrap().remove(0));
        st.put_node(&node).unwrap();
    }
    st.commit().unwrap();
    let ix = crate::index::Index::build(&st).unwrap();
    let stamp = st.change_stamp().unwrap();
    *RESIDENT_ENCODER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some((era, Box::new(enc)));
    let seen = Arc::new(Mutex::new(Vec::<Vec<u64>>::new()));
    let spy = seen.clone();
    *crate::kalm_wire::TEST_RERANK.lock().unwrap() = Some(Arc::new(move |ids, _| {
        spy.lock().unwrap().push(ids.to_vec());
        Ok(ids.to_vec())
    }));
    let store = Arc::new(Mutex::new(st));
    let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
    let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for endpoint in ["/query", "/context"] {
        for since in ["", "&since=2"] {
            for dual in ["", "&q2=what+did+the+beacon+deploy+report+now"] {
                let p=format!("{endpoint}?q=what+did+the+beacon+deploy+report&ns=project/alpha&k=1&meta=1&deadline_ms=10000{since}{dual}");
                let calls_before = seen.lock().unwrap().len();
                let (code, body) = route(
                    &store,
                    &idx,
                    &p,
                    &rebuilding,
                    &None,
                    &mut std::io::Cursor::new(Vec::<u8>::new()),
                );
                assert_eq!(code, 200, "{body}");
                assert!(
                    seen.lock().unwrap().len() > calls_before,
                    "request never reached scorer: {body}"
                );
                let ids = seen.lock().unwrap().last().unwrap().clone();
                assert_eq!(ids.first(), Some(&1), "base candidate displaced: {ids:?}");
                assert!(!ids.contains(&61), "foreign candidate reached scorer");
                let max_pool = 1 + 4 * if dual.is_empty() { 1 } else { 2 };
                assert!(ids.len() <= max_pool, "unbounded pool: {ids:?}");
                assert_eq!(ids.contains(&60),armed && since.is_empty(),"{endpoint}{since}: admitted candidate missing or temporal fence ignored; scorer={ids:?}; response={body}");
                assert_eq!(
                    ids.contains(&62),
                    armed && !acl,
                    "private candidate ACL fence: {body}"
                );
                if armed && acl {
                    assert_eq!(
                        body["reranker"]["rm2"]["lane_diag"]["status"],
                        "probe_details_suppressed_for_acl"
                    );
                }
            }
        }
    }
}

#[test]
fn rm3_request_worker_routes_are_isolated_in_a_separate_process() {
    for armed in [false, true] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wire::rm3_wire_tests::isolated_request_routes",
                "--ignored",
                "--nocapture",
            ])
            .env("RM3_TEST_CHILD", "1")
            .env("SUBSTRATE_LEX_VARIANT_LANE", if armed { "1" } else { "0" })
            .env("SUBSTRATE_LEX_VARIANT_CAP", "2")
            .env("SUBSTRATE_RM3_STAGE_MS", "2000")
            .env("SUBSTRATE_RERANK_POOL", "1")
            .env("AUGMEM_ENGINE_RERANK", "1")
            .env("SUBSTRATE_CTX_WORKERS", "4")
            .env("SUBSTRATE_CTX_QUEUE", "16")
            .env("SUBSTRATE_NS_MULTI", "1")
            .env_remove("SUBSTRATE_CLAUSE_REPR")
            .env_remove("SUBSTRATE_PARTIAL_SLICE")
            .env_remove("SUBSTRATE_RM2_DIAG")
            .env_remove("SUBSTRATE_RECALL_V2")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "armed={armed}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
#[ignore = "Invoked by the wrapper in fresh processes so cached flags cannot leak into other tests"]
fn isolated_request_routes() {
    assert_eq!(std::env::var("RM3_TEST_CHILD").as_deref(), Ok("1"));
    let armed = std::env::var("SUBSTRATE_LEX_VARIANT_LANE").unwrap() == "1";
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("rm3-wire-{}-{nonce}", std::process::id()));
    let mut st = Store::open_native(&path).unwrap();
    let mut enc = HashEncoder::new(4);
    let era = enc.era_id();
    crate::encode::store_era(&mut st, enc.era()).unwrap();
    for (prefix, offset) in [
        ("project/alpha", 100),
        ("project/beta", 200),
        ("project/alphabeta", 300),
    ] {
        for (i, body) in [
            (1, "what did the beacon deploy report"),
            (2, "beacon deployed report"),
        ] {
            let mut n = crate::node::Node::new(
                offset + i,
                "record",
                body,
                prefix,
                crate::node::Class::Memory,
                "root-rm3-fixture",
                1,
            );
            n.representation = Some(
                enc.encode(&["same dense vector for every fixture"])
                    .unwrap()
                    .remove(0),
            );
            st.put_node(&n).unwrap();
        }
    }
    st.commit().unwrap();
    let ix = crate::index::Index::build(&st).unwrap();
    let stamp = st.change_stamp().unwrap();
    *RESIDENT_ENCODER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some((era, Box::new(enc)));
    let seen = Arc::new(Mutex::new(Vec::<Vec<u64>>::new()));
    let seen_hook = seen.clone();
    *crate::kalm_wire::TEST_RERANK.lock().unwrap() = Some(Arc::new(move |ids, _| {
        seen_hook.lock().unwrap().push(ids.to_vec());
        Ok(ids.to_vec())
    }));
    let store = Arc::new(Mutex::new(st));
    let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
    let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let run = |suffix: &str| {
        let p = format!("/context?q=what+did+the+beacon+deploy+report&k=1&budget_bytes=4096&deadline_ms=10000{suffix}");
        let (code, v) = route(
            &store,
            &idx,
            &p,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code, 200, "{p}: {v}");
        assert!(
            v["lane"].as_str().unwrap().starts_with("hybrid"),
            "test accidentally took lexical fallback: {v}"
        );
        v
    };
    for (suffix, label, allowed) in [
        ("&ns=project/alpha", "ns", vec![101, 102]),
        (
            "&ns=project/alpha,project/beta",
            "ns_multi",
            vec![101, 102, 201, 202],
        ),
        (
            "&exclude_ns=project/beta,project/alphabeta",
            "exclude_ns",
            vec![101, 102],
        ),
        (
            "&ns=project/alpha&q2=beacon+deployed+report",
            "ns",
            vec![101, 102],
        ),
    ] {
        let v = run(suffix);
        let delivered = v["ids"].as_array().unwrap();
        assert!(
            delivered
                .iter()
                .all(|id| allowed.contains(&id.as_u64().unwrap())),
            "{v}"
        );
        let diag = &v["reranker"]["rm2"]["lane_diag"];
        if armed {
            assert_eq!(diag["rm3_scope"]["scope"], label, "{v}");
            let admits = diag["lex_variant"]["admitted"].as_array().unwrap();
            assert!(!admits.is_empty(), "lane did not reach real route: {v}");
            assert!(
                admits
                    .iter()
                    .all(|id| allowed.contains(&id.as_u64().unwrap())),
                "{v}"
            );
            if suffix.contains("q2=") {
                assert_eq!(diag["rm3_scope@2"]["scope"], label, "{v}");
            }
        } else {
            assert!(diag.is_null(), "flag-off route changed: {v}");
        }
        let latest = seen.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            latest.len() > 1,
            armed,
            "expanded candidate lost before scorer: {latest:?}"
        );
        assert!(latest.iter().all(|id| allowed.contains(id)), "{latest:?}");
    }
    // The identical text crosses the production context worker boundary in two different project scopes.
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let run = &run;
                s.spawn(move || {
                    let (ns, ids) = if i % 2 == 0 {
                        ("project/alpha", [101, 102])
                    } else {
                        ("project/beta", [201, 202])
                    };
                    let v = run(&format!("&ns={ns}"));
                    assert!(
                        v["ids"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|id| ids.contains(&id.as_u64().unwrap())),
                        "{v}"
                    );
                    if armed {
                        let admits = v["reranker"]["rm2"]["lane_diag"]["lex_variant"]["admitted"]
                            .as_array()
                            .unwrap();
                        assert!(!admits.is_empty());
                        assert!(
                            admits.iter().all(|id| ids.contains(&id.as_u64().unwrap())),
                            "cross-request diagnostics: {v}"
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}
