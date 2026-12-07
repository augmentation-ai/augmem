//! KALM RECALL fixtures (cfg kalm): the recall second-stage block in wire.rs's hybrid_scoped/S2
//! arm. Uses the TEST_MARGINS hook (no weights) over a real temp Store + route(), mirroring
//! rm3_wire_tests' harness.
//!
//! Covers the lab 16:50 fixture contract:
//!   F1 no-param byte-equal vs flag off (ids identical, forwards not consulted)
//!   F2 param + flag reorders per RAW margins (z + alpha*5/(5+i+1))
//!   F3 fail-open to the S2 order on margins error
use super::*;
use crate::encode::{Encoder, HashEncoder};
use crate::store::Store;
use std::sync::{Arc, Mutex};

fn fixture_store() -> (Store, crate::encode::EraId) {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("kalm-recall-{}-{nonce}", std::process::id()));
    let mut st = Store::open_native(&path).unwrap();
    let mut enc = HashEncoder::new(4);
    let era = enc.era_id();
    crate::encode::store_era(&mut st, enc.era()).unwrap();
    // 12 nodes: one session (seq 1..6, D1) + six decoys; quota gold = id 1
    let rows: Vec<(u64, u64, &str, &str, &str)> = vec![
        (
            1,
            1,
            "Sam",
            "the storage quota was raised to forty gigabytes",
            "D1",
        ),
        (2, 2, "Alex", "ok noted the quota change", "D1"),
        (3, 3, "Sam", "the vendor contract renews next month", "D1"),
        (4, 4, "Alex", "lunch tomorrow at noon", "D1"),
        (5, 5, "Sam", "deploy pipeline review friday", "D1"),
        (6, 6, "Alex", "billing projection updated", "D1"),
        (7, 1, "Kai", "perimeter audit scheduled", "D2"),
        (8, 2, "Mia", "storage tiering postponed", "D2"),
        (9, 3, "Kai", "quarterly budget reviewed", "D2"),
        (10, 4, "Mia", "hiring plan approved", "D2"),
        (11, 5, "Kai", "offsite scheduled", "D2"),
        (12, 6, "Mia", "roadmap draft circulated", "D2"),
    ];
    for (id, seq, spk, body, sess) in rows {
        let mut n = crate::node::Node::new(
            id,
            format!("D1:{seq} {spk}"),
            format!("Date: 2026/01/0{seq}\nSpeaker: {spk}\n{body}"),
            format!("conv/{sess}"),
            crate::node::Class::Memory,
            spk,
            1_700_000_000,
        );
        n.conversation = Some(crate::turn_context::Position {
            stream: sess.to_string(),
            sequence: seq,
            speaker: spk.to_string(),
            previous_sequence: None,
        });
        n.representation = Some(enc.encode(&["fixture vector"]).unwrap().remove(0));
        st.put_node(&n).unwrap();
    }
    st.commit().unwrap();
    (st, era)
}

fn setup_route() -> (
    Arc<Mutex<Store>>,
    Arc<std::sync::RwLock<Option<(u64, crate::index::Index)>>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let (st, era) = fixture_store();
    let ix = crate::index::Index::build(&st).unwrap();
    let stamp = st.change_stamp().unwrap();
    *super::RESIDENT_ENCODER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some((era, Box::new(HashEncoder::new(4))));
    std::env::set_var("SUBSTRATE_S2", "1");
    std::env::set_var("SUBSTRATE_S2_POOL", "12");
    (
        Arc::new(Mutex::new(st)),
        Arc::new(std::sync::RwLock::new(Some((stamp, ix)))),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    )
}

fn ctx(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<(u64, crate::index::Index)>>>,
    rebuilding: &Arc<std::sync::atomic::AtomicBool>,
    path: &str,
) -> serde_json::Value {
    // refresh the served stamp (route 503s on stamp drift; reads can bump it)
    {
        let mut g = store.lock().unwrap();
        let ix = crate::index::Index::build(&g).unwrap();
        let stamp = g.change_stamp().unwrap();
        *idx.write().unwrap() = Some((stamp, ix));
    }
    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    let (code, body) = route(store, idx, path, rebuilding, &None, &mut cursor);
    assert_eq!(code, 200, "route {path} -> {code}");
    body
}

/// Margins indexed by shortlist position; the hook repeats/truncates the
/// pattern to the requested doc count (the block scores the top-K slice).
fn margins_hook(by_position: &[f32]) -> crate::kalm_wire::TestMargins {
    let m: Vec<f32> = by_position.to_vec();
    Arc::new(move |_q, texts, _budget| {
        let n = texts.len();
        Ok((0..n).map(|i| m.get(i).copied().unwrap_or(0.0)).collect())
    })
}

fn clear() {
    *crate::kalm_wire::TEST_MARGINS.lock().unwrap() = None;
    std::env::remove_var("SUBSTRATE_KALM_RERANK");
}

fn child(body: &str) {
    if std::env::var("KALM_FRESH_CHILD").is_ok() {
        return;
    }
    let _env_lock = super::WIRE_ENV_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let exe = std::env::current_exe().unwrap();
    let mut cmd = std::process::Command::new(exe);
    for (k, _) in std::env::vars() {
        if k.starts_with("SUBSTRATE_")
            || k.starts_with("AUGMEM_")
            || k.starts_with("NOMIC_")
            || k.starts_with("KALM_")
        {
            cmd.env_remove(&k);
        }
    }
    let st = cmd
        .args([
            "--exact",
            &format!("wire::kalm_recall_tests::{body}"),
            "--ignored",
            "--nocapture",
        ])
        .env("KALM_FRESH_CHILD", "1")
        .status()
        .unwrap();
    assert!(st.success(), "child {body} failed");
}

#[test]
#[ignore]
fn f1_no_param_is_byte_equal_to_flag_off() {
    let (store, idx, rebuilding) = setup_route();
    let q = "/context?q=What%20is%20the%20storage%20quota%3F&k=5&ns=conv%2FD1&project_scoped=0";
    // flag OFF
    clear();
    let base = ctx(&store, &idx, &rebuilding, q);
    // flag ON but NO rerank=1 param
    std::env::set_var("SUBSTRATE_KALM_RERANK", "1");
    let m = margins_hook(&[5.0, 4.0, 3.0, 2.0, 1.0, 0.9]);
    *crate::kalm_wire::TEST_MARGINS.lock().unwrap() = Some(m);
    let noparam = ctx(&store, &idx, &rebuilding, q);
    clear();
    assert_eq!(
        base["ids"], noparam["ids"],
        "no-param must be byte-equal to flag off"
    );
}

#[test]
#[ignore]
fn f2_param_and_flag_reorder_by_margins() {
    let (store, idx, rebuilding) = setup_route();
    let q = "/context?q=What%20is%20the%20storage%20quota%3F&k=5&ns=conv%2FD1&project_scoped=0";
    clear();
    let base = ctx(&store, &idx, &rebuilding, q);
    let base_ids = base["ids"].clone();
    // flag + param: a later shortlist entry gets a dominant margin → the
    // z-score lifts it over the alpha*RRF prior of the front entries.
    std::env::set_var("SUBSTRATE_KALM_RERANK", "1");
    let m = margins_hook(&[0.0, 0.0, 0.0, 0.0, 10.0]);
    *crate::kalm_wire::TEST_MARGINS.lock().unwrap() = Some(m);
    let qp = format!("{q}&rerank=1");
    let rer = ctx(&store, &idx, &rebuilding, &qp);
    clear();
    let rer_ids = rer["ids"].clone();
    assert_ne!(
        base_ids, rer_ids,
        "armed+param must reorder (margins uniform-descending)"
    );
    // the pass's verdict travels with its outcome (best raw score, the first result's score, how many above zero)
    let kr = &rer["lane_detail"]["kalm_recall"];
    assert_eq!(kr["outcome"], "model", "{kr}");
    assert_eq!(kr["best"].as_f64(), Some(10.0), "{kr}");
    assert_eq!(kr["first"].as_f64(), Some(10.0), "{kr}");
    assert_eq!(kr["positive"].as_u64(), Some(1), "{kr}");
}

#[test]
#[ignore]
fn f3_fail_open_returns_s2_order() {
    let (store, idx, rebuilding) = setup_route();
    let q = "/context?q=What%20is%20the%20storage%20quota%3F&k=5&ns=conv%2FD1&project_scoped=0";
    clear();
    let base = ctx(&store, &idx, &rebuilding, q);
    std::env::set_var("SUBSTRATE_KALM_RERANK", "1");
    let err: crate::kalm_wire::TestMargins = Arc::new(|_q, _t, _b| Err("deadline".to_string()));
    *crate::kalm_wire::TEST_MARGINS.lock().unwrap() = Some(err);
    let qp = format!("{q}&rerank=1");
    let rer = ctx(&store, &idx, &rebuilding, &qp);
    clear();
    assert_eq!(
        base["ids"], rer["ids"],
        "fail-open must return the S2 order"
    );
}

#[test]
fn kalm_recall_fixtures() {
    child("f1_no_param_is_byte_equal_to_flag_off");
    child("f2_param_and_flag_reorder_by_margins");
    child("f3_fail_open_returns_s2_order");
}
