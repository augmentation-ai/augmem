//! Wave 1 (`augmem-hardening-w1`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::index::{Index, Weights};
use augmem::mcp;
use augmem::node::{Class, Node};
use augmem::store::Store;
use serde_json::{json, Value};

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn fixture(tag: &str) -> (std::path::PathBuf, Arc<Mutex<Store>>) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("augmem-hw1-{tag}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let st = Store::open(&dir, 1).unwrap();
    (dir, Arc::new(Mutex::new(st)))
}

fn seed_store(st: &Arc<Mutex<Store>>, texts: &[&str], ns: &str) {
    let mut g = st.lock().unwrap();
    for (i, t) in texts.iter().enumerate() {
        let id = g.alloc_ids(1);
        let n = Node::new(id, ns, *t, "hw1", Class::Memory, "hw1", (i + 1) as i64);
        g.put_node(&n).unwrap();
    }
}

#[test]
fn hw1_01_mcp_bounded_frame_and_invalid_utf8_survival() {
    use std::io::Cursor;
    // Invalid UTF-8 frame must report InvalidUtf8 without stopping subsequent valid frames.
    let mut stream = Vec::new();
    stream.extend_from_slice(b"\xff\xfe\xfd\n");
    stream.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n");
    stream.extend_from_slice(&vec![b'x'; 200]);
    stream.extend_from_slice(b"\n");
    stream.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}");
    let mut cur = Cursor::new(stream);
    assert_eq!(
        mcp::read_mcp_frame(&mut cur, 64),
        mcp::McpFrame::InvalidUtf8
    );
    assert_eq!(
        mcp::read_mcp_frame(&mut cur, 64),
        mcp::McpFrame::Line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}".to_string())
    );
    assert_eq!(mcp::read_mcp_frame(&mut cur, 64), mcp::McpFrame::Oversized);
    assert_eq!(
        mcp::read_mcp_frame(&mut cur, 64),
        mcp::McpFrame::Line("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}".to_string())
    );
    assert_eq!(mcp::read_mcp_frame(&mut cur, 64), mcp::McpFrame::Eof);
    assert_eq!(mcp::MAX_MCP_LINE_BYTES, 16 * 1024 * 1024);

    // Also verify cmp_score_desc_id_asc defines a strict total order even with NaN/Inf.
    let mut scored = vec![
        (5u64, f64::NAN),
        (2, 0.5),
        (1, 0.5),
        (4, f64::NEG_INFINITY),
        (3, f64::INFINITY),
        (6, 1.0),
    ];
    scored.sort_by(Index::cmp_score_desc_id_asc);
    assert_eq!(
        scored.iter().map(|x| x.0).collect::<Vec<_>>(),
        vec![6, 1, 2, 3, 4, 5]
    );
    assert_eq!(Index::rrf_term(5.0, 0), 1.0 / 6.0);
    assert_eq!(Index::rrf_term(-1.0, 0), 1.0);
    assert_eq!(Index::rrf_term(f64::NAN, 1), 0.5);
}

#[test]
fn hw1_02_mcp_rejects_invalid_jsonrpc_id_types() {
    let (dir, st) = fixture("badid");
    let bad_lines = [
        r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":[],"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":false,"method":"ping"}"#,
    ];
    let mut bad = Vec::new();
    for line in bad_lines {
        let resp = mcp::handle_line(&st, line).expect("must reply with error");
        let v: Value = serde_json::from_str(&resp).unwrap();
        if v["error"]["code"].as_i64() != Some(-32600) || v["id"] != Value::Null {
            bad.push(format!("{line} -> {resp}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        bad.is_empty(),
        "AUGMEM-W1-02 RED: invalid JSON-RPC 2.0 id types accepted: {bad:?}"
    );
}

#[test]
fn hw1_03_rrf_negative_and_nan_k_never_invert_or_panic() {
    let (dir, st) = fixture("rrfnan");
    seed_store(&st, &["alpha beta gamma", "alpha beta", "alpha"], "ns");
    let idx = Index::build(&st.lock().unwrap()).unwrap();
    let qvec = [1.0f32, 0.0, 0.0];
    let w = Weights::default();

    for &bad_k in &[f64::NAN, f64::NEG_INFINITY, -1.0, -2.0, -100.0] {
        let res = idx.hybrid_query_parents("alpha", &qvec, 10, w, bad_k);
        for (id, sc) in &res {
            assert!(
                sc.is_finite() && *sc >= 0.0,
                "AUGMEM-W1-03 RED: bad_k={bad_k} produced non-finite/negative score {sc} for id={id}"
            );
        }
        for pair in res.windows(2) {
            assert!(
                pair[0].1 > pair[1].1 || (pair[0].1 == pair[1].1 && pair[0].0 < pair[1].0),
                "AUGMEM-W1-03 RED: bad_k={bad_k} misordered {pair:?}"
            );
        }
        let scoped = idx.hybrid_rank_scoped("alpha", &qvec, w, "ns", bad_k);
        for (id, sc) in &scoped {
            assert!(
                sc.is_finite() && *sc >= 0.0,
                "AUGMEM-W1-03 RED: scoped bad_k={bad_k} produced non-finite/negative score {sc} for id={id}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hw1_03_partial_slice_and_build_lanes_nan_safe() {
    let mut vals = [f32::NAN, 1.0, 0.0, f32::NAN, 0.5, -0.25];
    let th = augmem::partial_slice::unscored_threshold(&vals);
    assert!(th.is_none() || th.unwrap().is_finite());
    vals[0] = 2.0;
    let _ = augmem::partial_slice::unscored_threshold(&vals);

    let reg = std::collections::HashMap::new();
    let names = vec!["".to_string(), "a".to_string(), "\0\x07\x1b".to_string()];
    let bindings = vec![];
    let inp = augmem::build_lanes::S1Input {
        explicit_project: None,
        tenant_bindings: &bindings,
        binding_default: None,
        body: "hello world alpha beta",
        registry: &reg,
        candidate_names: &names,
    };
    let plan = augmem::build_lanes::s1_resolve_th(&inp, f64::NAN);
    assert_eq!(plan, augmem::build_lanes::S1Plan::PersonalUnfiled);
}

#[test]
fn hw1_prop_fuzz_mcp_and_rrf_deterministic() {
    // 2,500 deterministic randomized checks covering MCP JSON-RPC framing,
    // schema/auth guards, lexical escaping, and RRF rank invariants.
    let (dir, st) = fixture("propfuzz");
    let texts: Vec<String> = (0..12)
        .map(|i| format!("record {i} alpha_{i} RECALL_K=50 omega"))
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    seed_store(&st, &refs, "project/hw1");
    let idx = Index::build(&st.lock().unwrap()).unwrap();
    let qvec = [0.5f32, 0.5, 0.0];
    let w = Weights::default();

    let mut rng = XorShift64(0x5EED_CAFE_2026);
    let mut checks = 0usize;

    let fuzz_tokens = [
        "{",
        "[]",
        "null",
        "42",
        "\"hi\"",
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"no_such_method"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":"x","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":""}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":"alpha","limit":0}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":"alpha","limit":101}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":"alpha","p_floor":1.5}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":"alpha","p_floor":-0.1}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_save","arguments":{"namespace":"","content":"x"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_save","arguments":{"namespace":"p","content":"x","importance":2.0}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_save","arguments":{"namespace":"p","content":"x","owner":true}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_open","arguments":{"id":"abc"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_open","arguments":{"id":1,"cursor":"bad"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scripted_tools_run","arguments":{"op":"stats","args":[1,2]}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":"alpha \"quoted\" * () OR AND NOT"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_query","arguments":{"query":"unicode \u0007 \u001b caf\u00e9 \ud83d"}}}"#,
    ];
    for i in 0..1500 {
        let raw = if i % 5 == 0 {
            let lim = 1 + rng.next_usize(50);
            json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "tools/call",
                "params": {
                    "name": "memory_query",
                    "arguments": {
                        "query": format!("alpha_{}", rng.next_usize(12)),
                        "limit": lim,
                        "ns": "project/hw1"
                    }
                }
            })
            .to_string()
        } else {
            fuzz_tokens[rng.next_usize(fuzz_tokens.len())].to_string()
        };
        let out = mcp::handle_line(&st, &raw);
        if raw.contains("notifications/initialized") {
            assert!(out.is_none());
        } else {
            let s = out.expect("non-notification must reply");
            let v: Value = serde_json::from_str(&s).expect("reply must be valid JSON");
            assert_eq!(v["jsonrpc"], "2.0");
            assert!(v.get("result").is_some() || v.get("error").is_some());
        }
        checks += 1;
    }

    for i in 0..1000 {
        let k_out = 1 + rng.next_usize(50);
        let rrf_k = match i % 7 {
            0 => 0.0,
            1 => 5.0,
            2 => 60.0,
            3 => 1e9,
            4 => f64::NAN,
            5 => -1.0,
            _ => -((rng.next_usize(20) + 1) as f64) * 0.5,
        };
        let q = match i % 5 {
            0 => "alpha",
            1 => "RECALL_K=50",
            2 => "alpha* \"AND\" (OR) NOT -- ;",
            3 => "",
            _ => "omega",
        };
        let r1 = idx.hybrid_query_parents(q, &qvec, k_out, w, rrf_k);
        let r2 = idx.hybrid_query_parents(q, &qvec, k_out, w, rrf_k);
        assert_eq!(r1, r2, "RRF must be bit-deterministic");
        assert!(r1.len() <= k_out);
        for (id, sc) in &r1 {
            assert!(
                sc.is_finite() && *sc >= 0.0,
                "bad score {sc} for id={id} k={rrf_k}"
            );
        }
        for pair in r1.windows(2) {
            assert!(pair[0].1 > pair[1].1 || (pair[0].1 == pair[1].1 && pair[0].0 < pair[1].0));
        }
        checks += 1;
    }

    let _ = std::fs::remove_dir_all(&dir);
    println!("AUGMEM_HW1_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}
