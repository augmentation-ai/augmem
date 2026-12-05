// RM3 REPRODUCERS D1..D5. The SAME test bodies run on two trees:
//   * RM2 baseline scratch tree  (cargo feature `rm2_tree`: the adapter below talks to the RM2 API)  -> expected to FAIL
//   * RM3 scratch tree           (no feature: the adapter talks to the RM3 API)                       -> expected to PASS
// Both are SCRATCH CRATES holding only the pure modules (no engine, no Index): they prove module logic, not engine integration.
use serde_json::{json, Value};

#[cfg(feature = "rm2_tree")]
mod adapter {
    use super::*;
    use crate::lane_clause::*;

    pub fn two_requests_same_query() -> (Value, Value) {
        // RM2: the only API is a process-wide queue keyed by the exact query text.
        crate::rm2_diag::put(
            "same question",
            "lex_variant",
            json!({"req": "A", "admitted": [111]}),
        );
        crate::rm2_diag::put(
            "same question",
            "lex_variant",
            json!({"req": "B", "admitted": [222]}),
        );
        (
            crate::rm2_diag::take("same question"),
            crate::rm2_diag::take("same question"),
        )
    }

    pub fn abandoned_request_then_next() -> Value {
        crate::rm2_diag::put(
            "abandoned question",
            "clause_repr",
            json!({"req": "A", "admitted": [333]}),
        );
        // request A returns early (deadline / error) and never calls take; request B asks the same question
        crate::rm2_diag::take("abandoned question")
    }

    pub fn route_runs_lane_or_refuses(route: &str) -> (bool, bool) {
        // RM2 wiring (static fact, see RM3-DEFECTS.md D3): the lane hook sits inside Index::hybrid_query_parents_budgeted, which only
        // the global/exclude_ns branch of hybrid_for calls. ns / ns_multi call Index::hybrid_rank_scoped, which never reaches it, and
        // nothing is recorded there. STAND-IN: this encodes that wiring, it does not execute the engine.
        let ran = route == "global" || route == "exclude_ns";
        (ran, false)
    }

    pub fn stale_clause_admitted(change: &str) -> Vec<u64> {
        let relay = "HTTP TaskTalk deployed and healthy at 80daef19e. Separately, the voice fallback is throttled; the agent is handling it.";
        let n = NodeIn {
            id: 7,
            content: relay.to_string(),
            content_hash: format!("{:064x}", 7),
        };
        let p = plan(std::slice::from_ref(&n), &[7]).unwrap();
        let tok = authorize_apply(&p, true, &p.digest.clone()).unwrap();
        let mut emb = |_: &str| -> Result<Vec<f32>, String> { Ok(vec![1.0, 0.0, 0.0, 0.0]) };
        let text = build_sidecar(&p, std::slice::from_ref(&n), &tok, "e1", &mut emb).unwrap();
        let sc = Sidecar::from_jsonl(&text).unwrap();
        let _ = change; // RM2's run_lane has no input through which the live node's body, namespace or store could be passed
        let (_, d) = run_lane(
            vec![(1, 1.0); 20],
            &[1.0, 0.0, 0.0, 0.0],
            Some(&sc),
            Some("e1"),
            Knobs::parse(Some("lane"), None, None, None),
        );
        d.admitted
    }
}

#[cfg(not(feature = "rm2_tree"))]
mod adapter {
    use super::*;
    use crate::lane_clause::*;
    use crate::rm3_ctx::*;

    pub fn two_requests_same_query() -> (Value, Value) {
        let (a, b) = (DiagCtx::new(), DiagCtx::new());
        a.put("lex_variant", json!({"req": "A", "admitted": [111]}));
        b.put("lex_variant", json!({"req": "B", "admitted": [222]}));
        (a.take(), b.take())
    }

    pub fn abandoned_request_then_next() -> Value {
        let a = DiagCtx::new();
        a.put("clause_repr", json!({"req": "A", "admitted": [333]}));
        drop(a); // request A is abandoned without take
        DiagCtx::new().take() // request B has its own context
    }

    struct Probe {
        calls: std::cell::Cell<usize>,
    }
    struct L;
    impl Live for L {
        fn era_hex(&self) -> Option<String> {
            Some("e1".into())
        }
        fn store_id(&self) -> Option<String> {
            Some("S".into())
        }
        fn node_fresh(&self, _: u64, _: &str, _: &str) -> bool {
            true
        }
        fn scope_keep(&self, ids: Vec<u64>) -> Vec<u64> {
            ids
        }
    }
    impl Deps for Probe {
        fn has_term(&self, _: &str) -> bool {
            false
        }
        fn rank(&self, _: &str, _: usize) -> Vec<u64> {
            self.calls.set(self.calls.get() + 1);
            vec![9001]
        }
        fn sidecar(&self) -> Option<&Sidecar> {
            None
        }
        fn live(&self) -> &dyn Live {
            &L
        }
    }

    pub fn route_runs_lane_or_refuses(route: &str) -> (bool, bool) {
        let scope = match route {
            "global" => Scope::Global,
            "exclude_ns" => Scope::Excluding(vec!["x/".into()]),
            "ns" => Scope::Prefix("p/q".into()),
            _ => Scope::Multi(vec!["a".into(), "b".into()]),
        };
        let p = Probe {
            calls: std::cell::Cell::new(0),
        };
        let ctx = DiagCtx::new();
        let never = || false;
        let gate = Gate::new(std::time::Duration::from_secs(30), None, &never);
        let kv = crate::lane_variant::Knobs::parse(Some("1"), None, None, None);
        let base: Vec<(u64, f64)> = (0..40).map(|i| (100 + i, 1.0)).collect();
        let _ = expand(
            "what did the quasar deploy report",
            &[1.0; 4],
            base,
            400,
            &scope,
            kv,
            Knobs::OFF,
            &p,
            &ctx,
            &gate,
        );
        let refused = ctx.take()["rm3_scope"]["status"] == "refused_scoped";
        (p.calls.get() > 0, refused)
    }

    pub fn stale_clause_admitted(change: &str) -> Vec<u64> {
        let relay = "HTTP TaskTalk deployed and healthy at 80daef19e. Separately, the voice fallback is throttled; the agent is handling it.";
        let n = NodeIn {
            id: 7,
            namespace: "ns/a".into(),
            content: relay.to_string(),
            content_hash: format!("{:064x}", 7),
        };
        let p = plan(std::slice::from_ref(&n), &[7]).unwrap();
        let tok = authorize_apply(&p, true, &p.digest.clone()).unwrap();
        let mut emb = |_: &str| -> Result<Vec<f32>, String> { Ok(vec![1.0, 0.0, 0.0, 0.0]) };
        let text = build_sidecar(&p, std::slice::from_ref(&n), &tok, "e1", "S1", &mut emb).unwrap();
        let sc = Sidecar::from_jsonl(&text).unwrap();
        struct Lv {
            store: &'static str,
            node: Option<(String, String)>,
        }
        impl Live for Lv {
            fn era_hex(&self) -> Option<String> {
                Some("e1".into())
            }
            fn store_id(&self) -> Option<String> {
                Some(self.store.into())
            }
            fn node_fresh(&self, id: u64, ns: &str, ch: &str) -> bool {
                id == 7
                    && self
                        .node
                        .as_ref()
                        .map(|(n, c)| n == ns && c == ch)
                        .unwrap_or(false)
            }
            fn scope_keep(&self, ids: Vec<u64>) -> Vec<u64> {
                ids
            }
        }
        let fresh = Some(("ns/a".to_string(), format!("{:064x}", 7)));
        let live = match change {
            "body_changed" => Lv {
                store: "S1",
                node: Some(("ns/a".into(), format!("{:064x}", 8))),
            },
            "namespace_moved" => Lv {
                store: "S1",
                node: Some(("ns/b".into(), format!("{:064x}", 7))),
            },
            "other_store" => Lv {
                store: "S2",
                node: fresh,
            },
            "node_gone" => Lv {
                store: "S1",
                node: None,
            },
            _ => Lv {
                store: "S1",
                node: fresh,
            },
        };
        let (_, d) = run_lane(
            vec![(1, 1.0); 20],
            &[1.0, 0.0, 0.0, 0.0],
            Some(&sc),
            &live,
            Knobs::parse(Some("lane"), None, None, None),
        );
        d.admitted
    }
}

// ---- D1 -------------------------------------------------------------------------------------------------------------------
#[test]
fn d1_two_requests_with_the_same_query_text_get_their_own_records() {
    let (a, b) = adapter::two_requests_same_query();
    assert_eq!(
        a["lex_variant"]["req"], "A",
        "request A must see its own record, got {a}"
    );
    assert_eq!(
        a["lex_variant"]["admitted"],
        json!([111]),
        "request A must not receive B's node ids, got {a}"
    );
    assert_eq!(
        b["lex_variant"]["req"], "B",
        "request B must see its own record, got {b}"
    );
}

#[test]
fn d1_an_abandoned_request_leaves_nothing_for_the_next_request() {
    let b = adapter::abandoned_request_then_next();
    assert!(
        b.is_null(),
        "request B received a record that belongs to abandoned request A: {b}"
    );
}

// ---- D2 -------------------------------------------------------------------------------------------------------------------
// Env-driven, so each value runs in a child process of this same test binary (the OnceLock knob caches and parallel tests make an
// in-process set_var unsafe). The child asserts that the diag switch and the clause lane agree on one value.
#[test]
fn d2_child_probe() {
    let Ok(v) = std::env::var("RM3_D2_VALUE") else {
        return;
    };
    let lane_acts = crate::lane_clause::Knobs::from_env().mode != crate::lane_clause::Mode::Off;
    assert_eq!(crate::lane_clause::enabled(), lane_acts);
    assert_eq!(
        crate::rm2_diag::enabled(),
        lane_acts,
        "SUBSTRATE_CLAUSE_REPR={v:?}: lane acts={lane_acts} but rm2_diag::enabled() disagrees"
    );
}

#[test]
fn d2_diag_switch_and_clause_lane_agree_on_every_value() {
    let exe = std::env::current_exe().unwrap();
    let mut failures = Vec::new();
    for v in ["measure", "lane", "LANE", " lane ", "1", "true", "0", ""] {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["d2_child_probe", "--test-threads=1", "--nocapture"])
            .env("RM3_D2_VALUE", v)
            .env("SUBSTRATE_CLAUSE_REPR", v);
        for k in [
            "SUBSTRATE_PARTIAL_SLICE",
            "SUBSTRATE_LEX_VARIANT_LANE",
            "SUBSTRATE_RM2_DIAG",
            "SUBSTRATE_CLAUSE_SIDECAR",
        ] {
            cmd.env_remove(k);
        }
        let out = cmd.output().unwrap();
        if !out.status.success() {
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let line = all
                .lines()
                .find(|l| l.contains("disagrees"))
                .unwrap_or("child failed")
                .to_string();
            failures.push(format!("SUBSTRATE_CLAUSE_REPR={v:?}: {line}"));
        }
    }
    assert!(
        failures.is_empty(),
        "flag value sets differ between the lane and the diag switch:\n{}",
        failures.join("\n")
    );
}

// ---- D3 -------------------------------------------------------------------------------------------------------------------
#[test]
fn d3_every_route_either_runs_the_lane_or_says_it_refused() {
    let mut silent = Vec::new();
    for route in ["global", "exclude_ns", "ns", "ns_multi"] {
        let (ran, refused) = adapter::route_runs_lane_or_refuses(route);
        if !ran && !refused {
            silent.push(route);
        }
    }
    assert!(
        silent.is_empty(),
        "routes that bypassed the lane silently: {silent:?}"
    );
}

// ---- D4 -------------------------------------------------------------------------------------------------------------------
#[test]
fn d4_baseline_a_fresh_sidecar_node_is_admitted() {
    assert_eq!(adapter::stale_clause_admitted("none"), vec![7]);
}

#[test]
fn d4_a_stale_sidecar_node_is_never_admitted() {
    let mut bad = Vec::new();
    for change in [
        "body_changed",
        "namespace_moved",
        "other_store",
        "node_gone",
    ] {
        let a = adapter::stale_clause_admitted(change);
        if !a.is_empty() {
            bad.push(format!("{change}: admitted {a:?}"));
        }
    }
    assert!(
        bad.is_empty(),
        "stale sidecar data reached the pool: {bad:?}"
    );
}

// ---- D5 (same API on both trees) ------------------------------------------------------------------------------------------
#[test]
fn d5_merge_tail_never_displaces_a_base_candidate() {
    use crate::lane_variant::merge_tail;
    let base: Vec<(u64, f64)> = (0..40).map(|i| (100 + i, 1.0 - i as f64 * 0.01)).collect();
    let (out, admitted, dropped) = merge_tail(base.clone(), &[7, 8, 9, 10], 4, 10);
    assert!(dropped.is_empty(), "dropped base candidates: {dropped:?}");
    assert_eq!(
        &out[..base.len()],
        &base[..],
        "the base pool must be an untouched prefix"
    );
    assert_eq!(out.len(), base.len() + admitted.len());
    assert_eq!(admitted, vec![7, 8, 9, 10]);
}

#[test]
fn d5_variant_run_lane_keeps_every_base_id() {
    use crate::lane_variant::*;
    let base: Vec<(u64, f64)> = (0..40).map(|i| (100 + i, 1.0 - i as f64 * 0.01)).collect();
    let kn = Knobs::parse(Some("1"), Some("4"), Some("10"), Some("core"));
    let (out, d) = run_lane(
        "what did the quasar deploy report",
        base.clone(),
        400,
        kn,
        &|_| false,
        &|_, _| vec![7, 8, 9, 10],
    );
    assert_eq!(d.status, "admitted");
    for (id, _) in &base {
        assert!(
            out.iter().any(|x| x.0 == *id),
            "base candidate {id} was displaced"
        );
    }
}
