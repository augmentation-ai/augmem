use super::*;

fn env_of(pairs: Vec<(&str, &str)>) -> impl Fn(&str) -> Option<String> {
    let owned: Vec<(String, String)> = pairs
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k: &str| owned.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
}

#[test]
fn flag_is_one_is_exact() {
    for v in ["1", " 1 ", "1\n"] {
        assert!(flag_is_one(Some(v)), "{v:?}");
    }
    for v in [
        "0", "", "true", "on", "yes", "lane", "measure", "11", "01", " ",
    ] {
        assert!(!flag_is_one(Some(v)), "{v:?}");
    }
    assert!(!flag_is_one(None));
}

#[test]
fn rm3_d2_one_value_set_for_every_switch() {
    assert!(!enabled_from(&env_of(vec![])), "nothing set: off");
    for k in [
        DIAG_ENV,
        "SUBSTRATE_PARTIAL_SLICE",
        "SUBSTRATE_LEX_VARIANT_LANE",
    ] {
        assert!(enabled_from(&env_of(vec![(k, "1")])), "{k}=1 arms");
        assert!(
            !enabled_from(&env_of(vec![(k, "true")])),
            "{k}=true does not"
        );
        assert!(
            !enabled_from(&env_of(vec![(k, "lane")])),
            "{k}=lane does not"
        );
    }
    for v in ["measure", "lane", " LANE ", "Measure"] {
        assert!(
            enabled_from(&env_of(vec![("SUBSTRATE_CLAUSE_REPR", v)])),
            "SUBSTRATE_CLAUSE_REPR={v:?} arms"
        );
    }
    for v in ["1", "true", "on", "", "laneX", "0"] {
        assert!(
            !enabled_from(&env_of(vec![("SUBSTRATE_CLAUSE_REPR", v)])),
            "SUBSTRATE_CLAUSE_REPR={v:?} is OFF (documented set is measure|lane)"
        );
    }
}

#[test]
fn every_lane_parser_agrees_with_the_shared_rule() {
    for v in [
        None,
        Some("1"),
        Some(" 1 "),
        Some("0"),
        Some("true"),
        Some("lane"),
        Some(""),
    ] {
        assert_eq!(
            crate::partial_slice::Knobs::parse(v, None, None, None, None).on,
            flag_is_one(v),
            "partial_slice {v:?}"
        );
        assert_eq!(
            crate::lane_variant::Knobs::parse(v, None, None, None).on,
            flag_is_one(v),
            "lane_variant {v:?}"
        );
    }
    for v in [
        None,
        Some("1"),
        Some("measure"),
        Some("lane"),
        Some(" LANE "),
        Some("true"),
        Some(""),
    ] {
        let armed = crate::lane_clause::Knobs::parse(v, None, None, None).mode
            != crate::lane_clause::Mode::Off;
        let get = |k: &str| {
            if k == "SUBSTRATE_CLAUSE_REPR" {
                v.map(|s| s.to_string())
            } else {
                None
            }
        };
        assert_eq!(armed, enabled_from(&get), "clause {v:?}");
    }
}

use serde_json::json;

// Root review reproducer: two request threads use identical text but belong to
// different scopes. Diagnostic IDs must remain attached to their own request.
#[test]
fn concurrent_identical_queries_do_not_exchange_candidate_ids() {
    let ctx_a = crate::rm3_ctx::DiagCtx::new();
    let ctx_b = crate::rm3_ctx::DiagCtx::new();
    let (a_ready, a_wait) = std::sync::mpsc::channel();
    let (b_ready, b_wait) = std::sync::mpsc::channel();
    let (a_done, a_done_wait) = std::sync::mpsc::channel();
    let first = std::thread::spawn(move || {
        ctx_a.put(
            "lex_variant",
            json!({"query":"root-concurrent-scope-query", "scope":"private-a", "ids":[101]}),
        );
        a_ready.send(()).unwrap();
        b_wait.recv().unwrap();
        let result = ctx_a.take();
        a_done.send(()).unwrap();
        result
    });
    let second = std::thread::spawn(move || {
        a_wait.recv().unwrap();
        ctx_b.put(
            "lex_variant",
            json!({"query":"root-concurrent-scope-query", "scope":"private-b", "ids":[202]}),
        );
        b_ready.send(()).unwrap();
        a_done_wait.recv().unwrap();
        ctx_b.take()
    });
    let a = first.join().unwrap();
    let b = second.join().unwrap();
    assert_eq!(
        a["lex_variant"]["ids"],
        json!([101]),
        "first request received another scope's IDs"
    );
    assert_eq!(
        b["lex_variant"]["ids"],
        json!([202]),
        "second request lost its diagnostic"
    );
}
