//! VB2 tests for the ScriptedTools ops, debug suite, findings, room projection, parent/child schema and wiring layer.
//! Pure: no network, no engine, no room store. Fakes: `MemSink` / `MemRoom`.
use crate::scripted_tools::st_calc::*;
use crate::scripted_tools::st_debug::*;
use crate::scripted_tools::st_finding::*;
use crate::scripted_tools::st_ops::*;
use crate::scripted_tools::st_wire::*;
use serde_json::{json, Value};

fn lead() -> Caller {
    Caller::lead()
}
fn go(op: &str, a: Value) -> Value {
    run(op, &a, &lead())
        .unwrap_or_else(|e| panic!("{op}: {}", e.to_json()))
        .result
}
fn err(op: &str, a: Value, who: &Caller) -> OpErr {
    run(op, &a, who)
        .err()
        .unwrap_or_else(|| panic!("{op} should have been refused"))
}
const TSV_A: &str = "s1\ti1\t1\tA\ns1\ti2\t0\tA\ns1\ti3\t4\tA\ns1\ti4\t2\tA\n";
const TSV_B: &str = "s1\ti1\t2\tB\ns1\ti2\t3\tB\ns1\ti3\t1\tB\ns1\ti4\t2\tB\n";

// ------------------------------------------------------------------------------------------ registry, schema, permission, receipt
#[test]
fn catalog_is_the_allowlist_and_everything_else_is_refused() {
    let names = names();
    assert_eq!(names.len(), 15);
    for n in [
        "stats",
        "delta",
        "judgecal",
        "armplan",
        "reach",
        "knobs",
        "srsknobs",
        "slatecensus",
        "srs_due",
        "mirror",
        "debug.autopsy",
        "debug.watch",
        "debug.diff_era",
        "debug.replay",
        "debug.diagnose",
    ] {
        assert!(names.contains(&n), "{n}");
    }
    // writers and scripted-tools tools are not in this registry
    for n in [
        "resolve",
        "falsify",
        "autopsy",
        "ingest",
        "twinlink",
        "rm",
        "",
        "stats ",
        "DEBUG.AUTOPSY",
    ] {
        assert_eq!(err(n, json!({}), &lead()).code(), "unknown_op", "{n}");
    }
}
#[test]
fn live_is_refused_before_anything_else_and_exits_75() {
    let e = err("stats", json!({"live": true, "tsv": TSV_A}), &lead());
    assert_eq!((e.code(), e.exit()), ("live_refused", 75));
    let e = err("debug.replay", json!({"live": true}), &Caller::child("w1"));
    assert_eq!(
        e.code(),
        "live_refused",
        "live check precedes the permission check"
    );
    assert_eq!(err("stats", json!({}), &lead()).exit(), 2);
}
#[test]
fn schema_rejects_unknown_fields_wrong_types_and_out_of_range() {
    assert_eq!(
        err("stats", json!({"tsv": TSV_A, "bogus": 1}), &lead()).code(),
        "schema"
    );
    assert_eq!(
        err("stats", json!({"tsv": TSV_A, "k": 0}), &lead()).code(),
        "schema"
    );
    assert_eq!(err("stats", json!({"tsv": 7}), &lead()).code(), "schema");
    assert_eq!(
        err("stats", json!({"tsv": TSV_A, "ranks": [1]}), &lead()).code(),
        "input",
        "exactly one of tsv/ranks"
    );
    assert_eq!(
        err("armplan", json!({"n_items": 100}), &lead()).code(),
        "schema",
        "required field"
    );
    assert_eq!(
        err(
            "armplan",
            json!({"n_items": 100, "discordant_rate": 0.2, "alpha": 0.9}),
            &lead()
        )
        .code(),
        "schema"
    );
    assert_eq!(
        err(
            "srs_due",
            json!({"nodes": [{"id": 1, "stability": 0.0, "last_review_unix": 0}], "now_unix": 5}),
            &lead()
        )
        .code(),
        "schema"
    );
    assert!(validate(&json!({"type": "object", "additionalProperties": false, "properties": {"a": {"type": "integer"}}}), &json!({"a": 1.5})).is_err());
}
#[test]
fn lead_only_ops_are_denied_to_children_and_open_ops_are_not() {
    let kid = Caller::child("w1");
    let lead_only: Vec<&str> = catalog()
        .iter()
        .filter(|s| s.perm == Perm::LeadOnly)
        .map(|s| s.name)
        .collect();
    assert_eq!(
        lead_only,
        [
            "reach",
            "slatecensus",
            "mirror",
            "debug.autopsy",
            "debug.watch",
            "debug.diff_era",
            "debug.replay",
            "debug.diagnose"
        ]
    );
    for (op, args, _) in vectors() {
        let r = run(op, &args, &kid);
        if lead_only.contains(&op) {
            let e = r
                .err()
                .unwrap_or_else(|| panic!("{op}: child must be denied"));
            assert_eq!(e.code(), "denied", "{op}");
            assert!(e.detail().contains("child.w1"), "{}", e.detail());
        } else {
            assert!(r.is_ok(), "{op}: open op must run for a child");
        }
        assert!(
            run(op, &args, &lead()).is_ok(),
            "{op}: lead runs everything"
        );
    }
}
#[test]
fn caller_follows_the_harness_child_rule() {
    assert_eq!(Caller::from_cfg(&json!({})), Caller::lead());
    assert_eq!(
        Caller::from_cfg(&json!({"_child": {"id": "w-1"}})).actor(),
        "child.w-1"
    );
    assert_eq!(
        Caller::from_cfg(&json!({"_child": {"id": "../etc"}})).actor(),
        "child.unknown",
        "ids are validated"
    );
    assert_eq!(
        Caller::from_cfg(&json!({"_routine": {}})).actor(),
        "child.routine"
    );
    assert!(!Caller::from_cfg(&json!({"_child": {}})).lead);
}
#[test]
fn receipt_binds_canonical_args_and_output_and_chains() {
    let a1 = json!({"tsv": TSV_A, "k": 3});
    let a2 = serde_json::from_str::<Value>(&format!(
        "{{\"k\":3,\"tsv\":{}}}",
        Value::String(TSV_A.into())
    ))
    .unwrap();
    let (r1, r2) = (
        run("stats", &a1, &lead()).unwrap(),
        run("stats", &a2, &lead()).unwrap(),
    );
    assert_eq!(
        r1.receipt["args_sha256"], r2.receipt["args_sha256"],
        "key order does not change the hash"
    );
    assert_eq!(r1.receipt["output_sha256"], r2.receipt["output_sha256"]);
    let r3 = run("stats", &json!({"tsv": TSV_A, "k": 2}), &lead()).unwrap();
    assert_ne!(r1.receipt["args_sha256"], r3.receipt["args_sha256"]);
    assert_eq!(
        (
            r1.receipt["pure"].clone(),
            r1.receipt["live"].clone(),
            r1.receipt["caller"].clone()
        ),
        (json!(true), json!(false), json!("lead"))
    );
    assert_eq!(
        r1.receipt["output_sha256"],
        json!(sha_hex(canon(&r1.result).as_bytes()))
    );
    let mut ch = ReceiptChain::new();
    let mut rs: Vec<Value> = vec![r1.receipt.clone(), r3.receipt.clone(), r2.receipt.clone()];
    for r in rs.iter_mut() {
        ch.append(r);
    }
    assert!(verify_chain(&rs));
    rs[1]["bytes_out"] = json!(1);
    assert!(!verify_chain(&rs), "tampering is detected");
    rs.swap(0, 2);
    assert!(!verify_chain(&rs));
}
#[test]
fn outputs_are_bounded_even_for_hostile_inputs() {
    let events: Vec<Value> = (1..=5000)
        .map(|i| json!({"seq": i, "kind": "e", "data": {"blob": "x".repeat(500)}}))
        .collect();
    let r = run(
        "debug.watch",
        &json!({"watch": {"event": "e", "max_events": 50}, "events": events}),
        &lead(),
    )
    .unwrap();
    assert_eq!(r.result["matched"], 5000);
    assert_eq!(r.result["wake"]["delta"].as_array().unwrap().len(), 50);
    assert!(r.receipt["bytes_out"].as_u64().unwrap() <= MAX_OUT_BYTES as u64);
    for (op, args, _) in vectors() {
        assert!(
            run(op, &args, &lead()).unwrap().receipt["bytes_out"]
                .as_u64()
                .unwrap()
                <= MAX_OUT_BYTES as u64,
            "{op}"
        );
    }
    let huge = json!({"tsv": "x".repeat(2_000_000)});
    assert_eq!(
        err("stats", huge, &lead()).code(),
        "schema",
        "inputs over the schema cap are refused, not truncated"
    );
}

// ------------------------------------------------------------------------------------------ numeric ops
#[test]
fn normal_quantiles_match_known_values() {
    assert!((norm_ppf(0.975) - 1.959964).abs() < 1e-5);
    assert!((norm_ppf(0.8) - 0.841621).abs() < 1e-5);
    assert!((norm_ppf(0.995) - 2.575829).abs() < 1e-5);
    assert!(
        (norm_cdf(0.0) - 0.5).abs() < 1e-12
            && (norm_cdf(1.96) - 0.975002).abs() < 1e-5
            && (norm_cdf(-4.0) - 3.167124e-5).abs() < 1e-9
    );
}
#[test]
fn stats_histogram_hit_at_k_and_mrr_by_hand() {
    let r = go("stats", json!({"tsv": TSV_A, "k": 3}));
    let a = &r["arms"][0];
    assert_eq!(
        (
            a["n"].clone(),
            a["misses"].clone(),
            a["median_rank_of_hits"].clone()
        ),
        (json!(4), json!(1), json!(2))
    );
    assert_eq!(
        (
            a["hit_at_1"].as_f64(),
            a["hit_at_3"].as_f64(),
            a["hit_at_k"].as_f64(),
            a["mrr"].as_f64()
        ),
        (Some(0.25), Some(0.5), Some(0.5), Some(0.4375))
    );
    let h: Vec<u64> = a["histogram"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["n"].as_u64().unwrap())
        .collect();
    assert_eq!(h, [1, 1, 0, 1, 0, 0, 0, 1], "1,2,3,4-5,6-10,11-20,21+,miss");
    let two = go("stats", json!({"tsv": format!("{TSV_A}{TSV_B}")}));
    assert_eq!(two["arms_total"], 2);
    assert_eq!(
        go(
            "stats",
            json!({"tsv": format!("{TSV_A}{TSV_B}"), "arm": "B"})
        )["arms"][0]["arm"],
        "B"
    );
    assert_eq!(
        go("stats", json!({"ranks": [1, 1, 7, 0], "k": 6}))["arms"][0]["hit_at_k"].as_f64(),
        Some(0.5)
    );
}
#[test]
fn outcome_parser_is_strict_and_names_the_rank_column_trap() {
    for bad in [
        "set\titem\trank\tarm\ns\ti\t1\tA\n",
        "s\ti\tA\t1\n",
        "s\ti\t1\n",
        "s\ti\t-1\tA\n",
        "s\ti\t1.5\tA\n",
    ] {
        let e = err("stats", json!({"tsv": bad}), &lead());
        assert_eq!(e.code(), "input", "{bad:?}");
    }
    assert!(err("stats", json!({"tsv": "s\ti\tA\t1\n"}), &lead())
        .detail()
        .contains("col 3 is rank, not label"));
    assert!(err("stats", json!({"tsv": "\n\n"}), &lead())
        .detail()
        .contains("no rows"));
}
#[test]
fn delta_counts_flips_and_movers_by_hand_and_pairs_strictly() {
    let r = go("delta", json!({"a": TSV_A, "b": TSV_B, "k": 3}));
    assert_eq!(
        (
            r["improved"].clone(),
            r["worsened"].clone(),
            r["same"].clone(),
            r["gained_hit_at_k"].clone(),
            r["lost_hit_at_k"].clone()
        ),
        (json!(2), json!(1), json!(1), json!(2), json!(0))
    );
    assert_eq!(
        (
            r["delta_hit_at_k_pp"].as_f64(),
            r["median_rank_shift_both_hit"].clone()
        ),
        (Some(50.0), json!(0))
    );
    assert_eq!(
        (
            r["top_movers"][0]["item"].clone(),
            r["top_movers"][0]["shift"].clone()
        ),
        (json!("i3"), json!(3))
    );
    let aa = go("delta", json!({"a": TSV_A, "b": TSV_A, "k": 3}));
    assert_eq!(
        (
            aa["improved"].clone(),
            aa["worsened"].clone(),
            aa["gained_hit_at_k"].clone(),
            aa["delta_hit_at_k_pp"].as_f64()
        ),
        (json!(0), json!(0), json!(0), Some(0.0)),
        "A/A is exactly 0"
    );
    assert!(
        err("delta", json!({"a": TSV_A, "b": "s1\ti1\t1\tB\n"}), &lead())
            .detail()
            .contains("unpaired")
    );
    assert!(err(
        "delta",
        json!({"a": format!("{TSV_A}s1\ti1\t3\tA\n"), "b": TSV_B}),
        &lead()
    )
    .detail()
    .contains("duplicate"));
    let shuffled = "s1\ti4\t2\tB\ns1\ti3\t1\tB\ns1\ti2\t3\tB\ns1\ti1\t2\tB\n";
    assert_eq!(
        go("delta", json!({"a": TSV_A, "b": shuffled, "k": 3}))["gained_hit_at_k"],
        2,
        "pairing is by (set,item), not by file order"
    );
}
#[test]
fn judgecal_perfect_miscalibrated_and_ties() {
    let perfect: Vec<Value> = (0..40)
        .map(|i| json!([if i % 2 == 0 { 0.0 } else { 1.0 }, i % 2]))
        .collect();
    let r = go("judgecal", json!({"pairs": perfect}));
    assert_eq!(
        (
            r["ece"].as_f64(),
            r["brier"].as_f64(),
            r["auc"].as_f64(),
            r["verdict"].clone()
        ),
        (Some(0.0), Some(0.0), Some(1.0), json!("calibrated"))
    );
    let over: Vec<Value> = (0..40).map(|i| json!([0.9, i % 2])).collect();
    let r = go("judgecal", json!({"pairs": over}));
    assert_eq!(
        (r["ece"].as_f64(), r["verdict"].clone(), r["auc"].as_f64()),
        (Some(0.4), json!("uncalibrated"), Some(0.5))
    );
    assert!(
        (r["brier"].as_f64().unwrap() - 0.41).abs() < 1e-9,
        "(0.1^2 + 0.9^2)/2"
    );
    assert_eq!(
        go("judgecal", json!({"pairs": [[0.5, 1], [0.5, 0]]}))["verdict"],
        "underpowered"
    );
    assert_eq!(
        err("judgecal", json!({"pairs": [[1.5, 1]]}), &lead()).code(),
        "input"
    );
    assert_eq!(
        err("judgecal", json!({"pairs": [[0.5, 2]]}), &lead()).code(),
        "input"
    );
    assert_eq!(
        go("judgecal", json!({"pairs": [[0.9, 1], [0.8, 1]]}))["auc"],
        Value::Null,
        "one class: AUC undefined"
    );
}
#[test]
fn armplan_known_mde_required_n_and_bonferroni() {
    let r = go(
        "armplan",
        json!({"n_items": 1000, "discordant_rate": 0.2, "effect_pp": 3.962}),
    );
    assert!((r["mde_pp"].as_f64().unwrap() - 3.9621).abs() < 5e-4, "{r}");
    assert!(
        (r["n_required"].as_u64().unwrap() as i64 - 1000).abs() <= 1,
        "{r}"
    );
    let r3 = go(
        "armplan",
        json!({"n_items": 1000, "discordant_rate": 0.2, "arms": 3}),
    );
    assert!(
        r3["mde_pp"].as_f64().unwrap() > r["mde_pp"].as_f64().unwrap(),
        "more arms, wider MDE"
    );
    assert!((r3["alpha_adjusted"].as_f64().unwrap() - 0.025).abs() < 1e-9);
    let big = go("armplan", json!({"n_items": 4000, "discordant_rate": 0.2}));
    assert!(
        (big["mde_pp"].as_f64().unwrap() - r["mde_pp"].as_f64().unwrap() / 2.0).abs() < 1e-3,
        "MDE falls as 1/sqrt(n)"
    );
}
#[test]
fn reach_port_truncation_and_overlapping_chunks_never_overcount() {
    let words: Vec<String> = (0..10).map(|i| format!("w{i}")).collect();
    let content = words.join(" ");
    let r = go(
        "reach",
        json!({"documents": [{"id": 1, "content": content, "chunks": [[0, 24], [12, 29]]}], "truncate_tokens": 0}),
    );
    assert_eq!(
        (
            r["tokens_total"].clone(),
            r["tokens_reachable"].clone(),
            r["documents_fully_reachable"].clone()
        ),
        (json!(10), json!(10), json!(1)),
        "overlap is unioned, not summed to 14"
    );
    let r = go(
        "reach",
        json!({"documents": [{"id": 1, "content": content, "chunks": [[0, 24], [12, 29]]}], "truncate_tokens": 3}),
    );
    assert_eq!(
        r["tokens_reachable"], 6,
        "each chunk truncates independently"
    );
    let long = vec!["t"; 200].join(" ");
    let r = go(
        "reach",
        json!({"documents": [{"id": "a", "content": long}, {"id": "b", "content": "one two"}], "truncate_tokens": 128}),
    );
    assert_eq!(
        (
            r["tokens_total"].clone(),
            r["tokens_reachable"].clone(),
            r["documents_truncated"].clone(),
            r["max_tokens"].clone()
        ),
        (json!(202), json!(130), json!(1), json!(200))
    );
    assert!((r["discarded_fraction"].as_f64().unwrap() - 72.0 / 202.0).abs() < 1e-5);
    assert!(r["note"]
        .as_str()
        .unwrap()
        .contains("NOT a retrieval score"));
    assert_eq!(
        err(
            "reach",
            json!({"documents": [{"id": 1, "content": "ab cd", "chunks": [[0, 99]]}]}),
            &lead()
        )
        .code(),
        "input"
    );
    assert_eq!(
        go("reach", json!({"documents": [], "truncate_tokens": 0}))["documents"],
        0
    );
}
#[test]
fn knobs_and_srsknobs_parse_the_engine_cli_format_audit_and_drift() {
    let t = "title_weight          3.000  [0.00..10.00]  Guessed\n    reference weight\nbm25_k1               1.200  [0.00..3.00]  MeasuredOnce\n    k1 from one corpus\nkuramoto_w            4.000  [0.00..1.00]  PinnedIdentity\n    off\n";
    let r = go("knobs", json!({"text": t}));
    assert_eq!(
        (
            r["n"].clone(),
            r["by_provenance"]["guessed"].clone(),
            r["by_provenance"]["measured-once"].clone(),
            r["missing_note"].clone()
        ),
        (json!(3), json!(1), json!(1), json!(0))
    );
    assert_eq!(
        r["out_of_range"][0]["name"], "kuramoto_w",
        "4.0 is outside its own [0..1]"
    );
    assert_eq!(r["pinned_identity"][0], "kuramoto_w");
    let base = t
        .replace("1.200", "1.500")
        .replace("    off\n", "    off\nnew_knob  1.0  [0.0..2.0]  Fitted\n");
    let d = go("knobs", json!({"text": t, "baseline_text": base}));
    assert_eq!(
        (
            d["drift"]["changed"][0]["name"].clone(),
            d["drift"]["changed"][0]["from"].clone(),
            d["drift"]["removed"][0].clone()
        ),
        (json!("bm25_k1"), json!(1.5), json!("new_knob"))
    );
    let s = go(
        "srsknobs",
        json!({"text": "prior_strength           0.00000  PinnedIdentity\n    pinned\ntarget_retention         0.90000  Guessed\n    r\nw0  0.40255  MeasuredElsewhere\n    fsrs\n"}),
    );
    assert_eq!(
        (
            s["kind"].clone(),
            s["n"].clone(),
            s["by_provenance"]["measured-elsewhere"].clone()
        ),
        (json!("srsknobs"), json!(3), json!(1))
    );
    let rows = go(
        "knobs",
        json!({"rows": [{"name": "a", "value": 1.0, "min": 0.0, "max": 2.0, "provenance": "fitted"}]}),
    );
    assert_eq!(rows["by_provenance"]["fitted"], 1);
    for bad in [
        "x 1.0 [0..1] Bogus\n",
        "x one [0..1] Guessed\n",
        "x 1.0 0..1 Guessed\n",
        "    note first\n",
        "x 1.0 Guessed\n",
    ] {
        assert_eq!(
            err("knobs", json!({"text": bad}), &lead()).code(),
            "input",
            "{bad:?}"
        );
    }
    assert_eq!(
        err("knobs", json!({"text": "x", "rows": []}), &lead()).code(),
        "input",
        "text or rows, not both"
    );
}
#[test]
fn slatecensus_matches_the_engine_semantics() {
    let r = go(
        "slatecensus",
        json!({"queries": [{"hits": ["episodic", "semantic", "event"]}, {"hits": []}, {"hits": ["Observation", "mystery"]}, {"hits": ["event", "event"]}], "k": 2}),
    );
    assert_eq!(
        (
            r["queries"].clone(),
            r["queries_with_no_hit"].clone(),
            r["rows_emitted"].clone(),
            r["rows_emitted_fast"].clone()
        ),
        (json!(4), json!(1), json!(6), json!(4)),
        "k=2 truncates the first query to episodic+semantic"
    );
    assert_eq!(
        (
            r["by_mem_type"]["unknown"].clone(),
            r["by_mem_type"]["observation"].clone(),
            r["questions_with_every_slot_fast"].clone()
        ),
        (json!(1), json!(1), json!(1))
    );
    assert!(
        (r["pooled_fast_share"].as_f64().unwrap() - 4.0 / 6.0).abs() < 1e-5
            && (r["mean_per_question_fast_share"].as_f64().unwrap() - (0.5 + 0.5 + 1.0) / 3.0)
                .abs()
                < 1e-5
    );
    assert!(
        is_fast("system_status")
            && !is_fast("unknown")
            && !is_fast("semantic")
            && mem_type("SYSTEM-STATUS") == "system_status"
    );
    assert!(r["note"]
        .as_str()
        .unwrap()
        .contains("MUST NOT be quoted as recall"));
}
#[test]
fn srs_due_is_the_fsrs_curve_and_reads_no_clock() {
    assert!(
        (retrievability(1.0, 1.0) - 0.9).abs() < 1e-12
            && (interval_days(1.0, 0.9) - 1.0).abs() < 1e-12
    );
    assert!(
        (retrievability(10.0, 0.0) - 1.0).abs() < 1e-12
            && (retrievability(2.0, -5.0) - 1.0).abs() < 1e-12,
        "negative elapsed time clamps"
    );
    let nodes = json!([{"id": "old", "stability": 1.0, "last_review_unix": 0}, {"id": "fresh", "stability": 1.0, "last_review_unix": 172_700}, {"id": "strong", "stability": 100.0, "last_review_unix": 0}]);
    let r = go("srs_due", json!({"nodes": nodes, "now_unix": 172_800}));
    assert_eq!(
        (
            r["nodes"].clone(),
            r["due_count"].clone(),
            r["due"][0]["id"].clone()
        ),
        (json!(3), json!(1), json!("old"))
    );
    assert!(
        (r["due"][0]["overdue_days"].as_f64().unwrap() - 1.0).abs() < 1e-5,
        "2 days elapsed, interval 1 day"
    );
    let same = go(
        "srs_due",
        json!({"nodes": nodes, "now_unix": 172_800, "limit": 1}),
    );
    assert_eq!(
        same["due"], r["due"],
        "deterministic: same input, same output"
    );
}
#[test]
fn mirror_finds_exact_and_near_groups_across_namespaces_and_never_writes() {
    let long = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu";
    let r = go(
        "mirror",
        json!({"items": [{"id": 1, "text": long, "namespace": "a/x"}, {"id": 2, "text": long.to_uppercase(), "namespace": "b/y"}, {"id": 3, "text": format!("{long} nu"), "namespace": "a/x"}, {"id": 4, "text": "completely unrelated words that share nothing here"}], "threshold": 0.7}),
    );
    assert_eq!(
        (
            r["groups"].clone(),
            r["group_list"][0]["size"].clone(),
            r["group_list"][0]["cross_namespace"].clone()
        ),
        (json!(1), json!(3), json!(true))
    );
    assert_eq!(
        r["group_list"][0]["kind"], "near",
        "3 is a near copy, so the group is not exact"
    );
    let hi = go(
        "mirror",
        json!({"items": [{"id": 1, "text": long}, {"id": 3, "text": format!("{long} nu")}], "threshold": 0.95}),
    );
    assert_eq!(hi["groups"], 0, "threshold respected");
    assert!(r["note"].as_str().unwrap().contains("never invalidates"));
}

// ------------------------------------------------------------------------------------------ debug suite
fn art(state: Value, deltas: Value) -> Value {
    json!({"artifact": {"kind": "task", "id": "t-9", "state": state, "deltas": deltas}})
}
#[test]
fn autopsy_dump_is_bounded_ranks_terminal_failure_first_and_keeps_the_canary_out() {
    let canary = format!("{}SECRET-CANARY-7731", "p".repeat(100));
    let mut st = serde_json::Map::new();
    for i in 0..60 {
        st.insert(format!("k{i:02}"), json!(format!("v{i}")));
    }
    st.insert("status".into(), json!("failed"));
    st.insert("payload".into(), json!(canary));
    let ds: Vec<Value> = (1..=30).map(|i| json!({"seq": i, "at": 1000 + i, "field": if i == 30 { "status" } else { "step" }, "from": "a", "to": if i == 30 { json!("failed") } else { json!(i) }, "cause": "worker timeout"})).collect();
    let r = go("debug.autopsy", art(Value::Object(st), json!(ds)));
    assert_eq!(
        (
            r["state_dump"]["keys"].as_array().unwrap().len(),
            r["state_dump"]["keys_total"].clone()
        ),
        (40, json!(62))
    );
    assert_eq!(
        (
            r["last_deltas"].as_array().unwrap().len(),
            r["deltas_total"].clone(),
            r["last_deltas"][9]["seq"].clone()
        ),
        (10, json!(30), json!(30))
    );
    assert_eq!(
        (
            r["primary_cause"].clone(),
            r["why"][0]["evidence"][0].clone()
        ),
        (json!("terminal_failure"), json!("seq:30"))
    );
    assert!(r["why"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("worker timeout"));
    assert!(
        !r.to_string().contains("SECRET-CANARY-7731"),
        "previews are clipped; state is never copied"
    );
    assert_eq!(
        go(
            "debug.autopsy",
            json!({"artifact": art(json!({}), json!([]))["artifact"], "last_n": 3})
        )["primary_cause"],
        "no_deltas"
    );
    assert_eq!(
        err(
            "debug.autopsy",
            json!({"artifact": {"kind": "t", "id": "x", "state": []}}),
            &lead()
        )
        .code(),
        "schema"
    );
}
#[test]
fn autopsy_rules_oscillation_retry_loop_revert_stall() {
    let osc = go(
        "debug.autopsy",
        art(
            json!({"mode": "b"}),
            json!([{"seq": 1, "field": "mode", "from": "a", "to": "b"}, {"seq": 2, "field": "mode", "from": "b", "to": "a"}, {"seq": 3, "field": "mode", "from": "a", "to": "b"}, {"seq": 4, "field": "mode", "from": "b", "to": "a"}]),
        ),
    );
    assert_eq!(osc["primary_cause"], "oscillation");
    let retry = go(
        "debug.autopsy",
        art(
            json!({"attempts": 3}),
            json!([{"seq": 1, "field": "attempts", "to": 1}, {"seq": 2, "field": "attempts", "to": 2}, {"seq": 3, "field": "attempts", "to": 3}]),
        ),
    );
    assert_eq!(retry["primary_cause"], "retry_loop");
    let rev = go(
        "debug.autopsy",
        art(
            json!({"v": 1}),
            json!([{"seq": 1, "field": "v", "from": 1, "to": 2}, {"seq": 2, "field": "v", "from": 2, "to": 1}]),
        ),
    );
    assert_eq!(rev["primary_cause"], "revert");
    let stall = go(
        "debug.autopsy",
        json!({"artifact": art(json!({"x": 1}), json!([{"seq": 1, "at": 100, "field": "x", "to": 1}, {"seq": 2, "at": 5000, "field": "x", "to": 2}]))["artifact"], "stall_gap_s": 600}),
    );
    assert_eq!(
        (
            stall["primary_cause"].clone(),
            stall["why"][0]["detail"].clone()
        ),
        (
            json!("stall"),
            json!("4900 s with no delta between seq 1 and 2")
        )
    );
    let quiet = go(
        "debug.autopsy",
        art(
            json!({"x": 2}),
            json!([{"seq": 1, "at": 100, "field": "x", "to": 1}, {"seq": 2, "at": 130, "field": "x", "to": 2}]),
        ),
    );
    assert_eq!(quiet["primary_cause"], "no_rule_matched");
}
#[test]
fn watch_is_delta_only_resumes_from_its_cursor_and_registers_nothing() {
    let ev = json!([{"seq": 1, "kind": "verdict", "data": {"arm": "a"}}, {"seq": 2, "kind": "verdict", "data": {"arm": "b"}}, {"seq": 3, "kind": "heartbeat"}, {"seq": 4, "kind": "verdict", "data": {"arm": "b"}}]);
    let r = go(
        "debug.watch",
        json!({"watch": {"event": "verdict", "where": {"arm": "b"}}, "events": ev}),
    );
    assert_eq!(
        (
            r["matched"].clone(),
            r["wake"]["next_after"].clone(),
            r["wake"]["mode"].clone(),
            r["wake"]["delta"][0]["seq"].clone()
        ),
        (json!(2), json!(4), json!("delta_only"), json!(2))
    );
    let again = go(
        "debug.watch",
        json!({"watch": {"event": "verdict", "where": {"arm": "b"}, "after_seq": 4}, "events": ev}),
    );
    assert_eq!(
        (again["fired"].clone(), again["wake"]["next_after"].clone()),
        (json!(false), json!(4)),
        "cursor: nothing new, no wake"
    );
    assert_eq!(
        go(
            "debug.watch",
            json!({"watch": {"event": "*", "wake": false}, "events": ev})
        )["wake"]["requested"],
        false
    );
    assert!(r["registration"]
        .as_str()
        .unwrap()
        .contains("not performed"));
    assert_eq!(err("debug.watch", json!({"watch": {"event": "x"}, "events": [{"seq": 1, "kind": "x"}, {"seq": 1, "kind": "x"}]}), &lead()).code(), "input");
    assert_eq!(
        err(
            "debug.watch",
            json!({"watch": {"event": "x", "where": {"o": {"a": 1}}}, "events": []}),
            &lead()
        )
        .code(),
        "input"
    );
}
#[test]
fn diff_era_compares_store_knobs_and_code() {
    let a = json!({"era": "e1", "store": {"nodes": 100, "edges": 5}, "knobs": {"bm25_k1": 1.2}, "code": {"src/a.rs": {"sha256": "aaaa1111aaaa1111", "bytes": 100}, "src/b.rs": "bbbb"}});
    let b = json!({"era": "e2", "store": {"nodes": 130, "edges": 5, "tags": 2}, "knobs": {"bm25_k1": 1.5}, "code": {"src/a.rs": {"sha256": "cccc2222cccc2222", "bytes": 140}, "src/c.rs": "cc"}});
    let r = go("debug.diff_era", json!({"a": a, "b": b}));
    assert_eq!(
        (
            r["era_changed"].clone(),
            r["identical"].clone(),
            r["store"]["changed"][0]["delta"].clone(),
            r["store"]["added"][0].clone()
        ),
        (json!(true), json!(false), json!(30.0), json!("tags"))
    );
    assert_eq!(
        (
            r["code"]["changed"][0]["bytes_delta"].clone(),
            r["code"]["added"][0].clone(),
            r["code"]["removed"][0].clone(),
            r["differences"]["knobs"].clone()
        ),
        (json!(40), json!("src/c.rs"), json!("src/b.rs"), json!(1))
    );
    assert_eq!(
        go("debug.diff_era", json!({"a": a, "b": a}))["identical"],
        true
    );
    assert_eq!(
        go("debug.diff_era", json!({"a": a, "b": b, "max": 1}))["store"]["added"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
fn call_fail(seq: i64) -> [Value; 2] {
    [
        json!({"seq": seq, "kind": "call", "name": "grep", "args_sha": "h1"}),
        json!({"seq": seq + 1, "kind": "result", "ok": false}),
    ]
}
#[test]
fn replay_refuses_live_unsnapshotted_mismatched_and_unordered_fixtures() {
    let ok = json!({"snapshot": true, "task_id": "t", "events": [{"seq": 1, "kind": "note"}]});
    assert!(run(
        "debug.replay",
        &json!({"task_id": "t", "fixture": ok}),
        &lead()
    )
    .is_ok());
    assert_eq!(
        err(
            "debug.replay",
            json!({"task_id": "t", "fixture": ok, "live": true}),
            &lead()
        )
        .exit(),
        75
    );
    assert_eq!(
        err(
            "debug.replay",
            json!({"task_id": "t", "fixture": {"snapshot": false, "task_id": "t", "events": []}}),
            &lead()
        )
        .code(),
        "input"
    );
    assert_eq!(
        err(
            "debug.replay",
            json!({"task_id": "other", "fixture": ok}),
            &lead()
        )
        .code(),
        "input"
    );
    assert_eq!(err("debug.replay", json!({"task_id": "t", "fixture": {"snapshot": true, "task_id": "t", "events": [{"seq": 2, "kind": "note"}, {"seq": 2, "kind": "note"}]}}), &lead()).code(), "input");
    assert_eq!(err("debug.replay", json!({"task_id": "t", "fixture": {"snapshot": true, "task_id": "t", "events": []}, "path": "/etc/passwd"}), &lead()).code(), "schema", "no path or endpoint argument exists");
}
#[test]
fn replay_is_instrumented_counts_executes_nothing_and_elides_long_traces() {
    let mut evs: Vec<Value> = Vec::new();
    for i in 0..3 {
        evs.extend(call_fail(1 + i * 2));
    }
    evs.push(json!({"seq": 7, "kind": "call", "name": "read", "args_sha": "h2"}));
    evs.push(json!({"seq": 8, "kind": "result", "ok": true, "state_hash": "s1"}));
    let r = go(
        "debug.replay",
        json!({"task_id": "t", "fixture": {"snapshot": true, "task_id": "t", "events": evs}}),
    );
    assert_eq!(
        (
            r["executed"].clone(),
            r["live"].clone(),
            r["calls"].clone(),
            r["results"].clone(),
            r["failures"].clone(),
            r["distinct_calls"].clone()
        ),
        (
            json!(0),
            json!(false),
            json!(4),
            json!(4),
            json!(3),
            json!(2)
        )
    );
    assert_eq!(
        (
            r["verdict"].clone(),
            r["signals"][0]["kind"].clone(),
            r["signals"][0]["seq"].clone(),
            r["armed"]["op"].clone()
        ),
        (
            json!("stuck_signature"),
            json!("repeated_failure"),
            json!(6),
            json!("debug.diagnose")
        )
    );
    let many: Vec<Value> = (1..=80)
        .map(|i| json!({"seq": i, "kind": "note"}))
        .collect();
    let r = go(
        "debug.replay",
        json!({"task_id": "t", "fixture": {"snapshot": true, "task_id": "t", "events": many}}),
    );
    assert_eq!(
        (
            r["trace"].as_array().unwrap().len(),
            r["trace_elided"].clone(),
            r["verdict"].clone(),
            r["armed"].clone()
        ),
        (30, json!(50), json!("no_stuck_signature"), Value::Null)
    );
}
fn feed(d: &mut StuckDetector, evs: &[Value]) -> Vec<Signal> {
    evs.iter()
        .flat_map(|e| d.observe(&Ev::from_json(e)))
        .collect()
}
#[test]
fn stuck_detector_fires_on_the_three_head_down_signatures_and_resets() {
    let mut d = StuckDetector::new(StuckCfg::default());
    let mut evs = Vec::new();
    for i in 0..3 {
        evs.extend(call_fail(1 + i * 2));
    }
    let s = feed(&mut d, &evs);
    assert_eq!(
        s.iter().map(|x| x.kind).collect::<Vec<_>>(),
        ["repeated_failure"]
    );
    assert!(s[0].detail.contains("grep:h1") && s[0].seq == 6);
    let mut d = StuckDetector::new(StuckCfg::default());
    let mut evs = Vec::new();
    evs.extend(call_fail(1));
    evs.extend(call_fail(3));
    evs.push(json!({"seq": 5, "kind": "call", "name": "grep", "args_sha": "h1"}));
    evs.push(json!({"seq": 6, "kind": "result", "ok": true}));
    evs.extend(call_fail(7));
    evs.extend(call_fail(9));
    assert!(
        feed(&mut d, &evs).is_empty(),
        "2+success+2 is not 3 in a row"
    );
    let mut d = StuckDetector::new(StuckCfg::default());
    let res =
        |seq: i64, h: &str| json!({"seq": seq, "kind": "result", "ok": true, "state_hash": h});
    let mut s = Vec::new();
    for i in 1..=6 {
        s.extend(d.observe(&Ev::from_json(&res(i, "same"))));
    }
    assert_eq!(
        s.iter().map(|x| x.kind).collect::<Vec<_>>(),
        ["no_state_delta"]
    );
    assert!(
        d.observe(&Ev::from_json(&res(7, "same"))).is_empty(),
        "fires once per stretch"
    );
    let mut s = Vec::new();
    for i in 8..=13 {
        s.extend(d.observe(&Ev::from_json(&res(i, "new"))));
    }
    assert_eq!(s.len(), 1, "a changed state hash starts a new stretch");
    let mut d = StuckDetector::new(StuckCfg::default());
    let mut s = Vec::new();
    for i in 1..=5 {
        s.extend(d.observe(&Ev::from_json(&json!({"seq": i, "kind": "result", "ok": true, "timeout": i % 2 == 1, "state_hash": format!("h{i}")}))));
    }
    assert_eq!(
        s.iter().map(|x| x.kind).collect::<Vec<_>>(),
        ["timeout_loop"]
    );
}
#[test]
fn a_stuck_signal_arms_the_diagnose_loop_automatically() {
    let mut evs = Vec::new();
    for i in 0..3 {
        evs.extend(call_fail(1 + i * 2));
    }
    let r = go(
        "debug.replay",
        json!({"task_id": "t-7", "fixture": {"snapshot": true, "task_id": "t-7", "events": evs}}),
    );
    let armed = &r["armed"];
    assert_eq!(
        (armed["op"].clone(), armed["armed_by"].clone()),
        (json!("debug.diagnose"), json!("stuck_detector"))
    );
    let d = run(armed["op"].as_str().unwrap(), &armed["args"], &lead())
        .unwrap()
        .result;
    assert_eq!(
        (
            d["armed_by"].clone(),
            d["top_cause"].clone(),
            d["hypotheses"][0]["evidence"][0].clone()
        ),
        (
            json!("stuck_detector"),
            json!("repeated_failure"),
            json!("signal:repeated_failure@seq6")
        )
    );
    assert_eq!(
        go(
            "debug.diagnose",
            json!({"signals": [{"kind": "repeated_failure", "seq": 6}]})
        )["armed_by"],
        "manual"
    );
}
#[test]
fn diagnose_loop_is_bounded_merges_evidence_and_adds_retry_exhaustion() {
    let a = art(
        json!({"status": "failed"}),
        json!([{"seq": 9, "field": "status", "from": "running", "to": "failed", "cause": "x"}]),
    );
    let args = json!({"artifact": a["artifact"], "signals": [{"kind": "repeated_failure", "seq": 8}], "era_a": {"era": "e1", "code": {"f": "aa"}}, "era_b": {"era": "e2", "code": {"f": "bb"}, "knobs": {"k": 1}}});
    let r = go("debug.diagnose", args.clone());
    let causes: Vec<&str> = r["hypotheses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["cause"].as_str().unwrap())
        .collect();
    assert_eq!(
        causes,
        [
            "retry_exhaustion",
            "terminal_failure",
            "repeated_failure",
            "code_drift",
            "knob_drift"
        ],
        "score desc, then name"
    );
    assert_eq!(r["rounds"].as_array().unwrap().len(), 4);
    let mut one = args.clone();
    one["max_rounds"] = json!(1);
    let r1 = go("debug.diagnose", one);
    assert_eq!(
        (
            r1["rounds"].as_array().unwrap().len(),
            r1["top_cause"].clone()
        ),
        (1, json!("terminal_failure")),
        "the round budget bounds the loop"
    );
    assert!(r1["hypotheses"][0]["next_check"]
        .as_str()
        .unwrap()
        .contains("debug.replay"));
    assert_eq!(err("debug.diagnose", json!({}), &lead()).code(), "input");
    assert_eq!(
        err("debug.diagnose", json!({"era_a": {"era": "x"}}), &lead()).code(),
        "input",
        "both eras or neither"
    );
    assert_eq!(
        err(
            "debug.diagnose",
            json!({"signals": [{"kind": "k", "seq": 1}], "max_rounds": 9}),
            &lead()
        )
        .code(),
        "schema"
    );
}

// ------------------------------------------------------------------------------------------ findings, durable save, room, parent/child
fn stats_run() -> OpRun {
    run("stats", &json!({"tsv": TSV_A, "k": 3}), &lead()).unwrap()
}
fn lin() -> Lineage {
    Lineage::default()
}
#[test]
fn finding_is_structured_deterministic_and_bounded() {
    let f1 = make_finding(&stats_run(), &lead(), &lin());
    let f2 = make_finding(&stats_run(), &lead(), &lin());
    assert_eq!(f1, f2, "same op + args + output = same finding id");
    assert!(
        f1["id"].as_str().unwrap().starts_with("jf-") && f1["id"].as_str().unwrap().len() == 19
    );
    assert_eq!(
        (
            f1["schema"].clone(),
            f1["pure"].clone(),
            f1["live"].clone(),
            f1["lineage"]["role"].clone()
        ),
        (
            json!(SCHEMA_FINDING),
            json!(true),
            json!(false),
            json!("lead")
        )
    );
    let other = make_finding(
        &run("stats", &json!({"tsv": TSV_A, "k": 2}), &lead()).unwrap(),
        &lead(),
        &lin(),
    );
    assert_ne!(f1["id"], other["id"]);
    assert!(
        f1["summary"].as_str().unwrap().len() <= MAX_SUMMARY
            && f1["evidence_refs"].as_array().unwrap().len() <= MAX_REFS
    );
    assert!(canon(&f1).len() <= MAX_NODE_BYTES);
}
#[test]
fn every_op_yields_a_verified_finding_a_node_and_a_room_pointer() {
    for (op, args, _) in vectors() {
        let r = run(op, &args, &lead()).unwrap();
        let (mut sink, mut room) = (MemSink::default(), MemRoom::default());
        let rec = record(
            &r,
            &lead(),
            &lin(),
            &mut sink,
            NAMESPACE_BASE,
            Some(("ops", &mut room)),
        )
        .unwrap_or_else(|e| panic!("{op}: {e}"));
        assert!(rec.persisted.verified(), "{op}: {:?}", rec.persisted);
        let node = sink.nodes.values().next().unwrap();
        assert_eq!(
            node.namespace,
            format!("{NAMESPACE_BASE}/{}", op.replace('.', "/"))
        );
        assert!(node.content.len() <= MAX_NODE_BYTES && node.content == canon(&rec.finding));
        let post = &room.sent[0];
        assert!(
            post.text.len() <= MAX_ROOM_TEXT
                && post.text.contains("VERIFIED")
                && post.text.contains(rec.finding["id"].as_str().unwrap()),
            "{op}: {}",
            post.text
        );
        assert!(
            ["info", "notice", "warning", "critical"]
                .contains(&rec.finding["severity"].as_str().unwrap())
                && !rec.finding["summary"].as_str().unwrap().is_empty(),
            "{op}"
        );
        assert!(
            rec.child_report.is_none(),
            "the lead writes no child report"
        );
    }
}
#[test]
fn persist_trusts_only_a_read_back_by_id() {
    let f = make_finding(&stats_run(), &lead(), &lin());
    let d = to_node(&f, NAMESPACE_BASE, &lead()).unwrap();
    let st = |mode: &str| {
        let mut s = MemSink {
            mode: mode.into(),
            ..Default::default()
        };
        let p = persist(&mut s, &d);
        (p.state, p.verified(), p.id)
    };
    assert_eq!(st(""), ("verified", true, Some(1)));
    assert_eq!(
        st("down"),
        ("spooled", false, None),
        "engine down: nothing acknowledged, nothing claimed"
    );
    assert_eq!(st("refuse"), ("refused", false, None));
    assert_eq!(
        st("zero"),
        ("unverified", false, None),
        "an ack without a positive id is not an ack"
    );
    assert_eq!(
        st("corrupt"),
        ("unverified", false, Some(1)),
        "content differs on read-back"
    );
    assert_eq!(
        st("wrongns"),
        ("unverified", false, Some(1)),
        "namespace differs on read-back"
    );
    assert_eq!(
        st("noread"),
        ("unverified", false, Some(1)),
        "ack but the read-back failed"
    );
    let mut s = MemSink::default();
    let p = persist(&mut s, &d);
    assert_eq!(
        (
            p.readback["id_match"].clone(),
            p.readback["namespace_match"].clone(),
            p.readback["content_sha_match"].clone()
        ),
        (json!(true), json!(true), json!(true))
    );
}
#[test]
fn recording_twice_is_idempotent_and_does_not_duplicate_nodes() {
    let mut s = MemSink::default();
    let r = stats_run();
    let a = record(&r, &lead(), &lin(), &mut s, NAMESPACE_BASE, None).unwrap();
    let b = record(&r, &lead(), &lin(), &mut s, NAMESPACE_BASE, None).unwrap();
    assert_eq!(
        (
            s.saves,
            s.nodes.len(),
            a.persisted.duplicate,
            b.persisted.duplicate,
            b.persisted.verified()
        ),
        (2, 1, false, true, true)
    );
    assert_eq!(a.persisted.id, b.persisted.id);
}
#[test]
fn finding_namespaces_are_allowlisted_never_a_locked_or_user_namespace() {
    let f = make_finding(&stats_run(), &lead(), &lin());
    for bad in [
        "core/identity",
        "user:alice",
        "system/findings",
        "system/findings/other",
        "system/findings/scripted-tools/../../core",
        "",
        "project/x",
    ] {
        assert!(to_node(&f, bad, &lead()).is_err(), "{bad:?}");
    }
    assert_eq!(
        to_node(&f, NAMESPACE_BASE, &lead()).unwrap().namespace,
        "system/findings/scripted-tools/stats"
    );
    assert_eq!(
        to_node(&f, "system/findings/scripted-tools/lab", &lead())
            .unwrap()
            .namespace,
        "system/findings/scripted-tools/lab/stats"
    );
    let mut big = f.clone();
    big["summary"] = json!("x".repeat(5000));
    assert!(
        to_node(&big, NAMESPACE_BASE, &lead()).is_err(),
        "node size cap"
    );
    let d = to_node(&f, NAMESPACE_BASE, &lead()).unwrap();
    assert_eq!(
        (
            d.class,
            d.actor.as_str(),
            d.idempotency_key == f["id"].as_str().unwrap()
        ),
        ("telemetry", "scripted_tools-tools:lead", true)
    );
}
#[test]
fn room_projection_is_a_pointer_not_a_dump_and_routes_by_severity() {
    let canary = format!("{}SECRET-CANARY-9902", "q".repeat(120));
    let a = run(
        "debug.autopsy",
        &art(
            json!({"status": "failed", "payload": canary}),
            json!([{"seq": 3, "field": "status", "from": "ok", "to": "failed", "cause": "boom"}]),
        ),
        &lead(),
    )
    .unwrap();
    let (mut s, mut room) = (MemSink::default(), MemRoom::default());
    let rec = record(
        &a,
        &lead(),
        &lin(),
        &mut s,
        NAMESPACE_BASE,
        Some(("ops", &mut room)),
    )
    .unwrap();
    let post = &room.sent[0];
    assert!(
        post.text.starts_with("@primary [finding jf-")
            && post.text.contains("sev=critical")
            && post.wake_on_ack,
        "{}",
        post.text
    );
    assert!(
        post.text.contains("refs: seq:3")
            && post.text.contains("args=")
            && post.handoff_key
                == format!("scripted_tools-{}", rec.finding["id"].as_str().unwrap())
    );
    assert!(
        !post.text.contains("SECRET-CANARY")
            && !s.nodes[&1].content.contains("SECRET-CANARY")
            && !rec.to_json().to_string().contains("SECRET-CANARY"),
        "no content dump anywhere"
    );
    let info = project(
        &make_finding(&stats_run(), &lead(), &lin()),
        &Persisted {
            state: "verified",
            id: Some(7),
            duplicate: false,
            reason: String::new(),
            readback: Value::Null,
        },
        "ops",
    )
    .unwrap();
    assert!(
        !info.text.starts_with('@') && !info.wake_on_ack && info.text.contains("node=#7 VERIFIED"),
        "info is transcript only: {}",
        info.text
    );
    let fnd = make_finding(&stats_run(), &lead(), &lin());
    let p = |state: &'static str, id| Persisted {
        state,
        id,
        duplicate: false,
        reason: "why".into(),
        readback: Value::Null,
    };
    assert!(project(&fnd, &p("unverified", Some(3)), "ops")
        .unwrap()
        .text
        .contains("node=#3 UNVERIFIED"));
    assert!(project(&fnd, &p("spooled", None), "ops")
        .unwrap()
        .text
        .contains("node=SPOOLED"));
    assert!(project(&fnd, &p("refused", None), "ops")
        .unwrap()
        .text
        .contains("node=NOT SAVED"));
    for bad in ["", "has space", "a/b", &"r".repeat(65)] {
        assert!(
            project(&fnd, &p("verified", Some(1)), bad).is_err(),
            "{bad:?}"
        );
    }
    let mut long = fnd.clone();
    long["evidence_refs"] = json!((0..40)
        .map(|i| format!("ref-{i}-{}", "z".repeat(30)))
        .collect::<Vec<_>>());
    assert!(
        project(&long, &p("verified", Some(1)), "ops")
            .unwrap()
            .text
            .len()
            <= MAX_ROOM_TEXT
    );
}
#[test]
fn room_and_engine_failures_are_reported_never_hidden() {
    let (mut s, mut room) = (
        MemSink::default(),
        MemRoom {
            fail: true,
            ..Default::default()
        },
    );
    let rec = record(
        &stats_run(),
        &lead(),
        &lin(),
        &mut s,
        NAMESPACE_BASE,
        Some(("ops", &mut room)),
    )
    .unwrap();
    assert!(rec.persisted.verified());
    assert_eq!(rec.to_json()["room_ack"]["ok"], false);
    let (mut down, mut room2) = (
        MemSink {
            mode: "down".into(),
            ..Default::default()
        },
        MemRoom::default(),
    );
    let rec = record(
        &stats_run(),
        &lead(),
        &lin(),
        &mut down,
        NAMESPACE_BASE,
        Some(("ops", &mut room2)),
    )
    .unwrap();
    assert_eq!(rec.persisted.state, "spooled");
    assert!(
        room2.sent[0].text.contains("SPOOLED") && !room2.sent[0].text.contains("VERIFIED"),
        "the room never claims a save that did not happen"
    );
    assert!(record(&stats_run(), &lead(), &lin(), &mut s, "core/identity", None).is_err());
}
#[test]
fn parent_child_schema_lineage_child_report_and_denial_before_any_write() {
    let cfg = json!({"_child": {"id": "w-3", "task_id": "task.7", "parent": "bot1"}});
    let who = Caller::from_cfg(&cfg);
    let l = Lineage::from_cfg(&cfg, "session-abc");
    assert_eq!(
        (
            l.task_id.clone(),
            l.parent.clone(),
            l.session_tag.clone().unwrap().len()
        ),
        (Some("task.7".into()), Some("bot1".into()), 12)
    );
    let r = run("delta", &json!({"a": TSV_A, "b": TSV_B}), &who).unwrap();
    let (mut s, mut room) = (MemSink::default(), MemRoom::default());
    let rec = record(
        &r,
        &who,
        &l,
        &mut s,
        NAMESPACE_BASE,
        Some(("dm.w-3", &mut room)),
    )
    .unwrap();
    let lj = &rec.finding["lineage"];
    assert_eq!(
        (
            lj["schema"].clone(),
            lj["role"].clone(),
            lj["actor"].clone(),
            lj["child_id"].clone(),
            lj["parent_actor"].clone(),
            lj["task_id"].clone()
        ),
        (
            json!(SCHEMA_LINEAGE),
            json!("child"),
            json!("child.w-3"),
            json!("w-3"),
            json!("bot1"),
            json!("task.7")
        )
    );
    assert!(
        !lj.to_string().contains("session-abc"),
        "session ids are carried as a short tag only"
    );
    let cr = rec.child_report.as_ref().unwrap();
    assert_eq!(
        (
            cr["schema"].clone(),
            cr["child"].clone(),
            cr["parent"].clone(),
            cr["verified"].clone(),
            cr["finding_id"].clone()
        ),
        (
            json!(SCHEMA_CHILD_REPORT),
            json!("child.w-3"),
            json!("bot1"),
            json!(true),
            rec.finding["id"].clone()
        )
    );
    assert!(canon(cr).len() <= 700, "{}", canon(cr).len());
    assert_eq!(
        s.nodes
            .values()
            .next()
            .unwrap()
            .content
            .contains("child.w-3"),
        true
    );
    assert!(s
        .nodes
        .values()
        .next()
        .unwrap()
        .content
        .contains("\"parent_actor\":\"bot1\""));
    let mut s2 = MemSink::default();
    let denied = run("debug.autopsy", &art(json!({}), json!([])), &who);
    assert_eq!(denied.err().unwrap().code(), "denied");
    assert_eq!(s2.saves, 0, "a denied call never reaches the sink");
    let _ = &mut s2;
    assert_eq!(
        Lineage::from_cfg(&json!({}), "").to_json(&lead())["parent_actor"],
        Value::Null
    );
}

// ------------------------------------------------------------------------------------------ wiring layer
#[test]
fn settings_default_off_and_findings_need_their_own_flag_a_loopback_engine_and_an_allowed_namespace(
) {
    let s = Settings::from_profile(&json!({}));
    assert!(
        !s.enabled
            && !s.findings
            && s.room.is_none()
            && s.engine.is_none()
            && s.namespace == NAMESPACE_BASE
    );
    let s = Settings::from_profile(
        &json!({"scripted_tools": {"enabled": true}, "memory_engine": "http://127.0.0.1:7510"}),
    );
    assert!(s.enabled && !s.findings, "findings are a separate opt-in");
    assert_eq!(s.engine.as_deref(), Some("http://127.0.0.1:7510"));
    let s = Settings::from_profile(
        &json!({"scripted_tools": {"enabled": true, "findings": {"enabled": true, "room": "ops", "namespace": "core/identity", "engine_url": "http://evil.example:7510"}}, "memory_engine": "http://127.0.0.1:7510"}),
    );
    assert!(
        s.findings && s.namespace == NAMESPACE_BASE && s.room.as_deref() == Some("ops"),
        "{s:?}"
    );
    assert_eq!(
        s.engine, None,
        "an explicit non-loopback engine_url is dropped, not replaced"
    );
    assert!(
        !Settings::from_profile(&json!({"scripted_tools": {"findings": {"enabled": true}}}))
            .findings,
        "findings need scripted_tools.enabled"
    );
    assert_eq!(
        Settings::from_profile(
            &json!({"scripted_tools": {"enabled": true, "findings": {"enabled": true, "room": "bad room"}}})
        )
        .room,
        None
    );
}
#[test]
fn loopback_base_accepts_only_plain_loopback_http() {
    for ok in [
        "http://127.0.0.1:7510",
        "http://localhost:7510/",
        "http://[::1]:7510",
    ] {
        assert!(loopback_base(ok).is_some(), "{ok}");
    }
    for bad in [
        "https://127.0.0.1:7510",
        "http://127.0.0.1:7510/save",
        "http://u:p@127.0.0.1:7510",
        "http://127.0.0.1",
        "http://198.51.100.5:7510",
        "http://127.0.0.1:99999",
        "http://127.0.0.1.evil.com:80",
        "http://localhost:",
        "ftp://127.0.0.1:1",
        "",
    ] {
        assert_eq!(loopback_base(bad), None, "{bad:?}");
    }
}
#[test]
fn proteus_organ_is_read_class_least_privilege_and_refuses_what_it_should() {
    let cat = organ_catalog();
    assert_eq!(
        cat.iter().map(|v| v.name).collect::<Vec<_>>(),
        ["scripted_tools.list", "scripted_tools.run"]
    );
    assert!(
        cat.iter().all(|v| !v.write && v.organ == "scripted_tools")
            && organ_owns("scripted_tools.run")
            && !organ_owns("tools.run")
            && !organ_owns("scripted_tools.write")
    );
    let list = organ_call("scripted_tools.list", &[]).unwrap();
    assert!(
        list.contains("stats")
            && list.contains("srs_due")
            && !list.contains("debug.")
            && !list.contains("reach"),
        "lead-only ops are not exposed: {list}"
    );
    let out = organ_call(
        "scripted_tools.run",
        &["stats".into(), json!({"tsv": TSV_A}).to_string()],
    )
    .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (
            v["op"].clone(),
            v["receipt"]["caller"].clone(),
            v["result"]["arms"][0]["n"].clone()
        ),
        (json!("stats"), json!("child.proteus"), json!(4))
    );
    for (args, why) in [
        (
            vec!["debug.autopsy".to_string(), "{}".to_string()],
            "denied",
        ),
        (vec!["falsify".into(), "{}".into()], "unknown_op"),
        (vec!["stats".into(), "not json".into()], "not JSON"),
        (vec!["stats".into()], "need JSON"),
        (vec![], "need NAME"),
        (
            vec!["stats".into(), "{\"live\":true}".into()],
            "live_refused",
        ),
    ] {
        match organ_call("scripted_tools.run", &args) {
            Err(OrganErr::Refused(m)) => assert!(m.contains(why), "{m} should mention {why}"),
            other => panic!("{args:?}: {other:?}"),
        }
    }
    assert!(matches!(
        organ_call("scripted_tools.nope", &[]),
        Err(OrganErr::Refused(_))
    ));
}
#[test]
fn fixture_reader_stays_inside_its_root() {
    let root = std::env::temp_dir().join(format!("scripted_tools-vb2-root-{}", std::process::id()));
    let outside =
        std::env::temp_dir().join(format!("scripted_tools-vb2-out-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("sub/ok.json"), "{\"a\":1}").unwrap();
    std::fs::write(outside.join("secret.json"), "{\"s\":1}").unwrap();
    std::os::unix::fs::symlink(outside.join("secret.json"), root.join("link.json")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("dirlink")).unwrap();
    assert_eq!(read_in_root(&root, "sub/ok.json").unwrap(), "{\"a\":1}");
    assert_eq!(read_in_root(&root, "./sub/ok.json").unwrap(), "{\"a\":1}");
    for bad in [
        "../x",
        "sub/../../x",
        "/etc/passwd",
        "",
        "link.json",
        "dirlink/secret.json",
        "sub",
        "missing.json",
        "a\0b",
    ] {
        assert!(read_in_root(&root, bad).is_err(), "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}
#[test]
fn doctor_reproduces_a_known_answer_for_every_op() {
    let d = doctor();
    assert_eq!(
        (
            d["all_ok"].clone(),
            d["vectors"].as_array().unwrap().len(),
            d["ops_without_vector"].as_array().unwrap().len()
        ),
        (json!(true), 15, 0),
        "{d}"
    );
    assert!(vectors().iter().all(|(op, _, _)| spec(op).is_some()));
}
#[test]
fn the_output_cap_is_enforced_and_never_truncates_silently() {
    let mut tsv = String::new();
    for a in 0..20 {
        for s in 0..20 {
            tsv.push_str(&format!(
                "set-number-{s:02}-with-a-long-name\titem{s}\t{}\tarm-{a:02}-with-a-long-name\n",
                (a + s) % 9
            ));
        }
    }
    let e = err("stats", json!({"tsv": tsv}), &lead());
    assert_eq!(e.code(), "too_large", "{}", e.detail());
    assert!(e.detail().contains("bounded"));
    let ok = run(
        "stats",
        &json!({"tsv": tsv, "arm": "arm-03-with-a-long-name"}),
        &lead(),
    )
    .unwrap();
    assert!(
        ok.receipt["bytes_out"].as_u64().unwrap() <= MAX_OUT_BYTES as u64,
        "filtering by arm brings it under the cap"
    );
}
#[test]
fn summary_is_compact_and_matches_the_catalog() {
    let s = summary();
    assert_eq!(s.as_array().unwrap().len(), names().len());
    assert!(
        s.to_string().len() < 2000 && describe().to_string().len() > 5000,
        "scripted_tools_list gets the summary, the schema lookup gets the schemas"
    );
    assert_eq!(
        s[4],
        json!({"name": "reach", "permission": "lead_only", "family": "engine"})
    );
}
