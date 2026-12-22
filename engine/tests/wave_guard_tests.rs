//! Integration and deterministic prop-fuzz tests for `wave_guard` (alias `wave_hardener`).

use augmem::scripted_tools::registry;
use augmem::scripted_tools::st_finding::{make_finding, Lineage};
use augmem::scripted_tools::st_ops::Caller;
use augmem::scripted_tools::tools::{Ctx, Registry};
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

fn sha_a() -> String {
    "a".repeat(64)
}
fn sha_b() -> String {
    "b".repeat(64)
}
fn sha_c() -> String {
    "c".repeat(64)
}

fn run_wg(args: Value) -> Value {
    let reg = Registry::standard();
    let ctx = Ctx::new(&[]);
    reg.run("wave_guard", &args, &ctx).unwrap()
}

fn run_wg_err(args: Value) -> String {
    let reg = Registry::standard();
    let ctx = Ctx::new(&[]);
    reg.run("wave_guard", &args, &ctx).unwrap_err().to_string()
}

#[test]
fn wg_registry_alias_receipt_and_finding() {
    let names = registry::names();
    assert!(names.iter().any(|n| n == "wave_guard"));
    assert_eq!(names.len(), 23);

    let reg = Registry::standard();
    let ctx = Ctx::new(&[]);
    let via_alias = reg
        .run(
            "wave_hardener",
            &json!({"op": "classify_risk", "paths": ["engine/src/crypto.rs"], "bug_class": "toctou"}),
            &ctx,
        )
        .unwrap();
    assert_eq!(via_alias["tier"], "tier0_safety");
    assert_eq!(via_alias["verdict"], "PASS");

    let run = registry::run(
        "wave_guard",
        &json!({"op": "classify_risk", "paths": ["web/theme.css"]}),
        &Caller::lead(),
        &ctx,
    )
    .unwrap();
    assert_eq!(run.result["verdict"], "BLOCKED");
    assert_eq!(run.result["tier"], "blocked_frozen");
    assert_eq!(
        registry::verdict_of("wave_guard", &run.result).as_deref(),
        Some("BLOCKED")
    );
    let finding = make_finding(&run, &Caller::lead(), &Lineage::default());
    assert_eq!(finding["severity"], "warning");
    assert!(finding["summary"].as_str().unwrap().contains("BLOCKED"));

    // WG-R3-S1-06: wave_hardener alias normalizes identically across registry::run, verdict_of, and make_finding.
    let run_alias = registry::run(
        "wave_hardener",
        &json!({"op": "classify_risk", "paths": ["a.css"]}),
        &Caller::lead(),
        &ctx,
    )
    .unwrap();
    assert_eq!(run_alias.op, "wave_guard");
    assert_eq!(run_alias.receipt["op"], "wave_guard");
    assert_eq!(run_alias.result["verdict"], "BLOCKED");
    assert_eq!(
        registry::verdict_of("wave_hardener", &run_alias.result).as_deref(),
        Some("BLOCKED")
    );
    assert_eq!(
        registry::verdict_of("wave_guard", &run_alias.result).as_deref(),
        Some("BLOCKED")
    );
    let finding_alias = make_finding(&run_alias, &Caller::lead(), &Lineage::default());
    assert_eq!(finding_alias["severity"], "warning");
    assert_eq!(
        finding_alias["summary"],
        "wave_guard classify_risk: BLOCKED"
    );

    // Direct OpRun with unnormalized op still maps cleanly through headline().
    let direct_alias_run = augmem::scripted_tools::st_ops::OpRun {
        op: "wave_hardener".to_string(),
        result: run_alias.result.clone(),
        receipt: run_alias.receipt.clone(),
    };
    let finding_direct = make_finding(&direct_alias_run, &Caller::lead(), &Lineage::default());
    assert_eq!(finding_direct["severity"], "warning");
    assert_eq!(
        finding_direct["summary"],
        "wave_guard classify_risk: BLOCKED"
    );
}

#[test]
fn wg_classify_risk_all_tiers_and_freeze_paths() {
    // Hard freeze paths always block (including literal-star filenames matching *.css, WG-R3-S1-05).
    for frozen in [
        "ui/main.css",
        "*main.css",
        "*.css",
        "src/*main.css",
        "a*b.css",
        "ui/tokens.SCSS",
        "data/store.mdbx",
        "data/augmem.dbf",
        "data/augvault.dbf",
        "keys/master.key",
        "cfg/credentials.json",
        ".env",
        ".env.local",
        "memory-v3/store/live.bin",
    ] {
        let r = run_wg(json!({"op": "classify_risk", "paths": [frozen]}));
        assert_eq!(
            r["verdict"], "BLOCKED",
            "expected frozen block for {frozen}"
        );
        assert_eq!(r["tier"], "blocked_frozen");
        assert_eq!(r["requires_owner_go"], true);
    }

    // Custom freeze pattern including literal-star filename against wildcard.
    let rc = run_wg(json!({
        "op": "classify_risk",
        "paths": ["docs/pricing.md"],
        "freeze_patterns": ["*pricing*"]
    }));
    assert_eq!(rc["verdict"], "BLOCKED");
    let rc_star = run_wg(json!({
        "op": "classify_risk",
        "paths": ["docs/*secret*.txt"],
        "freeze_patterns": ["*.txt"]
    }));
    assert_eq!(rc_star["verdict"], "BLOCKED");
    let rc_non = run_wg(json!({
        "op": "classify_risk",
        "paths": ["docs/*secret*.rs"],
        "freeze_patterns": ["*.txt"]
    }));
    assert_eq!(rc_non["verdict"], "PASS");

    // Tier 0 explicit safety.
    let r0 = run_wg(json!({
        "op": "classify_risk",
        "paths": ["engine/src/deadman.rs", "skills/augmem-wave-hardener/SKILL.md"],
        "bug_class": "lock"
    }));
    assert_eq!(r0["tier"], "tier0_safety");
    assert_eq!(r0["verdict"], "PASS");

    // Tier 1 contract.
    let r1 = run_wg(json!({
        "op": "classify_risk",
        "paths": ["engine/src/mcp.rs"],
        "bug_class": "parser"
    }));
    assert_eq!(r1["tier"], "tier1_contract");

    // Tier 2 core + unknown bug_class fails closed to tier2.
    let r2 = run_wg(json!({
        "op": "classify_risk",
        "paths": ["engine/src/index.rs"]
    }));
    assert_eq!(r2["tier"], "tier2_core");

    let ru = run_wg(json!({
        "op": "classify_risk",
        "paths": ["engine/src/deadman.rs"],
        "bug_class": "mystery_change"
    }));
    assert_eq!(ru["tier"], "tier2_core");

    // WG-R1-S2-05: unclassified path fails closed to tier2_core even with low-tier bug_class.
    for bc in ["panic", "toctou", "safety", "utf8"] {
        let r_un = run_wg(json!({
            "op": "classify_risk",
            "paths": ["engine/src/scoring.rs"],
            "bug_class": bc
        }));
        assert_eq!(
            r_un["tier"], "tier2_core",
            "expected fail-closed tier2_core for bug_class={bc}"
        );
    }

    // Bad paths fail closed.
    assert!(run_wg_err(json!({"op": "classify_risk", "paths": ["../escape.rs"]})).contains(".."));
    assert!(
        run_wg_err(json!({"op": "classify_risk", "paths": ["a/b.rs "]})).contains("whitespace")
    );
    assert!(run_wg_err(json!({"op": "classify_risk", "paths": ["a/b/"]})).contains("trailing"));
    assert!(run_wg_err(json!({"op": "classify_risk", "paths": ["a\0b.rs"]})).contains("invalid"));
}

#[test]
fn wg_verify_red_green_contract() {
    let ok = run_wg(json!({
        "op": "verify_red_green",
        "bug_id": "BUG-1",
        "pre_exit": 101,
        "post_exit": 0,
        "pre_proof_sha256": sha_a(),
        "post_proof_sha256": sha_b(),
        "pre_output_bytes": 240,
        "post_output_bytes": 180
    }));
    assert_eq!(ok["verdict"], "PASS");
    assert_eq!(ok["passed"], true);

    // Pre-fix passing -> REJECT.
    let bad1 = run_wg(json!({
        "op": "verify_red_green",
        "bug_id": "BUG-1",
        "pre_exit": 0,
        "post_exit": 0,
        "pre_proof_sha256": sha_a(),
        "post_proof_sha256": sha_b(),
        "pre_output_bytes": 100,
        "post_output_bytes": 100
    }));
    assert_eq!(bad1["verdict"], "REJECT");

    // Post-fix failing -> REJECT.
    let bad2 = run_wg(json!({
        "op": "verify_red_green",
        "bug_id": "BUG-1",
        "pre_exit": 1,
        "post_exit": 1,
        "pre_proof_sha256": sha_a(),
        "post_proof_sha256": sha_b(),
        "pre_output_bytes": 100,
        "post_output_bytes": 100
    }));
    assert_eq!(bad2["verdict"], "REJECT");

    // Same proof digest -> REJECT.
    let bad3 = run_wg(json!({
        "op": "verify_red_green",
        "bug_id": "BUG-1",
        "pre_exit": 1,
        "post_exit": 0,
        "pre_proof_sha256": sha_a(),
        "post_proof_sha256": sha_a(),
        "pre_output_bytes": 100,
        "post_output_bytes": 100
    }));
    assert_eq!(bad3["verdict"], "REJECT");

    // Empty output or bad digest -> REJECT.
    let bad4 = run_wg(json!({
        "op": "verify_red_green",
        "bug_id": "BUG-1",
        "pre_exit": 1,
        "post_exit": 0,
        "pre_proof_sha256": "NOT_HEX",
        "post_proof_sha256": sha_b(),
        "pre_output_bytes": 0,
        "post_output_bytes": 10
    }));
    assert_eq!(bad4["verdict"], "REJECT");
}

#[test]
fn wg_seal_and_verify_manifest_monotonic_and_tamper_checks() {
    let s1 = run_wg(json!({
        "op": "seal_manifest",
        "wave_id": "w1",
        "gates": [
            {"id": "g1", "sha256": sha_a(), "checks": 100},
            {"id": "g2", "sha256": sha_b(), "checks": 200}
        ],
        "total_checks": 300
    }));
    assert_eq!(s1["verdict"], "PASS");
    let m1 = s1["manifest"].clone();

    // Valid verify.
    let v_ok = run_wg(json!({
        "op": "verify_manifest",
        "manifest": m1,
        "observed_gates": [
            {"id": "g1", "sha256": sha_a(), "checks": 100},
            {"id": "g2", "sha256": sha_b(), "checks": 200}
        ],
        "min_total_checks": 300
    }));
    assert_eq!(v_ok["verdict"], "PASS");

    // Weakened gate check count on seal with prev_manifest -> BLOCKED.
    let s_drop = run_wg(json!({
        "op": "seal_manifest",
        "wave_id": "w2",
        "gates": [
            {"id": "g1", "sha256": sha_a(), "checks": 99},
            {"id": "g2", "sha256": sha_b(), "checks": 250}
        ],
        "prev_manifest": m1
    }));
    assert_eq!(s_drop["verdict"], "BLOCKED");

    // Deleted prior gate -> BLOCKED.
    let s_del = run_wg(json!({
        "op": "seal_manifest",
        "wave_id": "w2",
        "gates": [
            {"id": "g2", "sha256": sha_b(), "checks": 400}
        ],
        "prev_manifest": m1
    }));
    assert_eq!(s_del["verdict"], "BLOCKED");

    // Forged prev_manifest digest -> BLOCKED.
    let mut m1_forged = m1.clone();
    m1_forged["manifest_sha256"] = json!(sha_c());
    let s_forged = run_wg(json!({
        "op": "seal_manifest",
        "wave_id": "w2",
        "gates": [
            {"id": "g1", "sha256": sha_a(), "checks": 100},
            {"id": "g2", "sha256": sha_b(), "checks": 200}
        ],
        "prev_manifest": m1_forged
    }));
    assert_eq!(s_forged["verdict"], "BLOCKED");
    assert!(s_forged["violations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "prev_manifest_sha256_mismatch"));

    // Tampered manifest sha256 -> BLOCKED.
    let mut m_bad = m1.clone();
    m_bad["manifest_sha256"] = json!(sha_c());
    let v_tamper = run_wg(json!({
        "op": "verify_manifest",
        "manifest": m_bad,
        "observed_gates": [
            {"id": "g1", "sha256": sha_a(), "checks": 100},
            {"id": "g2", "sha256": sha_b(), "checks": 200}
        ]
    }));
    assert_eq!(v_tamper["verdict"], "BLOCKED");

    // Modified gate file hash -> BLOCKED.
    let v_mod = run_wg(json!({
        "op": "verify_manifest",
        "manifest": m1,
        "observed_gates": [
            {"id": "g1", "sha256": sha_c(), "checks": 100},
            {"id": "g2", "sha256": sha_b(), "checks": 200}
        ]
    }));
    assert_eq!(v_mod["verdict"], "BLOCKED");

    // Duplicate gate ID -> error.
    assert!(run_wg_err(json!({
        "op": "seal_manifest",
        "wave_id": "w3",
        "gates": [
            {"id": "g1", "sha256": sha_a(), "checks": 1},
            {"id": "g1", "sha256": sha_b(), "checks": 2}
        ]
    }))
    .contains("duplicate"));

    // Declared total mismatch -> error.
    assert!(run_wg_err(json!({
        "op": "seal_manifest",
        "wave_id": "w3",
        "gates": [{"id": "g1", "sha256": sha_a(), "checks": 10}],
        "total_checks": 11
    }))
    .contains("mismatch"));
}

#[test]
fn wg_check_overlap_exact_and_parent_child() {
    let ok = run_wg(json!({
        "op": "check_overlap",
        "lanes": [
            {"lane": "lane_a", "files": ["engine/src/ann.rs", "engine/src/hv.rs"]},
            {"lane": "lane_b", "files": ["augvault/src/db.rs"]}
        ]
    }));
    assert_eq!(ok["verdict"], "PASS");

    let exact = run_wg(json!({
        "op": "check_overlap",
        "lanes": [
            {"lane": "lane_a", "files": ["./engine/src/ann.rs"]},
            {"lane": "lane_b", "files": ["engine//src/ann.rs"]}
        ]
    }));
    assert_eq!(exact["verdict"], "BLOCKED");
    assert!(!exact["overlaps"].as_array().unwrap().is_empty());

    let pc = run_wg(json!({
        "op": "check_overlap",
        "lanes": [
            {"lane": "lane_a", "files": ["engine/src"]},
            {"lane": "lane_b", "files": ["engine/src/ann.rs"]}
        ]
    }));
    assert_eq!(pc["verdict"], "BLOCKED");

    // WG-R1-S2-06: leading slash vs relative path overlap (exact and parent/child).
    let abs_exact = run_wg(json!({
        "op": "check_overlap",
        "lanes": [
            {"lane": "lane_a", "files": ["/engine/src/ann.rs"]},
            {"lane": "lane_b", "files": ["engine/src/ann.rs"]}
        ]
    }));
    assert_eq!(abs_exact["verdict"], "BLOCKED");
    let abs_pc = run_wg(json!({
        "op": "check_overlap",
        "lanes": [
            {"lane": "lane_a", "files": ["/engine/src"]},
            {"lane": "lane_b", "files": ["engine/src/ann.rs"]}
        ]
    }));
    assert_eq!(abs_pc["verdict"], "BLOCKED");
}

#[test]
fn wg_golden_diff_regression_and_override() {
    // 490/500 -> 489/500 (modeled with 4 items: 3/4 -> 2/4) auto-blocks.
    let before = json!([
        {"id": "q1", "passed": true, "score": 1.0},
        {"id": "q2", "passed": true, "score": 0.9},
        {"id": "q3", "passed": true, "score": 0.8},
        {"id": "q4", "passed": false, "score": 0.2}
    ]);
    let after_reg = json!([
        {"id": "q1", "passed": true, "score": 1.0},
        {"id": "q2", "passed": true, "score": 0.9},
        {"id": "q3", "passed": false, "score": 0.3},
        {"id": "q4", "passed": false, "score": 0.2}
    ]);
    let blk = run_wg(json!({
        "op": "golden_diff",
        "before": before,
        "after": after_reg
    }));
    assert_eq!(blk["verdict"], "BLOCKED");
    assert_eq!(blk["regressed_pass_to_fail"], json!(["q3"]));

    // Override without reason refused.
    assert!(run_wg_err(json!({
        "op": "golden_diff",
        "before": before,
        "after": after_reg,
        "owner_override": true
    }))
    .contains("owner_reason"));

    // Override with explicit reason -> OVERRIDE_APPROVED (still listing regressions).
    let ov = run_wg(json!({
        "op": "golden_diff",
        "before": before,
        "after": after_reg,
        "owner_override": true,
        "owner_reason": "Owner approved q3 trade-off for security fix"
    }));
    assert_eq!(ov["verdict"], "OVERRIDE_APPROVED");
    assert_eq!(ov["regressed_pass_to_fail"], json!(["q3"]));

    // Dropped golden item blocks even if all remaining pass.
    let dropped = run_wg(json!({
        "op": "golden_diff",
        "before": before,
        "after": json!([
            {"id": "q1", "passed": true, "score": 1.0},
            {"id": "q2", "passed": true, "score": 0.9},
            {"id": "q3", "passed": true, "score": 0.8}
        ])
    }));
    assert_eq!(dropped["verdict"], "BLOCKED");
    assert_eq!(dropped["dropped_items"], json!(["q4"]));

    // WG-R1-S2-07: empty before refused.
    assert!(run_wg_err(json!({
        "op": "golden_diff",
        "before": [],
        "after": []
    }))
    .contains("non-empty"));

    // Score drift within tolerance passes.
    let ok_tol = run_wg(json!({
        "op": "golden_diff",
        "before": before,
        "after": json!([
            {"id": "q1", "passed": true, "score": 0.99},
            {"id": "q2", "passed": true, "score": 0.9},
            {"id": "q3", "passed": true, "score": 0.8},
            {"id": "q4", "passed": true, "score": 0.7}
        ]),
        "score_tol": 0.02
    }));
    assert_eq!(ok_tol["verdict"], "PASS");
}

#[test]
fn wg_recall_autopsy_plan_split_isolation() {
    let blocked = run_wg(json!({
        "op": "recall_autopsy_plan",
        "split": "fresh",
        "mode": "tune"
    }));
    assert_eq!(blocked["verdict"], "BLOCKED");

    let eval_fresh = run_wg(json!({
        "op": "recall_autopsy_plan",
        "split": "fresh",
        "mode": "eval",
        "misses": [
            {"id": "m1", "category": "temporal"},
            {"id": "m2", "category": "temporal"},
            {"id": "m3", "category": "retrieval"}
        ]
    }));
    assert_eq!(eval_fresh["verdict"], "PASS");
    assert_eq!(eval_fresh["top_category"], "temporal");
    assert_eq!(eval_fresh["total_misses"], 3);
    // WG-R1-S2-07: duplicate miss id refused.
    assert_eq!(eval_fresh["counts"]["temporal"], 2);
    assert!(run_wg_err(json!({
        "op": "recall_autopsy_plan",
        "split": "fresh",
        "mode": "eval",
        "misses": [
            {"id": "dup1", "category": "temporal"},
            {"id": "dup1", "category": "retrieval"}
        ]
    }))
    .contains("duplicate"));

    // WG-R1-S2-07: trimmed wave_id required in verify_manifest, and min_total_checks must be non-negative.
    let s_m = run_wg(json!({
        "op": "seal_manifest",
        "wave_id": "w9",
        "gates": [{"id": "g1", "sha256": sha_a(), "checks": 1}]
    }));
    assert!(run_wg_err(json!({
        "op": "verify_manifest",
        "manifest": s_m["manifest"],
        "observed_gates": [{"id": "g1", "sha256": sha_a(), "checks": 1}],
        "min_total_checks": -1
    }))
    .contains("non-negative"));
    let mut m_ws = s_m["manifest"].clone();
    m_ws["wave_id"] = json!(" w9 ");
    assert!(run_wg_err(json!({
        "op": "verify_manifest",
        "manifest": m_ws,
        "observed_gates": [{"id": "g1", "sha256": sha_a(), "checks": 1}]
    }))
    .contains("wave_id"));
}

#[test]
fn wg_prop_fuzz_6000_all_ops() {
    let mut rng = XorShift64(0x5EED_CAFE_0079_0001);
    let mut checks = 0usize;
    let paths = [
        "engine/src/deadman.rs",
        "engine/src/mcp.rs",
        "engine/src/index.rs",
        "web/app.css",
        "data/store.mdbx",
        "engine/src/other.rs",
        "skills/augmem-wave-hardener/SKILL.md",
    ];
    let classes = ["panic", "toctou", "parser", "scoring", "unknown_x", ""];
    let cats = [
        "retrieval",
        "temporal",
        "multi_hop",
        "abstention",
        "reader",
        "other",
    ];

    for i in 0..6000 {
        match i % 6 {
            0 => {
                let p = paths[rng.next_usize(paths.len())];
                let bc = classes[rng.next_usize(classes.len())];
                let r = run_wg(json!({"op": "classify_risk", "paths": [p], "bug_class": bc}));
                let v = r["verdict"].as_str().unwrap();
                assert!(v == "PASS" || v == "BLOCKED");
                if p.ends_with(".css") || p.ends_with(".mdbx") {
                    assert_eq!(v, "BLOCKED");
                }
            }
            1 => {
                let pre = (rng.next_usize(3)) as i64;
                let post = (rng.next_usize(2)) as i64;
                let same = rng.next_usize(2) == 0;
                let r = run_wg(json!({
                    "op": "verify_red_green",
                    "bug_id": format!("B{i}"),
                    "pre_exit": pre,
                    "post_exit": post,
                    "pre_proof_sha256": sha_a(),
                    "post_proof_sha256": if same { sha_a() } else { sha_b() },
                    "pre_output_bytes": 10,
                    "post_output_bytes": 10
                }));
                let expect_pass = pre != 0 && post == 0 && !same;
                assert_eq!(r["passed"].as_bool().unwrap(), expect_pass);
            }
            2 => {
                let c1 = rng.next_u64() % 1000;
                let c2 = rng.next_u64() % 1000;
                let s = run_wg(json!({
                    "op": "seal_manifest",
                    "wave_id": format!("w{i}"),
                    "gates": [
                        {"id": "a", "sha256": sha_a(), "checks": c1},
                        {"id": "b", "sha256": sha_b(), "checks": c2}
                    ],
                    "total_checks": c1 + c2
                }));
                let m = s["manifest"].clone();
                let drop = rng.next_usize(2) == 0 && c1 > 0;
                let v = run_wg(json!({
                    "op": "verify_manifest",
                    "manifest": m,
                    "observed_gates": [
                        {"id": "a", "sha256": sha_a(), "checks": if drop { c1 - 1 } else { c1 }},
                        {"id": "b", "sha256": sha_b(), "checks": c2}
                    ]
                }));
                assert_eq!(v["passed"].as_bool().unwrap(), !drop);
            }
            3 => {
                let same = rng.next_usize(2) == 0;
                let r = run_wg(json!({
                    "op": "check_overlap",
                    "lanes": [
                        {"lane": "l1", "files": ["src/a.rs"]},
                        {"lane": "l2", "files": [if same { "./src/a.rs" } else { "src/b.rs" }]}
                    ]
                }));
                assert_eq!(r["passed"].as_bool().unwrap(), !same);
            }
            4 => {
                let bp = rng.next_usize(2) == 0;
                let ap = rng.next_usize(2) == 0;
                let bs = (rng.next_usize(10) as f64) / 10.0;
                let a_s = (rng.next_usize(10) as f64) / 10.0;
                let r = run_wg(json!({
                    "op": "golden_diff",
                    "before": [{"id": "g1", "passed": bp, "score": bs}],
                    "after": [{"id": "g1", "passed": ap, "score": a_s}]
                }));
                let reg = (bp && !ap) || (a_s < bs);
                assert_eq!(r["passed"].as_bool().unwrap(), !reg);
            }
            _ => {
                let split = if rng.next_usize(2) == 0 {
                    "lab"
                } else {
                    "fresh"
                };
                let mode = ["tune", "eval", "autopsy"][rng.next_usize(3)];
                let cat = cats[rng.next_usize(cats.len())];
                let r = run_wg(json!({
                    "op": "recall_autopsy_plan",
                    "split": split,
                    "mode": mode,
                    "misses": [{"id": "x", "category": cat}]
                }));
                assert_eq!(
                    r["passed"].as_bool().unwrap(),
                    !(split == "fresh" && mode == "tune")
                );
            }
        }
        checks += 1;
    }
    println!("WAVE_GUARD_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 6000);
}
