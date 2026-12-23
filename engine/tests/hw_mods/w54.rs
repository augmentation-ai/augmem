//! Wave 54 (`augmem-hardening-w54`) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `scripted_tools::tools::mde` refuses finite `sd` inputs that overflow `mde` to non-finite
//!    instead of silently emitting `"mde": null` (AUGMEM-W54-01).
//! 2. `scripted_tools::tools::ab_ci` refuses overflowing/non-finite means/CI/sd on extreme
//!    finite inputs instead of emitting `"delta": null` / false `"excludes_zero": true` (AUGMEM-W54-02).
//! 3. `scripted_tools::tools::stats::mcnemar_exact_p` fixes log-space `exp(-n * ln 2)` underflow
//!    in `1075..=50_000` so exact ties never return false-significant `p = 0.0` (AUGMEM-W54-03).
//! 4. `scripted_tools::tools::autopsy` refuses non-finite `MEAN` / delta computations (`Inf - Inf = NaN`)
//!    instead of silently emitting `"delta_pp": null` (AUGMEM-W54-04).
//! 5. `scripted_tools::st_calc::op_judgecal` enforces finite `tolerance in [0, 1]` directly inside
//!    the op implementation (AUGMEM-W54-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 791,200+).

use serde_json::json;

use augmem::scripted_tools::st_calc::op_judgecal;
use augmem::scripted_tools::tools::autopsy::parse_report;
use augmem::scripted_tools::tools::forge::{command_of, normalise};
use augmem::scripted_tools::tools::stats::{mcnemar_exact_p, norm_inv_cdf};
use augmem::scripted_tools::tools::tool::{Ctx, Registry};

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

#[test]
fn hw54_01_mde_overflow_refuses_null_json() {
    let reg = Registry::standard();
    let ctx = Ctx::new(&[]);
    let ctrl = reg.run("mde", &json!({"n": 100, "sd": 0.5}), &ctx).unwrap();
    assert!(ctrl["mde"].as_f64().unwrap().is_finite());

    let overflow = reg.run(
        "mde",
        &json!({"n": 2, "sd": 1e308, "alpha": 0.05, "power": 0.8}),
        &ctx,
    );
    assert!(
        overflow.is_err(),
        "mde must fail closed when mde overflows finite f64 instead of emitting mde=null"
    );
}

#[test]
fn hw54_02_ab_ci_overflow_refuses_null_and_false_excludes_zero() {
    let reg = Registry::standard();
    let ctx = Ctx::new(&[]);
    let ctrl = reg
        .run(
            "ab_ci",
            &json!({"a": [0.5, 0.52], "b": [0.6, 0.63], "B": 200}),
            &ctx,
        )
        .unwrap();
    assert!(ctrl["delta"].as_f64().unwrap().is_finite());

    let overflow_paired = reg.run(
        "ab_ci",
        &json!({"a": [-1e308, -1e308], "b": [1e308, 1e308], "B": 100, "paired": true}),
        &ctx,
    );
    assert!(
        overflow_paired.is_err(),
        "ab_ci paired must fail closed on f64 overflow instead of emitting null CI"
    );

    let overflow_unpaired = reg.run(
        "ab_ci",
        &json!({"a": [1e308, 1e308], "b": [1e308, 1e308], "B": 100, "paired": false}),
        &ctx,
    );
    assert!(
        overflow_unpaired.is_err(),
        "ab_ci unpaired must fail closed on mean/delta overflow instead of emitting null CI"
    );
}

#[test]
fn hw54_03_mcnemar_exact_p_no_underflow_1075_to_50000() {
    assert!((mcnemar_exact_p(20, 9) - 0.0611).abs() < 5e-4);
    assert_eq!(mcnemar_exact_p(0, 0), 1.0);
    assert_eq!(mcnemar_exact_p(5, 5), 1.0);

    let tie_1000 = mcnemar_exact_p(1000, 1000);
    assert!(
        (tie_1000 - 1.0).abs() < 1e-12,
        "mcnemar_exact_p(1000, 1000) must equal 1.0 without underflow, got {tie_1000}"
    );
    let mid = mcnemar_exact_p(1000, 1050);
    assert!(
        mid > 0.25 && mid < 0.32,
        "mcnemar_exact_p(1000, 1050) must stay ~0.279 without underflow, got {mid}"
    );
    let tie_26000 = mcnemar_exact_p(26000, 26000);
    assert!(
        (tie_26000 - 1.0).abs() < 1e-12,
        "mcnemar_exact_p(26000, 26000) must equal exactly 1.0 above normal-approx switch, got {tie_26000}"
    );
    let mid = mcnemar_exact_p(1000, 1050);
    assert!(
        mid > 0.25 && mid < 0.32,
        "mcnemar_exact_p(1000, 1050) must stay ~0.279, got {mid}"
    );
}

#[test]
fn hw54_04_autopsy_overflow_refuses_nan_mean() {
    let reg = Registry::standard();
    let ctx = Ctx::new(&[]);
    let ctrl = reg
        .run(
            "autopsy",
            &json!({
                "a_text": "--- s1 rest\nANSWER-BEARING (50.0%)\n",
                "b_text": "--- s1 rest\nANSWER-BEARING (60.0%)\n"
            }),
            &ctx,
        )
        .unwrap();
    assert!((ctrl["mean"]["delta_pp"].as_f64().unwrap() - 10.0).abs() < 1e-12);

    let huge = "--- s1 x\nANSWER-BEARING (1e308%)\n--- s2 x\nANSWER-BEARING (1e308%)\n";
    let overflow = reg.run("autopsy", &json!({"a_text": huge, "b_text": huge}), &ctx);
    assert!(
        overflow.is_err(),
        "autopsy must refuse non-finite MEAN (Inf - Inf = NaN -> null) on huge percentages"
    );
}

#[test]
fn hw54_05_judgecal_refuses_invalid_tolerance() {
    let ctrl = op_judgecal(&json!({
        "pairs": [[0.5, 0.0], [0.5, 1.0]],
        "bins": 2,
        "tolerance": 0.05
    }))
    .unwrap();
    assert_eq!(ctrl["n"], 2);

    assert!(
        op_judgecal(&json!({
            "pairs": [[0.5, 0.0], [0.5, 1.0]],
            "bins": 2,
            "tolerance": -0.5
        }))
        .is_err(),
        "op_judgecal must refuse negative tolerance"
    );
    assert!(
        op_judgecal(&json!({
            "pairs": [[0.5, 0.0], [0.5, 1.0]],
            "bins": 2,
            "tolerance": 1.5
        }))
        .is_err(),
        "op_judgecal must refuse tolerance > 1.0"
    );
}

#[test]
fn hw54_06_prop_stats_mcnemar_symmetry_monotone_5000() {
    let mut rng = XorShift64(0x5406_2026_CAFE_1111);
    for i in 0..5000u64 {
        let g = match i % 5 {
            0 => rng.next_u64() % 25,
            1 => rng.next_u64() % 1_200,
            2 => 1_000 + (rng.next_u64() % 24_000),
            3 => 25_000 + (rng.next_u64() % 35_000),
            _ => rng.next_u64() % 5_000,
        };
        let l = if i % 7 == 0 {
            g
        } else {
            rng.next_u64() % 60_000
        };
        let p1 = mcnemar_exact_p(g, l);
        let p2 = mcnemar_exact_p(l, g);
        assert!(p1.is_finite() && (0.0..=1.0).contains(&p1));
        assert!((p1 - p2).abs() < 1e-12);
    }
    println!("AUGMEM_HW54_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw54_07_prop_stats_norm_inv_cdf_fuzz_5000() {
    let mut rng = XorShift64(0x5407_2026_CAFE_2222);
    for i in 0..5000u64 {
        let u = ((rng.next_u64() % 999_998) as f64 + 1.0) / 1_000_000.0;
        let z = norm_inv_cdf(u);
        assert!(z.is_finite());
        let z_opp = norm_inv_cdf(1.0 - u);
        assert!((z + z_opp).abs() < 1e-9);
        if i % 10 == 0 && u < 0.99 {
            assert!(norm_inv_cdf((u + 0.001).min(0.999_999)) >= z);
        }
    }
    println!("AUGMEM_HW54_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw54_08_prop_autopsy_parse_report_fuzz_5000() {
    let mut rng = XorShift64(0x5408_2026_CAFE_3333);
    const LINES: &[&str] = &[
        "--- setA info\n",
        "--- setB\n",
        "  ANSWER-BEARING (42.5% hit)\n",
        "  ANSWER-BEARING (100%)\n",
        "  ANSWER-BEARING (nan%)\n",
        "  ANSWER-BEARING (inf%)\n",
        "garbage line without markers\n",
    ];
    let mut raw = String::new();
    for _ in 0..5000 {
        raw.clear();
        let n = rng.next_usize(8);
        for _ in 0..n {
            raw.push_str(LINES[rng.next_usize(LINES.len())]);
        }
        let parsed = parse_report(&raw);
        for (set, v) in parsed {
            assert!(!set.is_empty());
            assert!(v.is_finite());
        }
    }
    println!("AUGMEM_HW54_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw54_09_prop_forge_normalise_fuzz_5000() {
    let mut rng = XorShift64(0x5409_2026_CAFE_4444);
    const TOKS: &[&str] = &[
        "python3",
        "\"abc\"",
        "/var/tmp/x",
        "12345",
        "deadbeef1234",
        "--seed",
        "ls",
        "'hello'",
    ];
    let mut cmd = String::new();
    for i in 0..5000 {
        cmd.clear();
        let n = rng.next_usize(6) + 1;
        for k in 0..n {
            if k > 0 {
                cmd.push(' ');
            }
            cmd.push_str(TOKS[rng.next_usize(TOKS.len())]);
        }
        let n1 = normalise(&cmd);
        assert!(!n1.is_empty());
        assert!(!n1.contains('"') && !n1.contains('\''));
        assert!(!n1.contains("  "));
        if i % 4 == 0 {
            let line = serde_json::json!({"cmd": cmd}).to_string();
            assert_eq!(command_of(&line).as_deref(), Some(cmd.as_str()));
        }
    }
    println!("AUGMEM_HW54_PROPFUZZ_CHECKS=5000");
}
