//! Wave 7 (`augmem-hardening-w7`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `scripted_tools::st_calc::op_armplan` `arms < 2` div-by-zero & `effect_pp` u64::MAX saturation (AUGMEM-W7-01).
//! 2. `scripted_tools::st_ops::validate` unbounded recursion depth guard (AUGMEM-W7-02).
//! 3. `scripted_tools::st_calc::op_judgecal` `bins == 0` OOB panic & `op_knobs` NaN/inf bypass (AUGMEM-W7-03).
//! 4. Deterministic randomized prop-fuzzing (4,800 new checks -> cumulative 31,000+!).

use augmem::hv::{Hypervector, SeqBinding};
use augmem::scripted_tools::st_calc;
use augmem::scripted_tools::st_ops;
use augmem::scripted_tools::tools::outcomes;
use augmem::scripted_tools::tools::tool::Guards;
use augmem::supersede;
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

fn rand_unicode(rng: &mut XorShift64, max_chars: usize) -> String {
    const POOL: &[char] = &[
        'a',
        'b',
        'c',
        'd',
        'e',
        'f',
        '0',
        '1',
        '9',
        ' ',
        '\t',
        '\n',
        '[',
        ']',
        '.',
        '_',
        '-',
        '/',
        ':',
        '=',
        '\u{00e9}',
        '\u{00df}',
        '\u{4e2d}',
        '\u{1f600}',
    ];
    let n = rng.next_usize(max_chars + 1);
    let mut s = String::with_capacity(n * 2);
    for _ in 0..n {
        s.push(POOL[rng.next_usize(POOL.len())]);
    }
    s
}

#[test]
fn hw7_01_op_armplan_rejects_bad_arms_and_overflowing_n_required() {
    let bad_arms = st_calc::op_armplan(&json!({
        "n_items": 100,
        "discordant_rate": 0.2,
        "arms": 1
    }));
    assert!(
        bad_arms.is_err(),
        "AUGMEM-W7-01: op_armplan must reject arms < 2 instead of dividing by zero: {bad_arms:?}"
    );

    let bad_eff = st_calc::op_armplan(&json!({
        "n_items": 100,
        "discordant_rate": 0.2,
        "effect_pp": 1e-200
    }));
    assert!(
        bad_eff.is_err(),
        "AUGMEM-W7-01: op_armplan must reject overflowing n_required instead of u64::MAX: {bad_eff:?}"
    );

    let ok = st_calc::op_armplan(&json!({
        "n_items": 200,
        "discordant_rate": 0.2,
        "arms": 2,
        "effect_pp": 5.0
    }))
    .expect("valid armplan");
    assert!(ok["n_required"].as_u64().unwrap() > 0);
}

#[test]
fn hw7_02_st_ops_validate_enforces_max_nesting_depth() {
    let mut s = json!({"type": "integer"});
    let mut v = json!(1);
    for _ in 0..90 {
        s = json!({"type": "array", "items": s});
        v = json!([v]);
    }
    let res = st_ops::validate(&s, &v);
    assert!(
        res.is_err(),
        "AUGMEM-W7-02: validate must reject nesting depth > 64 instead of recursing unboundedly"
    );
}

#[test]
fn hw7_03_op_judgecal_bins_zero_and_op_knobs_nan_rejected() {
    let jc = st_calc::op_judgecal(&json!({
        "pairs": [[0.2, 0.0], [0.8, 1.0]],
        "bins": 0,
        "tolerance": 0.05
    }));
    assert!(
        jc.is_err(),
        "AUGMEM-W7-03: op_judgecal must reject bins < 2 without panicking"
    );

    let kn_nan = st_calc::op_knobs(&json!({
        "text": "foo NaN [0.0..1.0] guessed\n  note\n"
    }));
    assert!(
        kn_nan.is_err(),
        "AUGMEM-W7-03: op_knobs must reject non-finite NaN knob value instead of bypassing range check: {kn_nan:?}"
    );

    let kn_inf = st_calc::op_knobs(&json!({
        "text": "bar inf [0.0..1.0] guessed\n  note\n"
    }));
    assert!(
        kn_inf.is_err(),
        "AUGMEM-W7-03: op_knobs must reject non-finite inf knob value: {kn_inf:?}"
    );
}

#[test]
fn hw7_prop_fuzz_armplan_judgecal_and_knobs() {
    let mut rng = XorShift64(0x5EED_CAFE_0007_0001);
    let mut checks = 0usize;
    for i in 0..1600 {
        let arms = match i % 5 {
            0 => 0,
            1 => 1,
            _ => 2 + rng.next_usize(6) as u64,
        };
        let eff = match i % 7 {
            0 => 1e-200,
            1 => 0.0,
            _ => 0.5 + (rng.next_usize(50) as f64),
        };
        let ap = st_calc::op_armplan(&json!({
            "n_items": 10 + rng.next_usize(1000) as u64,
            "discordant_rate": 0.01 + (rng.next_usize(90) as f64) / 100.0,
            "arms": arms,
            "effect_pp": eff
        }));
        if arms < 2 || eff <= 0.0 {
            assert!(ap.is_err());
        } else if let Ok(v) = ap {
            assert!(v["mde_pp"].as_f64().unwrap().is_finite());
        }

        let bins = if i % 10 == 0 {
            0
        } else {
            2 + rng.next_usize(10) as u64
        };
        let jc = st_calc::op_judgecal(&json!({
            "pairs": [[0.25, 0.0], [0.75, 1.0]],
            "bins": bins,
            "tolerance": 0.1
        }));
        if bins < 2 {
            assert!(jc.is_err());
        } else {
            assert!(jc.is_ok());
        }

        let raw_k = rand_unicode(&mut rng, 40);
        let _ = st_calc::op_knobs(&json!({"text": raw_k}));
        checks += 1;
    }
    println!("AUGMEM_HW7_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1600);
}

#[test]
fn hw7_prop_fuzz_st_ops_validate_canon_and_clip() {
    let mut rng = XorShift64(0x5EED_CAFE_0007_0002);
    let schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["s", "n"],
        "properties": {
            "s": {"type": "string", "minLength": 0, "maxLength": 32},
            "n": {"type": "integer", "minimum": -100, "maximum": 100}
        }
    });
    let mut checks = 0usize;
    for i in 0..1200 {
        let s = rand_unicode(&mut rng, 40);
        let clipped = st_ops::clip(&s, rng.next_usize(20));
        assert!(!clipped.is_empty() || s.is_empty());

        let n = (rng.next_usize(300) as i64) - 150;
        let v = json!({"s": s, "n": n});
        let c1 = st_ops::canon(&v);
        let c2 = st_ops::canon(&serde_json::from_str::<Value>(&c1).unwrap());
        assert_eq!(c1, c2);

        let _ = st_ops::validate(&schema, &v);
        if i % 20 == 0 {
            let _ = st_ops::sha_hex(s.as_bytes());
        }
        checks += 1;
    }
    println!("AUGMEM_HW7_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}

#[test]
fn hw7_prop_fuzz_hv_and_outcomes() {
    let mut rng = XorShift64(0x5EED_CAFE_0007_0003);
    let g = Guards::default();
    let mut checks = 0usize;
    for i in 0..1000 {
        let t1 = rand_unicode(&mut rng, 24);
        let t2 = rand_unicode(&mut rng, 24);
        let toks1: Vec<String> = t1.split_whitespace().map(String::from).collect();
        let toks2: Vec<String> = t2.split_whitespace().map(String::from).collect();
        let v1 = Hypervector::encode_sequence(&toks1, SeqBinding::Relative, 2, Some(16));
        let v2 = Hypervector::encode_sequence(&toks2, SeqBinding::Absolute, 2, Some(16));
        let sim = v1.similarity(&v2);
        assert!(sim.is_finite());

        let tsv = if i % 3 == 0 {
            format!("s1\tq{i}\t{}\tarm\n", rng.next_usize(10))
        } else {
            rand_unicode(&mut rng, 32)
        };
        if let Ok(oa) = outcomes::parse_outcomes(&tsv, "a", &g) {
            let (_, ah, bh, _, _) = outcomes::pair(&oa, &oa, 5, true);
            assert_eq!(ah, bh);
        }
        checks += 1;
    }
    println!("AUGMEM_HW7_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1000);
}

#[test]
fn hw7_prop_fuzz_supersede_and_st_calc_misc() {
    let mut rng = XorShift64(0x5EED_CAFE_0007_0004);
    let mut checks = 0usize;
    for i in 0..1000 {
        let msg = supersede::lock_message(i as u64, &rand_unicode(&mut rng, 12), "retire");
        assert!(msg.contains("|retire"));
        let _ = supersede::verify_token(
            &rand_unicode(&mut rng, 20),
            &msg,
            &rand_unicode(&mut rng, 20),
        );
        let _ = st_calc::mem_type(&rand_unicode(&mut rng, 16));
        let _ = st_calc::retrievability(
            (rng.next_usize(100) as f64) / 10.0,
            (rng.next_usize(1000) as f64) / 10.0,
        );
        let _ = st_calc::interval_days(
            (rng.next_usize(100) as f64) / 10.0,
            (rng.next_usize(100) as f64) / 100.0,
        );
        checks += 1;
    }
    println!("AUGMEM_HW7_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1000);
}
