//! Wave 8 (`augmem-hardening-w8`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `scripted_tools::tools::stats::mcnemar_exact_p` u64 overflow panic & huge-n bound (AUGMEM-W8-01).
//! 2. `scripted_tools::st_ops::canon` bounded recursion depth guard (AUGMEM-W8-02).
//! 3. `scripted_tools::st_calc::op_stats` & `op_delta` u64->u32 silent rank/k truncation (AUGMEM-W8-03).
//! 4. `scripted_tools::st_debug::op_replay` u64->u32 threshold clamping (AUGMEM-W8-04).
//! 5. Deterministic randomized prop-fuzzing (5,200 new checks -> cumulative 36,400+!).

use augmem::scripted_tools::st_calc;
use augmem::scripted_tools::st_debug;
use augmem::scripted_tools::st_ops;
use augmem::scripted_tools::tools::kev;
use augmem::scripted_tools::tools::stats;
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
        '0',
        '1',
        '9',
        ' ',
        '\t',
        '\n',
        ':',
        '_',
        '-',
        '.',
        '\u{00e9}',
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
fn hw8_01_mcnemar_exact_p_overflow_and_huge_n_safe() {
    let p_ov = stats::mcnemar_exact_p(u64::MAX, 1);
    assert!(
        p_ov.is_finite() && (0.0..=1.0).contains(&p_ov),
        "AUGMEM-W8-01: mcnemar_exact_p must not overflow u64: {p_ov}"
    );
    let p_eq = stats::mcnemar_exact_p(100_000, 100_000);
    assert!(
        (p_eq - 1.0).abs() < 1e-3,
        "equal huge counts => p~1, got {p_eq}"
    );
    let p_sig = stats::mcnemar_exact_p(100_000, 90_000);
    assert!(
        p_sig < 1e-6,
        "strongly discordant huge counts => p~0, got {p_sig}"
    );
    // Known small exact case preserved.
    let p_small = stats::mcnemar_exact_p(20, 9);
    assert!((p_small - 0.0611).abs() < 5e-4, "{p_small}");
}

#[test]
fn hw8_02_st_ops_canon_bounds_recursion_depth() {
    let mut v = json!(1);
    for _ in 0..90 {
        v = json!([v]);
    }
    let out = st_ops::canon(&v);
    assert!(
        out.contains("max_depth"),
        "AUGMEM-W8-02: canon must truncate nesting beyond MAX_CANON_DEPTH: len={}",
        out.len()
    );
}

#[test]
fn hw8_03_op_stats_rank_and_k_saturate_instead_of_wrapping_to_zero() {
    let big = (u32::MAX as u64) + 1; // 4294967296 -> previously wrapped to 0 (miss)!
    let res = st_calc::op_stats(&json!({
        "k": big,
        "ranks": [big]
    }))
    .expect("op_stats must succeed");
    let arm = &res["arms"][0];
    assert_eq!(
        arm["misses"], 0,
        "AUGMEM-W8-03: rank u32::MAX+1 must NOT wrap to miss (0): {arm}"
    );
    assert_eq!(
        arm["hit_at_k"], 1.0,
        "AUGMEM-W8-03: saturated rank <= saturated k must count as hit: {arm}"
    );
}

#[test]
fn hw8_04_op_replay_saturates_u64_thresholds() {
    let big = (u32::MAX as u64) + 1; // previously wrapped repeat_fail to 0
    let res = st_debug::op_replay(&json!({
        "task_id": "t1",
        "stuck": {"repeat_fail": big, "no_delta": big, "timeouts": big},
        "fixture": {
            "snapshot": true,
            "task_id": "t1",
            "events": [
                {"seq": 0, "kind": "call", "name": "op", "args_sha": "aa"},
                {"seq": 1, "kind": "result", "name": "op", "args_sha": "aa", "ok": false, "state_hash": "s0"}
            ]
        }
    }))
    .expect("op_replay must succeed");
    assert_eq!(res["signals"].as_array().unwrap().len(), 0);
}

#[test]
fn hw8_prop_fuzz_mcnemar_and_norm_inv_cdf() {
    let mut rng = XorShift64(0x5EED_CAFE_0008_0001);
    let mut checks = 0usize;
    for i in 0..1400 {
        let (g, l) = match i % 8 {
            0 => (u64::MAX, u64::MAX),
            1 => (u64::MAX, 1),
            2 => (100_000, 100_000),
            3 => (0, 0),
            _ => (rng.next_usize(300) as u64, rng.next_usize(300) as u64),
        };
        let p = stats::mcnemar_exact_p(g, l);
        assert!(p.is_finite() && (0.0..=1.0).contains(&p));
        let q = 0.001 + (rng.next_usize(999) as f64) / 1000.0;
        let z = stats::norm_inv_cdf(q);
        assert!(z.is_finite());
        checks += 1;
    }
    println!("AUGMEM_HW8_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1400);
}

#[test]
fn hw8_prop_fuzz_op_stats_delta_and_mirror() {
    let mut rng = XorShift64(0x5EED_CAFE_0008_0002);
    let mut checks = 0usize;
    for i in 0..1400 {
        let r0 = match i % 7 {
            0 => (u32::MAX as u64) + 1,
            1 => u64::MAX,
            _ => rng.next_usize(20) as u64,
        };
        let r1 = rng.next_usize(20) as u64;
        let st = st_calc::op_stats(&json!({"k": 6, "ranks": [r0, r1]}));
        assert!(st.is_ok());

        let tsv_a = format!(
            "s1\ti0\t{}\ta\ns1\ti1\t{}\ta\n",
            rng.next_usize(10),
            rng.next_usize(10)
        );
        let tsv_b = format!(
            "s1\ti0\t{}\tb\ns1\ti1\t{}\tb\n",
            rng.next_usize(10),
            rng.next_usize(10)
        );
        let dl = st_calc::op_delta(&json!({"a": tsv_a, "b": tsv_b, "k": 6}));
        assert!(dl.is_ok());

        if i % 4 == 0 {
            let txt0 = rand_unicode(&mut rng, 24);
            let txt1 = rand_unicode(&mut rng, 24);
            let mr = st_calc::op_mirror(&json!({
                "threshold": 0.7,
                "items": [
                    {"id": "1", "namespace": "a", "text": txt0},
                    {"id": "2", "namespace": "b", "text": txt1}
                ]
            }));
            assert!(mr.is_ok());
        }
        checks += 1;
    }
    println!("AUGMEM_HW8_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1400);
}

#[test]
fn hw8_prop_fuzz_st_debug_watch_diff_era_replay() {
    let mut rng = XorShift64(0x5EED_CAFE_0008_0003);
    let mut checks = 0usize;
    for i in 0..1200 {
        let ev_kind = rand_unicode(&mut rng, 8);
        let w = st_debug::op_watch(&json!({
            "watch": {"event": "*", "max_events": 5},
            "events": [{"seq": i as u64, "kind": ev_kind, "data": {"x": i}}]
        }));
        assert!(w.is_ok());

        let de = st_debug::op_diff_era(&json!({
            "a": {"era": "e1", "store": {"k": i}, "knobs": {"a": 1}, "code": {"m": "x"}},
            "b": {"era": "e2", "store": {"k": i + 1}, "knobs": {"a": 2}, "code": {"m": "y"}}
        }));
        assert!(de.is_ok());

        if i % 5 == 0 {
            let rp = st_debug::op_replay(&json!({
                "task_id": "fuzz",
                "stuck": {"repeat_fail": 3, "no_delta": 3, "timeouts": 3},
                "fixture": {
                    "snapshot": true,
                    "task_id": "fuzz",
                    "events": [
                        {"seq": 0, "kind": "call", "name": "f", "args_sha": "h"},
                        {"seq": 1, "kind": "result", "name": "f", "args_sha": "h", "ok": i % 2 == 0, "state_hash": "s"}
                    ]
                }
            }));
            assert!(rp.is_ok());
        }
        checks += 1;
    }
    println!("AUGMEM_HW8_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}

#[test]
fn hw8_prop_fuzz_st_ops_canon_and_kev() {
    let mut rng = XorShift64(0x5EED_CAFE_0008_0004);
    let mut checks = 0usize;
    for i in 0..1200 {
        let s = rand_unicode(&mut rng, 32);
        let v: Value = json!({"k": s, "n": i});
        let c = st_ops::canon(&v);
        assert!(!c.is_empty());

        let raw = match i % 5 {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => f32::NEG_INFINITY,
            _ => ((rng.next_usize(200) as f32) - 100.0) / 10.0,
        };
        let _ = kev::verdict(raw, (rng.next_usize(100) as f32) / 100.0);
        checks += 1;
    }
    println!("AUGMEM_HW8_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}
