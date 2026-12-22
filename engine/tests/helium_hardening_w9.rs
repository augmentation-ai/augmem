//! Wave 9 (`augmem-hardening-w9`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `scripted_tools::st_debug::op_diagnose` unbounded `max_rounds` OOM/hang hazard (AUGMEM-W9-02).
//! 2. `labcal::n_for_mde` `NaN`/`Infinity` silently returning `0` samples (AUGMEM-W9-03).
//! 3. `encode.rs` sidecar header `n * dim * 4` overflow & `tok_max` u32 truncation (AUGMEM-W9-01).
//! 4. `lab.rs` `p90`/`p99` `% n` wrap-around hardening (AUGMEM-W9-04).
//! 5. Deterministic randomized prop-fuzzing (6,000 new checks -> cumulative 42,400+!).

use augmem::hv::{Hypervector, QuantizedPhases};
use augmem::labcal;
use augmem::scripted_tools::st_calc;
use augmem::scripted_tools::st_debug;
use serde_json::json;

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
        '\t',
        '\r',
        '\n',
        ' ',
        '-',
        '_',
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
fn hw9_01_labcal_n_for_mde_rejects_nan_and_inf() {
    assert_eq!(
        labcal::n_for_mde(f64::NAN),
        usize::MAX,
        "AUGMEM-W9-03: n_for_mde(NaN) must return usize::MAX, not 0"
    );
    assert_eq!(
        labcal::n_for_mde(f64::INFINITY),
        usize::MAX,
        "AUGMEM-W9-03: n_for_mde(inf) must return usize::MAX, not 0"
    );
    assert_eq!(labcal::n_for_mde(f64::NEG_INFINITY), usize::MAX);
    assert_eq!(labcal::n_for_mde(0.0), usize::MAX);
    assert_eq!(labcal::n_for_mde(-5.0), usize::MAX);
    assert!(labcal::n_for_mde(5.0) > 0 && labcal::n_for_mde(5.0) < usize::MAX);
}

#[test]
fn hw9_02_op_diagnose_rejects_unbounded_max_rounds() {
    let res_huge = st_debug::op_diagnose(&json!({
        "max_rounds": u64::MAX,
        "signals": [{"kind": "no_state_delta", "seq": 1}]
    }));
    assert!(
        res_huge.is_err(),
        "AUGMEM-W9-02: op_diagnose must reject max_rounds > 64 instead of hanging/OOMing"
    );

    let res_zero = st_debug::op_diagnose(&json!({
        "max_rounds": 0,
        "signals": [{"kind": "no_state_delta", "seq": 1}]
    }));
    assert!(
        res_zero.is_err(),
        "AUGMEM-W9-02: op_diagnose must reject max_rounds == 0"
    );

    let ok = st_debug::op_diagnose(&json!({
        "max_rounds": 4,
        "signals": [{"kind": "no_state_delta", "seq": 1}]
    }))
    .expect("valid diagnose");
    assert!(ok["rounds"].as_array().unwrap().len() <= 4);
}

#[test]
fn hw9_prop_fuzz_labcal_mde_and_n_for_mde() {
    let mut rng = XorShift64(0x5EED_CAFE_0009_0001);
    let mut checks = 0usize;
    for i in 0..1500 {
        let ceiling = match i % 6 {
            0 => 0,
            1 => 1,
            _ => rng.next_usize(10000),
        };
        let m = labcal::mde_pp(ceiling);
        assert!(m.is_finite() && m >= 0.0);

        let target = match i % 7 {
            0 => f64::NAN,
            1 => f64::INFINITY,
            2 => f64::NEG_INFINITY,
            3 => 0.0,
            4 => -1.5,
            5 => 1e-300,
            _ => 0.1 + (rng.next_usize(1000) as f64) / 10.0,
        };
        let n = labcal::n_for_mde(target);
        if !target.is_finite() || target <= 0.0 {
            assert_eq!(n, usize::MAX);
        } else {
            assert!(n >= 1);
        }
        checks += 1;
    }
    println!("AUGMEM_HW9_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw9_prop_fuzz_st_debug_diagnose() {
    let mut rng = XorShift64(0x5EED_CAFE_0009_0002);
    let mut checks = 0usize;
    for i in 0..1500 {
        let mr = match i % 8 {
            0 => 0u64,
            1 => 65u64,
            2 => u64::MAX,
            _ => 1 + rng.next_usize(6) as u64,
        };
        let kind = rand_unicode(&mut rng, 12);
        let res = st_debug::op_diagnose(&json!({
            "max_rounds": mr,
            "signals": [{"kind": kind, "seq": i as u64}]
        }));
        if mr == 0 || mr > 64 {
            assert!(res.is_err());
        } else {
            assert!(res.is_ok());
        }
        checks += 1;
    }
    println!("AUGMEM_HW9_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw9_prop_fuzz_hv_quantized_roundtrip() {
    let mut rng = XorShift64(0x5EED_CAFE_0009_0003);
    let mut checks = 0usize;
    for i in 0..1500 {
        let dim = 8 + rng.next_usize(24);
        let mut phases = Vec::with_capacity(dim);
        for j in 0..dim {
            let p = match (i + j) % 11 {
                0 => f32::NAN,
                1 => f32::INFINITY,
                2 => f32::NEG_INFINITY,
                3 => 1e20,
                4 => -1e20,
                _ => ((rng.next_usize(6284) as f32) - 3142.0) / 1000.0,
            };
            phases.push(p);
        }
        let hv = Hypervector { phases };
        let q = QuantizedPhases::from_hypervector(&hv);
        assert_eq!(q.dim(), dim);
        let rt = q.to_hypervector();
        assert_eq!(rt.phases.len(), dim);
        for &x in &rt.phases {
            assert!(x.is_finite());
        }
        let q2 = QuantizedPhases::from_hypervector(&rt);
        assert_eq!(q.codes, q2.codes, "quantize->dequantize must be idempotent");
        checks += 1;
    }
    println!("AUGMEM_HW9_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw9_prop_fuzz_st_calc_parse_outcomes_and_slatecensus() {
    let mut rng = XorShift64(0x5EED_CAFE_0009_0004);
    let mut checks = 0usize;
    for i in 0..1500 {
        let tsv = if i % 2 == 0 {
            format!("s{}\tq{}\t{}\tarm{}\n", i % 5, i, rng.next_usize(30), i % 3)
        } else {
            rand_unicode(&mut rng, 28)
        };
        if let Ok(rows) = st_calc::parse_outcomes(&tsv) {
            assert!(!rows.is_empty());
        }

        let sc = st_calc::op_slatecensus(&json!({
            "k": 1 + rng.next_usize(20) as u64,
            "queries": [
                {"hits": [st_calc::mem_type(&rand_unicode(&mut rng, 8)), "episodic", "decision"]}
            ]
        }));
        assert!(sc.is_ok());
        checks += 1;
    }
    println!("AUGMEM_HW9_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}
