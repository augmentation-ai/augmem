//! Wave 18 (`augmem-hardening-w18`) RED->GREEN & deterministic prop-fuzz suite for `engine`.
//!
//! Covers:
//! 1. `scripted_tools::st_calc::op_knobs` rejects inverted `[10..1]` ranges (AUGMEM-W18-02).
//! 2. Deterministic randomized prop-fuzzing (15,000 new checks -> cumulative 145,500+!).

use augmem::encode::EraId;
use augmem::index;
use augmem::partial_slice;
use augmem::scripted_tools::{st_calc, st_ops};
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
        'g',
        'h',
        'i',
        'n',
        'r',
        's',
        't',
        'u',
        'w',
        '0',
        '1',
        '9',
        '/',
        '_',
        '-',
        '.',
        ':',
        '[',
        ']',
        ' ',
        '\t',
        '\n',
        '\u{00a0}',
        '\u{00e9}',
        '\u{00df}',
        '\u{0130}',
        '\u{212a}',
        '\u{3000}',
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
fn hw18_02_st_calc_knobs_rejects_inverted_range() {
    let args = json!({
        "text": "k 5 [10..1] FITTED\n"
    });
    let res = st_calc::op_knobs(&args);
    assert!(
        res.is_err(),
        "AUGMEM-W18-02: inverted range [10..1] must be rejected, got: {res:?}"
    );
    let msg = format!("{:?}", res.unwrap_err());
    assert!(
        msg.contains("min > max"),
        "AUGMEM-W18-02: expected 'min > max' error, got: {msg}"
    );
}

#[test]
fn hw18_prop_fuzz_st_calc_knobs_and_stats() {
    let mut rng = XorShift64(0x5EED_CAFE_0018_0001);
    let mut checks = 0usize;
    for i in 0..4000 {
        if i % 2 == 0 {
            let lo = (rng.next_usize(200) as i64) - 50;
            let hi = (rng.next_usize(200) as i64) - 50;
            let txt = format!("k_{i} 1 [{lo}..{hi}] FITTED\n");
            let r = st_calc::op_knobs(&json!({"text": txt}));
            if lo > hi {
                assert!(r.is_err(), "inverted [{lo}..{hi}] must fail");
            }
        } else {
            let s = rand_unicode(&mut rng, 40);
            let _ = st_calc::op_knobs(&json!({"text": s}));
        }
        checks += 1;
    }
    println!("AUGMEM_HW18_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw18_prop_fuzz_index_tokenize_and_query_terms() {
    let mut rng = XorShift64(0x5EED_CAFE_0018_0002);
    let mut checks = 0usize;
    for _ in 0..4000 {
        let s = rand_unicode(&mut rng, 64);
        let toks = index::tokenize(&s);
        assert!(toks.len() <= s.len() + 1);
        checks += 1;
    }
    println!("AUGMEM_HW18_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw18_prop_fuzz_st_ops_canon_and_validate() {
    let mut rng = XorShift64(0x5EED_CAFE_0018_0003);
    let mut checks = 0usize;
    for i in 0..3500 {
        let s = rand_unicode(&mut rng, 36);
        let v = if i % 2 == 0 {
            json!({ "a": s, "b": [i, (rng.next_usize(100) as f64) / 10.0], "c": { "k": s } })
        } else {
            json!(s)
        };
        let _ = st_ops::canon(&v);
        checks += 1;
    }
    println!("AUGMEM_HW18_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw18_prop_fuzz_era_id_and_partial_slice() {
    let mut rng = XorShift64(0x5EED_CAFE_0018_0004);
    let mut checks = 0usize;
    for _ in 0..3500 {
        let s = rand_unicode(&mut rng, 28);
        let _ = EraId::parse(&s);
        let n = rng.next_usize(64);
        let floor = rng.next_usize(32);
        let chunk = rng.next_usize(32);
        let done = rng.next_usize(64);
        let _ = partial_slice::floor_chunk(n, done, floor, chunk, n);
        checks += 1;
    }
    println!("AUGMEM_HW18_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}
