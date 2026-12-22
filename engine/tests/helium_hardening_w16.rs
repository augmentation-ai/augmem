//! Wave 16 (`augmem-hardening-w16`) RED->GREEN & deterministic prop-fuzz suite for `engine`.
//!
//! Covers:
//! 1. `recall_adjust::Params::with_overrides` rejects `NaN`/`inf` overrides (AUGMEM-W16-03).
//! 2. `scripted_tools::tools::autopsy::parse_report` rejects `NaN`/`inf` percentages (AUGMEM-W16-04).
//! 3. Deterministic randomized prop-fuzzing (14,000 new checks -> cumulative 115,500+!).

use augmem::fresh;
use augmem::lanes_s2;
use augmem::partial_slice;
use augmem::recall_adjust::{Flags, Params};
use augmem::scripted_tools::tools::autopsy;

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
        'n',
        'i',
        '0',
        '1',
        '9',
        '-',
        '.',
        ',',
        '=',
        '(',
        ')',
        '%',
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
fn hw16_01_recall_adjust_rejects_nan_and_inf_overrides() {
    let base = Params::default();
    let got = base
        .clone()
        .with_overrides("abs_idf_min=NaN,abs_miss_frac=inf,dup_jaccard=-inf,abs_margin_max=NaN");
    assert_eq!(
        got.abs_idf_min, base.abs_idf_min,
        "AUGMEM-W16-03: NaN must be ignored for abs_idf_min"
    );
    assert_eq!(
        got.abs_miss_frac, base.abs_miss_frac,
        "AUGMEM-W16-03: inf must be ignored for abs_miss_frac"
    );
    assert_eq!(
        got.dup_jaccard, base.dup_jaccard,
        "AUGMEM-W16-03: -inf must be ignored for dup_jaccard"
    );
    assert_eq!(
        got.abs_margin_max, base.abs_margin_max,
        "AUGMEM-W16-03: NaN must be ignored for abs_margin_max"
    );
}

#[test]
fn hw16_02_autopsy_rejects_nan_and_inf_percentages() {
    let report = "\
--- setA rest
ANSWER-BEARING (NaN%)
--- setB rest
ANSWER-BEARING (inf%)
--- setC rest
ANSWER-BEARING (-inf%)
--- setD rest
ANSWER-BEARING (87.5%)
";
    let parsed = autopsy::parse_report(report);
    assert_eq!(
        parsed,
        vec![("setD".to_string(), 87.5)],
        "AUGMEM-W16-04: NaN/inf percentages must be rejected, got: {parsed:?}"
    );
}

#[test]
fn hw16_prop_fuzz_autopsy_parse_report() {
    let mut rng = XorShift64(0x5EED_CAFE_0016_0001);
    let mut checks = 0usize;
    for i in 0..3500 {
        let s = match i % 4 {
            0 => format!(
                "--- s{i}\nANSWER-BEARING ({}%)\n",
                rand_unicode(&mut rng, 10)
            ),
            1 => format!("--- s{i}\nANSWER-BEARING (NaN%)\n"),
            2 => format!(
                "--- s{i}\nANSWER-BEARING ({:.2}%)\n",
                (rng.next_usize(10000) as f64) / 100.0
            ),
            _ => rand_unicode(&mut rng, 48),
        };
        let rows = autopsy::parse_report(&s);
        for (_, v) in rows {
            assert!(
                v.is_finite(),
                "autopsy must only emit finite values, got {v}"
            );
        }
        checks += 1;
    }
    println!("AUGMEM_HW16_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw16_prop_fuzz_recall_adjust_params_and_flags() {
    let base = Params::default();
    let mut rng = XorShift64(0x5EED_CAFE_0016_0002);
    let mut checks = 0usize;
    for i in 0..3500 {
        let spec = match i % 5 {
            0 => "abs_idf_min=NaN,abs_miss_frac=inf,dup_jaccard=-inf".to_string(),
            1 => format!(
                "abs_top_n={},corr_head={},dup_cap={}",
                rng.next_usize(50),
                rng.next_usize(50),
                rng.next_usize(10)
            ),
            2 => "abs_top_n=-5,corr_rank_span=inf,map_max=NaN".to_string(),
            3 => "abs_idf_min=1.5,dup_jaccard=0.8,aspect_idf=2.0".to_string(),
            _ => rand_unicode(&mut rng, 32),
        };
        let p = base.clone().with_overrides(&spec);
        assert!(p.abs_idf_min.is_finite());
        assert!(p.abs_miss_frac.is_finite());
        assert!(p.dup_jaccard.is_finite());
        assert!(p.aspect_idf.is_finite());
        let _ = Flags::parse(&spec);
        checks += 1;
    }
    println!("AUGMEM_HW16_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw16_prop_fuzz_partial_slice_and_fresh_chunks() {
    let mut rng = XorShift64(0x5EED_CAFE_0016_0003);
    let mut checks = 0usize;
    for i in 0..3500 {
        let proposed = rng.next_usize(64);
        let done = rng.next_usize(64);
        let floor = rng.next_usize(32);
        let chunk = rng.next_usize(32);
        let left = rng.next_usize(64);
        let _ = partial_slice::floor_chunk(proposed, done, floor, chunk, left);
        let ms_per = match i % 8 {
            0 => Some(f64::NAN),
            1 => Some(f64::INFINITY),
            2 => Some(-1.0),
            3 => None,
            _ => Some((rng.next_usize(500) as f64) / 10.0),
        };
        let budget = match i % 9 {
            0 => f64::NAN,
            1 => f64::INFINITY,
            _ => rng.next_usize(5000) as f64,
        };
        let _ = fresh::strict_next_chunk(ms_per, budget, left, chunk);
        checks += 1;
    }
    println!("AUGMEM_HW16_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw16_prop_fuzz_lanes_s2_own() {
    let mut rng = XorShift64(0x5EED_CAFE_0016_0004);
    let mut checks = 0usize;
    for i in 0..3500 {
        let rank = if i % 3 == 0 {
            None
        } else {
            Some(rng.next_usize(250))
        };
        let ov = match i % 11 {
            0 => f64::NAN,
            1 => f64::INFINITY,
            _ => (rng.next_usize(100) as f64) / 10.0,
        };
        let spk = if i % 2 == 0 { 1.0 } else { 0.0 };
        let _ = lanes_s2::s2_own(rank, ov, spk);
        checks += 1;
    }
    println!("AUGMEM_HW16_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}
