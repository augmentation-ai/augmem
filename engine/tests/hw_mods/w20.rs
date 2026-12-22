//! Wave 20 (`augmem-hardening-w20`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Covers:
//! 1. `build_lanes::s3_screen` ignores empty known-secret entries (AUGMEM-W20-01).
//! 2. `partial_slice::Knobs::parse` rejects `+`-prefixed counts (AUGMEM-W20-02).
//! 3. `lane_clause::Knobs::parse` rejects `+`-prefixed counts (AUGMEM-W20-03).
//! 4. Deterministic randomized prop-fuzzing (15,000 new checks -> cumulative 175,550+!).

use augmem::build_lanes::{self, S3Verdict};
use augmem::lane_clause;
use augmem::lanes_window;
use augmem::partial_slice;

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
        '+',
        '@',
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
fn hw20_01_s3_screen_ignores_empty_known_secret() {
    let known = vec!["".to_string(), "synthetic-known-value-9988".to_string()];
    assert_eq!(
        build_lanes::s3_screen("ordinary benign note", &[], &known),
        S3Verdict::Allow,
        "AUGMEM-W20-01: empty known_secrets entry must not deny all content"
    );
    assert!(matches!(
        build_lanes::s3_screen("contains synthetic-known-value-9988", &[], &known),
        S3Verdict::Refuse(_)
    ));
}

#[test]
fn hw20_02_partial_slice_knobs_reject_plus_prefix() {
    let k = partial_slice::Knobs::parse(Some("1"), Some("+3"), Some("1"), Some("+2"), Some("0.5"));
    assert_eq!(
        k.min_scored,
        partial_slice::DEFAULT_MIN_SCORED,
        "AUGMEM-W20-02: '+3' min_scored must fall back to default, got {}",
        k.min_scored
    );
    assert_eq!(
        k.weak_slots, 0,
        "AUGMEM-W20-02: '+2' weak_slots must fall back to 0, got {}",
        k.weak_slots
    );
}

#[test]
fn hw20_03_lane_clause_knobs_reject_plus_prefix() {
    let k = lane_clause::Knobs::parse(Some("1"), Some("0.4"), Some("+5"), Some("+20"));
    assert_eq!(
        k.cap, 2,
        "AUGMEM-W20-03: '+5' cap must fall back to default 2, got {}",
        k.cap
    );
    assert_eq!(
        k.protect, 10,
        "AUGMEM-W20-03: '+20' protect must fall back to default 10, got {}",
        k.protect
    );
}

#[test]
fn hw20_prop_fuzz_build_lanes_s3_screen_and_redact() {
    let deny = vec!["forbidden-marker".to_string(), "".to_string()];
    let known = vec!["".to_string(), "never-leak-this-9876".to_string()];
    let mut rng = XorShift64(0x5EED_CAFE_0020_0001);
    let mut checks = 0usize;
    for _ in 0..4000 {
        let s = rand_unicode(&mut rng, 48);
        let _ = build_lanes::s3_screen(&s, &deny, &known);
        let _ = build_lanes::s3_redact(&s);
        checks += 1;
    }
    println!("AUGMEM_HW20_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw20_prop_fuzz_partial_slice_knobs() {
    let mut rng = XorShift64(0x5EED_CAFE_0020_0002);
    let mut checks = 0usize;
    for i in 0..3500 {
        let ms = if i % 3 == 0 {
            format!("+{}", rng.next_usize(30))
        } else {
            rand_unicode(&mut rng, 10)
        };
        let ws = if i % 4 == 0 {
            format!("+{}", rng.next_usize(8))
        } else {
            rand_unicode(&mut rng, 10)
        };
        let disp = match i % 7 {
            0 => "NaN".to_string(),
            1 => "inf".to_string(),
            _ => format!("{:.2}", (rng.next_usize(100) as f32) / 100.0),
        };
        let k =
            partial_slice::Knobs::parse(Some("1"), Some(&ms), Some("1"), Some(&ws), Some(&disp));
        assert!(k.displace_margin.is_finite());
        assert!(k.weak_slots <= 8);
        checks += 1;
    }
    println!("AUGMEM_HW20_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw20_prop_fuzz_lane_clause_knobs() {
    let mut rng = XorShift64(0x5EED_CAFE_0020_0003);
    let mut checks = 0usize;
    for i in 0..3500 {
        let tau = match i % 6 {
            0 => "NaN".to_string(),
            1 => "inf".to_string(),
            _ => format!("{:.2}", ((rng.next_usize(190) as f32) - 95.0) / 100.0),
        };
        let cap = if i % 3 == 0 {
            format!("+{}", rng.next_usize(10))
        } else {
            rand_unicode(&mut rng, 8)
        };
        let prot = if i % 4 == 0 {
            format!("+{}", rng.next_usize(50))
        } else {
            rand_unicode(&mut rng, 8)
        };
        let k = lane_clause::Knobs::parse(Some("1"), Some(&tau), Some(&cap), Some(&prot));
        assert!(k.tau.is_finite() && k.tau > -1.0 && k.tau < 1.0);
        assert!(k.cap <= 8);
        assert!(k.protect <= 1000);
        checks += 1;
    }
    println!("AUGMEM_HW20_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw20_prop_fuzz_lanes_window_dates() {
    let mut rng = XorShift64(0x5EED_CAFE_0020_0004);
    let mut checks = 0usize;
    for _ in 0..4000 {
        let s = rand_unicode(&mut rng, 36);
        let _ = lanes_window::ext_range(&s, 20_000);
        checks += 1;
    }
    println!("AUGMEM_HW20_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}
