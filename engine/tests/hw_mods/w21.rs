//! Wave 21 (`augmem-hardening-w21`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Covers:
//! 1. `context::v3_lookup_k_from` and `v3_excerpt_cap_from` reject `+`-prefixed counts (AUGMEM-W21-01).
//! 2. `rm3_ctx::stage_budget` rejects `+`-prefixed durations (AUGMEM-W21-02).
//! 3. `recall_feedback::status` rejects `/feedback/status?id=+1` (AUGMEM-W21-03).
//! 4. Deterministic randomized prop-fuzzing (15,000 new checks -> cumulative 190,560+!).

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use augmem::context;
use augmem::fresh;
use augmem::recall_feedback;
use augmem::rm3_ctx;
use augmem::store::Store;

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
        '+',
        '-',
        '?',
        '&',
        '=',
        ' ',
        '\t',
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

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw21-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw21_01_context_v3_knobs_reject_plus_prefix() {
    assert_eq!(
        context::v3_lookup_k_from(Some("+12")),
        context::V3_LOOKUP_K,
        "AUGMEM-W21-01: '+12' must fall back to V3_LOOKUP_K"
    );
    assert_eq!(
        context::v3_excerpt_cap_from(Some("+4000"), 0),
        context::V3_EXCERPT_CAPS[0],
        "AUGMEM-W21-01: '+4000' must fall back to default cap"
    );
    assert_eq!(context::v3_lookup_k_from(Some("12")), 12);
}

#[test]
fn hw21_02_rm3_stage_budget_rejects_plus_prefix() {
    let got = rm3_ctx::stage_budget(Some("+500"));
    assert_eq!(
        got,
        Duration::from_millis(rm3_ctx::DEFAULT_STAGE_MS),
        "AUGMEM-W21-02: '+500' must fall back to DEFAULT_STAGE_MS, got {got:?}"
    );
    assert_eq!(
        rm3_ctx::stage_budget(Some("500")),
        Duration::from_millis(500)
    );
}

#[test]
fn hw21_03_feedback_status_rejects_plus_id() {
    let dir = scratch("fb-plus");
    let st = Store::open_native(&dir.join("store")).unwrap();
    let shared = Arc::new(Mutex::new(st));
    let (code, body) = recall_feedback::status(&shared, "/feedback/status?id=+1");
    drop(shared);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(code, 200);
    assert!(
        body.get("id").is_none(),
        "AUGMEM-W21-03: /feedback/status?id=+1 must ignore '+1', got: {body}"
    );
}

#[test]
fn hw21_prop_fuzz_context_v3_knobs() {
    let mut rng = XorShift64(0x5EED_CAFE_0021_0001);
    let mut checks = 0usize;
    for i in 0..4000 {
        let s = if i % 3 == 0 {
            format!("+{}", 1 + rng.next_usize(100))
        } else {
            rand_unicode(&mut rng, 16)
        };
        let k = context::v3_lookup_k_from(Some(&s));
        assert!((1..=context::V3_K_MAX).contains(&k));
        let cap = context::v3_excerpt_cap_from(Some(&s), i % 16);
        assert!(cap >= 200);
        checks += 1;
    }
    println!("AUGMEM_HW21_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw21_prop_fuzz_rm3_stage_budget() {
    let mut rng = XorShift64(0x5EED_CAFE_0021_0002);
    let mut checks = 0usize;
    for i in 0..4000 {
        let s = if i % 3 == 0 {
            format!("+{}", rng.next_usize(5000))
        } else {
            rand_unicode(&mut rng, 16)
        };
        let d = rm3_ctx::stage_budget(Some(&s));
        assert!(d >= Duration::from_millis(1) && d <= Duration::from_millis(rm3_ctx::MAX_STAGE_MS));
        checks += 1;
    }
    println!("AUGMEM_HW21_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw21_prop_fuzz_fresh_soft_ms() {
    let mut rng = XorShift64(0x5EED_CAFE_0021_0003);
    let mut checks = 0usize;
    for i in 0..3500 {
        let frac = match i % 7 {
            0 => f64::NAN,
            1 => f64::INFINITY,
            2 => -0.5,
            3 => 1.5,
            _ => (rng.next_usize(99) as f64) / 100.0,
        };
        let rem = if i % 11 == 0 {
            u64::MAX
        } else {
            rng.next_u64() % 120_000
        };
        let res = if i % 13 == 0 {
            u64::MAX
        } else {
            rng.next_u64() % 120_000
        };
        if let Some(ms) = fresh::soft_ms_from(frac, rem, res) {
            assert!((200..=60_000).contains(&ms));
        }
        checks += 1;
    }
    println!("AUGMEM_HW21_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw21_prop_fuzz_recall_feedback_status() {
    let dir = scratch("fb-fuzz");
    let st = Store::open_native(&dir.join("store")).unwrap();
    let shared = Arc::new(Mutex::new(st));
    let mut rng = XorShift64(0x5EED_CAFE_0021_0004);
    let mut checks = 0usize;
    for i in 0..3500 {
        let q = if i % 3 == 0 {
            format!("/feedback/status?id=+{}", rng.next_usize(50))
        } else {
            format!("/feedback/status?{}", rand_unicode(&mut rng, 18))
        };
        let (code, body) = recall_feedback::status(&shared, &q);
        assert_eq!(code, 200);
        if q.contains("id=+") {
            assert!(body.get("id").is_none());
        }
        checks += 1;
    }
    drop(shared);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW21_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}
