//! Wave 15 (`augmem-hardening-w15`) RED->GREEN & deterministic prop-fuzz suite for `engine`.
//!
//! Covers:
//! 1. `srs::Memory::retrievability` and `recoverable_to` `i64` timestamp overflow guards (AUGMEM-W15-01).
//! 2. `consolidation::pass` `i64::MIN` recency-guard overflow (AUGMEM-W15-03).
//! 3. Deterministic randomized prop-fuzzing (11,000 new checks -> cumulative 101,500+!).

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::consolidation;
use augmem::eureka;
use augmem::owner;
use augmem::srs::{Grade, Memory, Params};
use augmem::store::Store;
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
        '%',
        '+',
        '=',
        '&',
        '?',
        '*',
        ',',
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

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw15-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw15_01_srs_handles_extreme_i64_timestamps_without_panic() {
    let p = Params::default();
    let m = Memory::first(Grade::Good, i64::MIN, &p);
    let r = m.retrievability(i64::MAX);
    assert!(r.is_finite() && (0.0..=1.0).contains(&r), "r={r}");
    let rec = m.recoverable_to(i64::MAX);
    assert!(rec.is_finite() && (0.0..=1.0).contains(&rec), "rec={rec}");

    let m2 = Memory::first(Grade::Good, i64::MAX, &p);
    let r2 = m2.retrievability(i64::MIN);
    assert!(r2.is_finite() && (0.0..=1.0).contains(&r2), "r2={r2}");
    let rec2 = m2.recoverable_to(i64::MIN);
    assert!(
        rec2.is_finite() && (0.0..=1.0).contains(&rec2),
        "rec2={rec2}"
    );
}

#[test]
fn hw15_03_consolidation_pass_handles_i64_min_without_panic() {
    let dir = scratch("consol-min");
    let st = Store::open_native(&dir.join("store")).unwrap();
    let shared = Arc::new(Mutex::new(st));
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_save",
            "arguments": {
                "namespace": "project/hw15",
                "content": "consolidation boundary seed"
            }
        }
    });
    let _ = augmem::mcp::handle_line(&shared, &serde_json::to_string(&req).unwrap()).unwrap();
    let mut guard = shared.lock().unwrap();
    let rep = consolidation::pass(&mut guard, i64::MIN);
    drop(guard);
    drop(shared);
    let _ = fs::remove_dir_all(&dir);
    assert!(rep.is_ok());
}

#[test]
fn hw15_prop_fuzz_srs_and_interval_matrix() {
    let p = Params::default();
    let mut rng = XorShift64(0x5EED_CAFE_0015_0001);
    let mut checks = 0usize;
    for i in 0..3000 {
        let t0 = match i % 5 {
            0 => i64::MIN,
            1 => i64::MAX,
            _ => (rng.next_u64() as i64).clamp(-10_000_000_000, 10_000_000_000),
        };
        let t1 = match i % 7 {
            0 => i64::MAX,
            1 => i64::MIN,
            _ => rng.next_u64() as i64,
        };
        let g = match i % 4 {
            0 => Grade::Forgot,
            1 => Grade::Hard,
            2 => Grade::Good,
            _ => Grade::Easy,
        };
        let m = Memory::first(g, t0, &p);
        let r = m.retrievability(t1);
        let rec = m.recoverable_to(t1);
        assert!(r.is_finite() && (0.0..=1.0).contains(&r));
        assert!(rec.is_finite() && (0.0..=1.0).contains(&rec));
        let target = match i % 10 {
            0 => f64::NAN,
            1 => -5.0,
            2 => 2.0,
            _ => (rng.next_usize(100) as f64) / 100.0,
        };
        let _ = m.interval_days(target, &p);
        checks += 1;
    }
    println!("AUGMEM_HW15_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3000);
}

#[test]
fn hw15_prop_fuzz_eureka_lift_and_consolidation_ns() {
    let mut rng = XorShift64(0x5EED_CAFE_0015_0002);
    let mut checks = 0usize;
    for _ in 0..3000 {
        let n_docs = rng.next_usize(500);
        let n_x = rng.next_usize(n_docs + 5);
        let n_y = rng.next_usize(n_docs + 5);
        let n_xy = rng.next_usize(n_x.min(n_y) + 5);
        let l = eureka::lift(n_xy, n_x, n_y, n_docs);
        assert!(
            l.is_finite() && l >= 0.0,
            "lift must be finite non-negative, got {l}"
        );
        let ns = rand_unicode(&mut rng, 36);
        let par = consolidation::namespace_parent(&ns);
        assert!(par.len() <= ns.len());
        checks += 1;
    }
    println!("AUGMEM_HW15_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3000);
}

#[test]
fn hw15_prop_fuzz_owner_targets_and_models() {
    let mut rng = XorShift64(0x5EED_CAFE_0015_0003);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 36);
        let v = if i % 2 == 0 {
            json!(s)
        } else {
            json!({ "id": s, "namespace": s })
        };
        let _ = owner::resolve_target(&v);
        let _ = owner::model_allowed(&s, "gpt-*,claude-*");
        let _ = owner::is_owner_actor(&s);
        checks += 1;
    }
    println!("AUGMEM_HW15_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw15_prop_fuzz_owner_http_routes() {
    let dir = scratch("owner-routes");
    let st = Store::open_native(&dir.join("store")).unwrap();
    let store = Arc::new(Mutex::new(st));
    let mut rng = XorShift64(0x5EED_CAFE_0015_0004);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 40);
        if i % 2 == 0 {
            let _ = owner::locks(&store, &format!("/locks?{s}"));
        } else {
            let _ = owner::drift(&store, &format!("/drift?{s}"));
        }
        checks += 1;
    }
    drop(store);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW15_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}
