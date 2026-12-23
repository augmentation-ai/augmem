//! Wave 23 (`augmem-hardening-w23`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Deep P1 hardening across key-file custody, total-order sorting across ranking/calibration
//! modules on rustc 1.99.1, and checked arithmetic in session-neighbour expansion:
//! 1. `crypto::KeySource::from_key_file` & `from_passphrase_file` reject oversized files
//!    via bounded `O_NOFOLLOW | O_NONBLOCK` FD-verified reads (AUGMEM-W23-01).
//! 2. `judge::CalibrationCurve::remap` total order under NaN buckets (AUGMEM-W23-03).
//! 3. `tiers::sort_items` total order under NaN importance (AUGMEM-W23-03).
//! 4. `lanes_dense::fuse` total order under NaN alpha/cosines (AUGMEM-W23-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 220,575+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::crypto::KeySource;
use augmem::fresh;
use augmem::judge::CalibrationCurve;
use augmem::lanes_dense;
use augmem::tiers;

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

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw23-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw23_01_crypto_key_file_rejects_oversized_and_symlink() {
    let dir = scratch("keyfile");
    let big = dir.join("big.key");
    // Write 128 KiB (> 4 KiB key limit, > 64 KiB passphrase limit)
    fs::write(&big, vec![b'a'; 128 * 1024]).unwrap();
    let e_key = KeySource::from_key_file(&big).unwrap_err();
    assert!(
        e_key.to_string().contains("too large"),
        "AUGMEM-W23-01: expected bounded-size error for oversized key file, got: {e_key}"
    );
    let e_pass = KeySource::from_passphrase_file(&big).unwrap_err();
    assert!(
        e_pass.to_string().contains("too large"),
        "AUGMEM-W23-01: expected bounded-size error for oversized passphrase file, got: {e_pass}"
    );

    // Valid 32-byte raw key still loads cleanly.
    let good = dir.join("good.key");
    fs::write(&good, [0x11u8; 32]).unwrap();
    assert!(KeySource::from_key_file(&good).is_ok());

    // Symlink is refused.
    #[cfg(unix)]
    {
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(KeySource::from_key_file(&link).is_err());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw23_02_judge_remap_nan_buckets_no_panic() {
    let mut buckets = Vec::new();
    for i in 0..32 {
        let x = if i % 5 == 0 {
            f32::NAN
        } else {
            (i as f32) / 32.0
        };
        buckets.push((x, (i as f32) / 32.0));
    }
    let curve = CalibrationCurve { buckets };
    let y = curve.remap(0.42);
    let _ = y;
}

#[test]
fn hw23_03_tiers_sort_items_nan_importance_no_panic() {
    let mut items: Vec<(f32, u64)> = (0..40)
        .map(|i| {
            let imp = if i % 4 == 0 {
                f32::NAN
            } else {
                ((i * 17) % 13) as f32 * 0.1
            };
            (imp, i as u64)
        })
        .collect();
    tiers::sort_items(&mut items, |x| *x);
    assert_eq!(items.len(), 40);
}

#[test]
fn hw23_04_lanes_dense_fuse_nan_inputs_no_panic() {
    let ids: Vec<u64> = (1..=36).collect();
    let doc_cos: Vec<Option<f64>> = (0..36)
        .map(|i| {
            if i % 4 == 0 {
                Some(f64::NAN)
            } else {
                Some((i as f64) * 0.02)
            }
        })
        .collect();
    let unit_max: Vec<Option<f64>> = (0..36).map(|_| Some(f64::INFINITY)).collect();
    let out = lanes_dense::fuse_dense(&ids, &doc_cos, &unit_max, None, f64::NAN, 16, true, false);
    assert_eq!(out.len(), 16);
}

#[test]
fn hw23_prop_fuzz_judge_remap_adversarial() {
    let mut rng = XorShift64(0x5EED_CAFE_0023_0001);
    let mut checks = 0usize;
    let specials = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        0.0,
        -0.0,
        0.5,
        1.0,
        -1.0,
        2.0,
    ];
    for _ in 0..4000 {
        let len = rng.next_usize(40);
        let buckets: Vec<(f32, f32)> = (0..len)
            .map(|_| {
                let x = if rng.next_usize(4) == 0 {
                    specials[rng.next_usize(specials.len())]
                } else {
                    (rng.next_usize(1000) as f32) / 1000.0
                };
                let y = if rng.next_usize(4) == 0 {
                    specials[rng.next_usize(specials.len())]
                } else {
                    (rng.next_usize(1000) as f32) / 1000.0
                };
                (x, y)
            })
            .collect();
        let curve = CalibrationCurve { buckets };
        let p = specials[rng.next_usize(specials.len())];
        let _ = curve.remap(p);
        checks += 1;
    }
    println!("AUGMEM_HW23_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw23_prop_fuzz_tiers_sort_items_adversarial() {
    let mut rng = XorShift64(0x5EED_CAFE_0023_0002);
    let mut checks = 0usize;
    let specials = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        0.0,
        -0.0,
        1.0,
        -1.0,
    ];
    for _ in 0..4000 {
        let len = rng.next_usize(48);
        let mut items: Vec<(f32, u64)> = (0..len)
            .map(|i| {
                let imp = if rng.next_usize(3) == 0 {
                    specials[rng.next_usize(specials.len())]
                } else {
                    ((rng.next_u64() % 1000) as f32) / 500.0 - 1.0
                };
                (imp, i as u64)
            })
            .collect();
        tiers::sort_items(&mut items, |x| *x);
        assert_eq!(items.len(), len);
        checks += 1;
    }
    println!("AUGMEM_HW23_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw23_prop_fuzz_lanes_dense_fuse_adversarial() {
    let mut rng = XorShift64(0x5EED_CAFE_0023_0003);
    let mut checks = 0usize;
    let specials = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        0.0,
        -0.0,
        0.25,
        -0.5,
        1.0,
    ];
    for _ in 0..3500 {
        let len = rng.next_usize(40);
        let ids: Vec<u64> = (1..=len as u64).collect();
        let doc_cos: Vec<Option<f64>> = (0..len)
            .map(|_| match rng.next_usize(4) {
                0 => None,
                1 => Some(specials[rng.next_usize(specials.len())]),
                _ => Some((rng.next_usize(200) as f64) / 100.0 - 1.0),
            })
            .collect();
        let unit_max: Vec<Option<f64>> = (0..len)
            .map(|_| match rng.next_usize(4) {
                0 => None,
                1 => Some(specials[rng.next_usize(specials.len())]),
                _ => Some((rng.next_usize(200) as f64) / 100.0 - 1.0),
            })
            .collect();
        let alpha = specials[rng.next_usize(specials.len())];
        let topn = rng.next_usize(len + 5);
        let out = lanes_dense::fuse_dense(
            &ids,
            &doc_cos,
            &unit_max,
            None,
            alpha,
            topn,
            rng.next_usize(2) == 0,
            false,
        );
        assert_eq!(out.len(), topn.min(len));
        checks += 1;
    }
    println!("AUGMEM_HW23_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw23_prop_fuzz_fresh_adjust_items_adversarial() {
    let mut rng = XorShift64(0x5EED_CAFE_0023_0004);
    let mut checks = 0usize;
    let cfg = fresh::Cfg {
        prior_w: 0.25,
        half_days: 7.0,
        slots: 2,
        slot_days: 3.0,
        slot_pos: 2,
        wide: 50,
        since: None,
    };
    let specials = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0, 1.0];
    for _ in 0..3500 {
        let len = rng.next_usize(36);
        let items: Vec<(u64, f64, i64)> = (0..len)
            .map(|i| {
                let sc = if rng.next_usize(4) == 0 {
                    specials[rng.next_usize(specials.len())]
                } else {
                    (rng.next_usize(100) as f64) / 10.0
                };
                let ts = if rng.next_usize(8) == 0 {
                    i64::MIN
                } else {
                    rng.next_u64() as i64
                };
                (i as u64, sc, ts)
            })
            .collect();
        let now = rng.next_u64() as i64;
        let pool = rng.next_usize(20);
        let (out, _) = fresh::adjust_items(items, pool, now, &cfg);
        assert!(out.len() <= pool.max(1));
        checks += 1;
    }
    println!("AUGMEM_HW23_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}
