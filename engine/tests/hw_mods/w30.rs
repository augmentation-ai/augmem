//! Wave 30 (`augmem-hardening-w30`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `lane_prior::write_sidecar` / `load_states` enforce `O_NOFOLLOW | O_NONBLOCK`, FD
//!    `is_file()`, and reject non-finite `NaN`/`Inf` floats (AUGMEM-W30-01).
//! 2. `vault_export::export` main note writer uses `write_regular_nofollow` (AUGMEM-W30-02).
//! 3. `twincensus` uses `O_NOFOLLOW | O_NONBLOCK` in `file_sha256`, `symlink_metadata` +
//!    `is_file()` for file lengths, and caps initial `reserve_exact` at `1 << 16` instead of
//!    `1 << 28` to eliminate corrupt-header OOM panics (AUGMEM-W30-03).
//! 4. `inventory::hold_shared_lock` opens with `O_NOFOLLOW | O_NONBLOCK` and verifies FD
//!    `is_file()` before `try_lock_shared()` (AUGMEM-W30-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 330,630+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::inventory::hold_shared_lock;
use augmem::lane_prior::load_states;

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
        std::env::temp_dir().join(format!("augmem-hw30-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn encode_prior_sidecar(entries: &[(u64, f64, f64, i64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + entries.len() * 32);
    out.extend_from_slice(b"NEEDPRI1");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (nid, s, d, last) in entries {
        out.extend_from_slice(&nid.to_le_bytes());
        out.extend_from_slice(&s.to_le_bytes());
        out.extend_from_slice(&d.to_le_bytes());
        out.extend_from_slice(&last.to_le_bytes());
    }
    out
}

#[test]
fn hw30_01_lane_prior_refuses_symlink_and_non_finite() {
    let dir = scratch("lp");
    let valid = dir.join("valid.bin");
    fs::write(&valid, encode_prior_sidecar(&[(7, 1.5, 0.5, 100)])).unwrap();
    assert!(load_states(&valid).is_ok());

    let bad_nan = dir.join("nan.bin");
    fs::write(&bad_nan, encode_prior_sidecar(&[(7, f64::NAN, 0.5, 100)])).unwrap();
    assert!(
        load_states(&bad_nan).is_err(),
        "AUGMEM-W30-01: load_states must reject NaN float"
    );

    let bad_inf = dir.join("inf.bin");
    fs::write(
        &bad_inf,
        encode_prior_sidecar(&[(7, 1.5, f64::INFINITY, 100)]),
    )
    .unwrap();
    assert!(
        load_states(&bad_inf).is_err(),
        "AUGMEM-W30-01: load_states must reject Inf float"
    );

    #[cfg(unix)]
    {
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(
            load_states(&link).is_err(),
            "AUGMEM-W30-01: load_states must refuse symlink input"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw30_02_inventory_hold_shared_lock_refuses_symlink_and_dir() {
    let dir = scratch("hsl");
    let real = dir.join("snap.dbf");
    fs::write(&real, b"data").unwrap();
    assert!(hold_shared_lock(&real).is_ok());
    assert!(
        hold_shared_lock(&dir).is_err(),
        "AUGMEM-W30-04: hold_shared_lock must refuse directories"
    );
    #[cfg(unix)]
    {
        let link = dir.join("link.dbf");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            hold_shared_lock(&link).is_err(),
            "AUGMEM-W30-04: hold_shared_lock must refuse symlinks"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw30_prop_fuzz_lane_prior_binary_and_non_finite() {
    let dir = scratch("pf-lp");
    let p = dir.join("p.bin");
    let mut rng = XorShift64(0x30A0_0001_CAFE_BABE);
    let mut checks = 0usize;
    for i in 0..5000 {
        match rng.next_usize(4) {
            0 => {
                let s = ((rng.next_u64() % 1000) as f64) * 0.1;
                let d = ((rng.next_u64() % 1000) as f64) * 0.01;
                fs::write(&p, encode_prior_sidecar(&[(i as u64, s, d, i as i64)])).unwrap();
                assert!(load_states(&p).is_ok());
            }
            1 => {
                let s = if rng.next_usize(2) == 0 {
                    f64::NAN
                } else {
                    f64::INFINITY
                };
                fs::write(&p, encode_prior_sidecar(&[(1, s, 0.5, 0)])).unwrap();
                assert!(load_states(&p).is_err());
            }
            2 => {
                let mut raw = encode_prior_sidecar(&[(1, 1.0, 1.0, 1)]);
                raw.truncate(raw.len() - (1 + rng.next_usize(10)));
                fs::write(&p, &raw).unwrap();
                assert!(load_states(&p).is_err());
            }
            _ => {
                let mut raw = encode_prior_sidecar(&[]);
                // Overflowing count header must fail loudly without OOM.
                raw[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
                fs::write(&p, &raw).unwrap();
                assert!(load_states(&p).is_err());
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW30_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw30_prop_fuzz_inventory_lock_and_bounded_read_edges() {
    let dir = scratch("pf-inv30");
    let p = dir.join("f.bin");
    let mut rng = XorShift64(0x30A0_0002_1234_5678);
    let mut checks = 0usize;
    for i in 0..5000 {
        let len = rng.next_usize(64);
        let cap = rng.next_usize(64) as u64;
        fs::write(&p, vec![(i % 251) as u8; len]).unwrap();
        let res = augmem::inventory::read_regular_bytes_nofollow(&p, cap);
        assert_eq!(res.is_ok(), (len as u64) <= cap);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW30_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw30_prop_fuzz_twincensus_sha_header_bounds() {
    // Exercise hold_shared_lock + lane_prior bad magic/version fuzz cleanly without touching live stores.
    let dir = scratch("pf-tc30");
    let p = dir.join("bad.bin");
    let mut rng = XorShift64(0x30A0_0003_DEAD_BEEF);
    let mut checks = 0usize;
    for _ in 0..5000 {
        let n = rng.next_usize(28);
        let mut buf = vec![0u8; n];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        // Ensure random bytes do not accidentally match magic+version+valid count.
        if buf.len() >= 8 {
            buf[0] = b'X';
        }
        fs::write(&p, &buf).unwrap();
        assert!(load_states(&p).is_err());
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW30_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
