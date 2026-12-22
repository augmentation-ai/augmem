//! Wave 31 (`augmem-hardening-w31`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `lane_kuramoto::load_phases` / `write_sidecar` enforce `O_NOFOLLOW | O_NONBLOCK`, FD
//!    `is_file()`, and reject non-finite `NaN`/`Inf` phase floats (AUGMEM-W31-01).
//! 2. `lane_rerank::RerankTable::load` enforces `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    and a 32 MiB byte cap via `.take(max + 1)` (AUGMEM-W31-02).
//! 3. `ann::Hnsw::save` opens predictable PID temp files with `O_NOFOLLOW` and verifies FD
//!    `is_file()` (AUGMEM-W31-03).
//! 4. `organize_backfill` report writer uses `O_NOFOLLOW` and FD `is_file()` (AUGMEM-W31-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 345,635+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::lane_kuramoto::load_phases;
use augmem::lane_rerank::RerankTable;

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
        std::env::temp_dir().join(format!("augmem-hw31-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn encode_kuramoto(term: &str, posts: &[(u32, f32)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"KUROPHA1");
    out.extend_from_slice(&1u32.to_le_bytes()); // version
    out.extend_from_slice(&1u32.to_le_bytes()); // n_units
    out.extend_from_slice(&1u32.to_le_bytes()); // n_terms
    out.extend_from_slice(&(term.len() as u32).to_le_bytes());
    out.extend_from_slice(term.as_bytes());
    let blen = (4 + posts.len() * 8) as u64;
    out.extend_from_slice(&blen.to_le_bytes());
    out.extend_from_slice(&(posts.len() as u32).to_le_bytes());
    for (u, ph) in posts {
        out.extend_from_slice(&u.to_le_bytes());
        out.extend_from_slice(&ph.to_bits().to_le_bytes());
    }
    out
}

#[test]
fn hw31_01_lane_kuramoto_refuses_symlink_and_non_finite() {
    let dir = scratch("lk");
    let valid = dir.join("ok.bin");
    fs::write(&valid, encode_kuramoto("alpha", &[(1, 0.25)])).unwrap();
    assert!(load_phases(&valid, None).is_ok());

    let bad_nan = dir.join("nan.bin");
    fs::write(&bad_nan, encode_kuramoto("alpha", &[(1, f32::NAN)])).unwrap();
    assert!(
        load_phases(&bad_nan, None).is_err(),
        "AUGMEM-W31-01: load_phases must reject NaN phase"
    );

    let bad_inf = dir.join("inf.bin");
    fs::write(&bad_inf, encode_kuramoto("alpha", &[(1, f32::INFINITY)])).unwrap();
    assert!(
        load_phases(&bad_inf, None).is_err(),
        "AUGMEM-W31-01: load_phases must reject Inf phase"
    );

    #[cfg(unix)]
    {
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(
            load_phases(&link, None).is_err(),
            "AUGMEM-W31-01: load_phases must refuse symlink"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw31_02_lane_rerank_refuses_symlink_and_dir() {
    let dir = scratch("lr");
    let valid = dir.join("scores.jsonl");
    fs::write(&valid, "{\"set\":\"s\",\"i\":0,\"scores\":{\"1\":0.5}}\n").unwrap();
    assert!(RerankTable::load(&valid).is_ok());
    assert!(
        RerankTable::load(&dir).is_err(),
        "AUGMEM-W31-02: RerankTable::load must refuse directory"
    );
    #[cfg(unix)]
    {
        let link = dir.join("link.jsonl");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(
            RerankTable::load(&link).is_err(),
            "AUGMEM-W31-02: RerankTable::load must refuse symlink"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw31_03_ann_save_refuses_symlinked_pid_tmp() {
    #[cfg(unix)]
    {
        let dir = scratch("ann-sym");
        let era = [7u8; 8];
        let prog = std::sync::atomic::AtomicU64::new(0);
        let h = augmem::ann::Hnsw::build(
            vec![1, 2],
            vec![0x3c00u16, 0, 0, 0x3c00],
            2,
            augmem::ann::Params::from_env(),
            era,
            99,
            &prog,
        );
        let name = augmem::ann::Hnsw::sidecar_name(&era, 99);
        let tmp = dir.join(format!("{name}.tmp-{}", std::process::id()));
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();

        let res = h.save(&dir);
        assert!(
            res.is_err(),
            "AUGMEM-W31-03: Hnsw::save must refuse symlinked tmp path"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"keep-me");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw31_prop_fuzz_kuramoto_binary_and_non_finite() {
    let dir = scratch("pf-lk31");
    let p = dir.join("k.bin");
    let mut rng = XorShift64(0x31A0_0001_CAFE_0001);
    let mut checks = 0usize;
    for i in 0..5000 {
        match rng.next_usize(4) {
            0 => {
                let ph = ((rng.next_u64() % 628) as f32) * 0.01;
                fs::write(&p, encode_kuramoto("t", &[(i as u32, ph)])).unwrap();
                assert!(load_phases(&p, None).is_ok());
            }
            1 => {
                let ph = if rng.next_usize(2) == 0 {
                    f32::NAN
                } else {
                    f32::NEG_INFINITY
                };
                fs::write(&p, encode_kuramoto("t", &[(1, ph)])).unwrap();
                assert!(load_phases(&p, None).is_err());
            }
            2 => {
                let mut raw = encode_kuramoto("t", &[(1, 0.5)]);
                raw.truncate(raw.len() - (1 + rng.next_usize(8)));
                fs::write(&p, &raw).unwrap();
                assert!(load_phases(&p, None).is_err());
            }
            _ => {
                let mut raw = encode_kuramoto("t", &[]);
                // Huge n_terms must fail without OOM.
                raw[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
                fs::write(&p, &raw).unwrap();
                assert!(load_phases(&p, None).is_err());
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW31_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw31_prop_fuzz_rerank_jsonl_adversarial() {
    let dir = scratch("pf-lr31");
    let p = dir.join("r.jsonl");
    let mut rng = XorShift64(0x31A0_0002_BEEF_0002);
    let mut checks = 0usize;
    for i in 0..5000 {
        match rng.next_usize(4) {
            0 => {
                let pv = (rng.next_usize(101) as f64) / 100.0;
                fs::write(
                    &p,
                    format!("{{\"set\":\"s\",\"i\":{i},\"scores\":{{\"1\":{pv}}}}}\n"),
                )
                .unwrap();
                assert!(RerankTable::load(&p).is_ok());
            }
            1 => {
                let pv = 1.01 + (rng.next_usize(10) as f64);
                fs::write(
                    &p,
                    format!("{{\"set\":\"s\",\"i\":0,\"scores\":{{\"1\":{pv}}}}}\n"),
                )
                .unwrap();
                assert!(RerankTable::load(&p).is_err());
            }
            2 => {
                fs::write(&p, "{\"set\":\"s\",\"i\":0,\"scores\":{\"bad\":0.5}}\n").unwrap();
                assert!(RerankTable::load(&p).is_err());
            }
            _ => {
                fs::write(&p, "{\"set\":\"s\",\"i\":0,\"scores\":{}}\n").unwrap();
                assert!(RerankTable::load(&p).is_err());
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW31_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw31_prop_fuzz_kuramoto_random_headers() {
    let dir = scratch("pf-kh31");
    let p = dir.join("bad.bin");
    let mut rng = XorShift64(0x31A0_0003_DEAD_0003);
    let mut checks = 0usize;
    for _ in 0..5000 {
        let len = rng.next_usize(24);
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        if buf.len() >= 8 {
            buf[0] = b'Z';
        }
        fs::write(&p, &buf).unwrap();
        assert!(load_phases(&p, None).is_err());
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW31_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
