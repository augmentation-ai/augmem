//! Wave 22 (`augmem-hardening-w22`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Deep P1 hardening across HNSW/vector search, sidecar integrity, hypervector
//! capacity evaluation, and native storage/compaction crash recovery:
//! 1. `ann::Cand::cmp` total ordering under NaN/Inf queries (AUGMEM-W22-02).
//! 2. `ann::Hnsw::load` rejects corrupt `m=0`/`m>256`, `max_level>32`,
//!    `levels[i] > max_level`, and `n==0` non-zero entry/max_level (AUGMEM-W22-02).
//! 3. `ann::Hnsw::build` with `m=1` does not div-by-zero into level 15 (AUGMEM-W22-02).
//! 4. `hv::grade_capacity` handles empty codebook without panicking (AUGMEM-W22-03).
//! 5. `augmemdb` checked `page_idx`/`seq`/`page_id` bounds across put/decode/compact (AUGMEM-W22-04).
//! 6. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 205,565+!).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::ann::{self, Hnsw};
use augmem::augmemdb::AugmemDb;
use augmem::hv;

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
        std::env::temp_dir().join(format!("augmem-hw22-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn f32_to_f16(x: f32) -> u16 {
    let b = x.to_bits();
    let sign = (b >> 16) & 0x8000;
    let exp = ((b >> 23) & 0xff) as i32 - 127 + 15;
    let mant = b & 0x7f_ffff;
    if exp <= 0 {
        sign as u16
    } else if exp >= 31 {
        (sign | 0x7c00) as u16
    } else {
        (sign | ((exp as u32) << 10) | (mant >> 13)) as u16
    }
}

fn build_test_hnsw(n: usize, dim: usize, m: usize) -> Hnsw {
    let mut rng = XorShift64(0x2200_0000_0000_0042);
    let ids: Vec<u64> = (1..=n as u64).collect();
    let mut vecs = Vec::with_capacity(n * dim);
    for _ in 0..n {
        let mut row: Vec<f32> = (0..dim)
            .map(|_| ((rng.next_u64() >> 40) as f32) / ((1u64 << 24) as f32) * 2.0 - 1.0)
            .collect();
        let norm = row.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-6);
        for v in &mut row {
            *v /= norm;
            vecs.push(f32_to_f16(*v));
        }
    }
    let params = ann::Params {
        m,
        ef_c: 24,
        ef_search: 24,
        ef_max: 64,
        threads: 1,
    };
    let progress = AtomicU64::new(0);
    Hnsw::build(ids, vecs, dim, params, [0x22; 8], 1, &progress)
}

fn resign_sidecar(bytes: &mut [u8]) {
    let body_len = bytes.len() - 32;
    let digest = *blake3::hash(&bytes[..body_len]).as_bytes();
    bytes[body_len..].copy_from_slice(&digest);
}

#[test]
fn hw22_01_ann_search_nan_query_total_order_no_panic() {
    let h = build_test_hnsw(40, 8, 4);
    let mut q = vec![0.25f32; 8];
    q[0] = f32::NAN;
    let r = h.search(&q, 32);
    assert!(r.len() <= h.n);
    // Mixed NaN and finite positions must also never panic.
    let q2 = vec![
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        0.0,
        -0.0,
        1e-30,
        1e30,
        1.0,
    ];
    let r2 = h.search(&q2, 40);
    assert!(r2.len() <= h.n);
}

#[test]
fn hw22_02_ann_load_rejects_corrupt_m_and_max_level() {
    let dir = scratch("ann-corrupt");
    let h = build_test_hnsw(16, 8, 4);
    let path = h.save(&dir).unwrap();
    let orig = fs::read(&path).unwrap();

    // Sidecar header layout:
    // magic(8) ver(4) era(8) stamp(8) dim(8) n(8) m(8) m0(8) ef_c(8) build_ms(8) entry(4) max_level(1)
    let m_off = 8 + 4 + 8 + 8 + 8 + 8;
    let ml_off = 80;

    // 1. m = 0 must be rejected.
    let mut bad_m0 = orig.clone();
    bad_m0[m_off..m_off + 8].copy_from_slice(&0u64.to_le_bytes());
    resign_sidecar(&mut bad_m0);
    let p_m0 = dir.join("bad_m0.bin");
    fs::write(&p_m0, &bad_m0).unwrap();
    assert!(
        Hnsw::load(&p_m0).is_err(),
        "AUGMEM-W22-02: Hnsw::load must reject m=0"
    );

    // 2. max_level = 255 must be rejected.
    let mut bad_ml = orig.clone();
    bad_ml[ml_off] = 255;
    resign_sidecar(&mut bad_ml);
    let p_ml = dir.join("bad_ml.bin");
    fs::write(&p_ml, &bad_ml).unwrap();
    assert!(
        Hnsw::load(&p_ml).is_err(),
        "AUGMEM-W22-02: Hnsw::load must reject max_level=255"
    );

    // 3. m = 512 (> 256) must be rejected.
    let mut bad_m_hi = orig.clone();
    bad_m_hi[m_off..m_off + 8].copy_from_slice(&512u64.to_le_bytes());
    resign_sidecar(&mut bad_m_hi);
    let p_mhi = dir.join("bad_mhi.bin");
    fs::write(&p_mhi, &bad_m_hi).unwrap();
    assert!(
        Hnsw::load(&p_mhi).is_err(),
        "AUGMEM-W22-02: Hnsw::load must reject m=512"
    );

    // 4. n = 0 with non-zero entry must be rejected.
    let mut empty = vec![0u8; 81 + 32];
    empty[0..8].copy_from_slice(b"SUBANN01");
    empty[8..12].copy_from_slice(&1u32.to_le_bytes());
    // dim = 8, n = 0, m = 4, m0 = 8, ef_c = 16, build_ms = 0, entry = 5, max_level = 0
    empty[28..36].copy_from_slice(&8u64.to_le_bytes());
    empty[36..44].copy_from_slice(&0u64.to_le_bytes());
    empty[44..52].copy_from_slice(&4u64.to_le_bytes());
    empty[52..60].copy_from_slice(&8u64.to_le_bytes());
    empty[60..68].copy_from_slice(&16u64.to_le_bytes());
    empty[76..80].copy_from_slice(&5u32.to_le_bytes());
    resign_sidecar(&mut empty);
    let p_empty = dir.join("bad_empty.bin");
    fs::write(&p_empty, &empty).unwrap();
    assert!(
        Hnsw::load(&p_empty).is_err(),
        "AUGMEM-W22-02: Hnsw::load must reject n=0 with entry!=0"
    );

    // Sanity: original sidecar still loads cleanly.
    assert!(Hnsw::load(&path).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw22_03_hv_grade_capacity_empty_codebook_no_panic() {
    let rep = hv::grade_capacity(&[], 3, 2);
    assert_eq!(rep.codebook_size, 0);
    assert_eq!(rep.recovery, 0.0);
    assert!(rep.recovery.is_finite());
}

#[test]
fn hw22_04_ann_build_m1_does_not_pin_max_level() {
    let h = build_test_hnsw(8, 8, 1);
    let r = h.search(&[0.5f32; 8], 8);
    assert!(!r.is_empty());
    // With m<=1 guarded to level 0, upper-layer byte footprint must be minimal
    // (no level-15 explosion across every node).
    let dir = scratch("ann-m1");
    let p = h.save(&dir).unwrap();
    let loaded = Hnsw::load(&p).unwrap();
    assert_eq!(loaded.n, 8);
    let raw = fs::read(&p).unwrap();
    assert_eq!(raw[80], 0, "AUGMEM-W22-02: m=1 must not pin max_level=15");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw22_05_augmemdb_put_compact_reopen_roundtrip() {
    let dir = scratch("db-rt");
    let p = dir.join("store.mdbx");
    let c = dir.join("store.compact.mdbx");
    let mut db = AugmemDb::open(&p).unwrap();
    db.put("nodes", &1u64.to_be_bytes(), b"alpha").unwrap();
    db.put("nodes", &2u64.to_be_bytes(), b"beta").unwrap();
    db.commit().unwrap();
    db.put("nodes", &2u64.to_be_bytes(), b"beta-v2").unwrap();
    db.del("nodes", &1u64.to_be_bytes()).unwrap();
    db.commit().unwrap();
    let rep = db.compact(&c).unwrap();
    assert_eq!(rep.live_records, 1);
    drop(db);
    let db2 = AugmemDb::open_readonly(&p).unwrap();
    assert_eq!(db2.try_get("nodes", &1u64.to_be_bytes()).unwrap(), None);
    assert_eq!(
        db2.try_get("nodes", &2u64.to_be_bytes())
            .unwrap()
            .as_deref(),
        Some(&b"beta-v2"[..])
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw22_prop_fuzz_ann_search_adversarial() {
    let h = build_test_hnsw(48, 8, 4);
    let mut rng = XorShift64(0x5EED_CAFE_0022_0001);
    let mut checks = 0usize;
    let specials = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        0.0,
        -0.0,
        f32::MIN_POSITIVE,
        -f32::MIN_POSITIVE,
        1e-40,
        1e20,
        -1e20,
        1.0,
        -1.0,
    ];
    for _ in 0..4000 {
        let mut q = [0.0f32; 8];
        for slot in &mut q {
            if rng.next_usize(3) == 0 {
                *slot = specials[rng.next_usize(specials.len())];
            } else {
                *slot = ((rng.next_u64() >> 40) as f32) / ((1u64 << 24) as f32) * 2.0 - 1.0;
            }
        }
        let ef = rng.next_usize(64);
        let res = h.search(&q, ef);
        assert!(res.len() <= h.n);
        assert!(res.iter().all(|&i| (i as usize) < h.n));
        checks += 1;
    }
    println!("AUGMEM_HW22_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw22_prop_fuzz_ann_sidecar_mutations() {
    let dir = scratch("ann-fuzz");
    let h = build_test_hnsw(12, 8, 4);
    let path = h.save(&dir).unwrap();
    let orig = fs::read(&path).unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0022_0002);
    let mut checks = 0usize;
    let mut buf = Vec::with_capacity(orig.len());
    let mut_path = dir.join("mut.bin");
    for i in 0..3500 {
        buf.clear();
        if i % 10 == 0 {
            let cut = rng.next_usize(orig.len());
            buf.extend_from_slice(&orig[..cut]);
        } else {
            buf.extend_from_slice(&orig);
            let idx = rng.next_usize(buf.len() - 32);
            buf[idx] ^= (1 + rng.next_usize(255)) as u8;
            if i % 2 == 0 {
                resign_sidecar(&mut buf);
            }
        }
        fs::write(&mut_path, &buf).unwrap();
        if let Ok(loaded) = Hnsw::load(&mut_path) {
            // Any sidecar accepted by load MUST survive search safely.
            let _ = loaded.search(&[0.1f32; 8], 16);
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW22_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw22_prop_fuzz_hv_bundle_and_capacity() {
    let mut rng = XorShift64(0x5EED_CAFE_0022_0003);
    let mut checks = 0usize;
    let small_cb: Vec<hv::Hypervector> = (0..6)
        .map(|i| hv::Hypervector::random(i as u64 + 1, 64))
        .collect();
    for _ in 0..3500 {
        let mode = rng.next_usize(4);
        let n_b = rng.next_usize(5);
        let trials = rng.next_usize(3);
        let cb: &[hv::Hypervector] = match mode {
            0 => &[],
            1 => &small_cb[..1],
            2 => &small_cb[..3],
            _ => &small_cb[..],
        };
        let rep = hv::grade_capacity(cb, n_b, trials);
        assert!(rep.recovery.is_finite());
        assert!((0.0..=1.0).contains(&rep.recovery));
        checks += 1;
    }
    println!("AUGMEM_HW22_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw22_prop_fuzz_augmemdb_put_compact_recover() {
    let dir = scratch("db-fuzz");
    let p = dir.join("fuzz.mdbx");
    let c = dir.join("fuzz.compact.mdbx");
    let mut db = AugmemDb::open(&p).unwrap();
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut rng = XorShift64(0x5EED_CAFE_0022_0004);
    let mut checks = 0usize;
    for i in 0..4000 {
        let key = (rng.next_usize(64) as u64).to_be_bytes().to_vec();
        match rng.next_usize(10) {
            0..=5 => {
                let vlen = rng.next_usize(128);
                let val: Vec<u8> = (0..vlen).map(|_| rng.next_u64() as u8).collect();
                db.put("nodes", &key, &val).unwrap();
                model.insert(key, val);
            }
            6..=7 => {
                db.del("nodes", &key).unwrap();
                model.remove(&key);
            }
            8 => {
                db.commit().unwrap();
            }
            _ => {
                if i % 200 == 0 {
                    db.commit().unwrap();
                    let rep = db.compact(&c).unwrap();
                    assert_eq!(rep.live_records, model.len());
                } else {
                    let got = db.try_get("nodes", &key).unwrap();
                    assert_eq!(got.as_ref(), model.get(&key));
                }
            }
        }
        checks += 1;
    }
    db.commit().unwrap();
    drop(db);
    let ro = AugmemDb::open_readonly(&p).unwrap();
    assert_eq!(ro.len(), model.len());
    for (k, v) in &model {
        assert_eq!(ro.try_get("nodes", k).unwrap().as_ref(), Some(v));
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW22_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}
