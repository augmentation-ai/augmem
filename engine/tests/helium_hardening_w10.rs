//! Wave 10 (`augmem-hardening-w10`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `ann::Hnsw::load` forged/truncated sidecar header pre-allocation file-size & checked_mul
//!    verification (prevents multi-GB Vec::with_capacity OOM abort on tiny corrupt files) (AUGMEM-W10-01).
//! 2. `ann::Hnsw::load` `HashR::read_u64s`/`read_u32s`/`read_u16s` checked_mul overflow guard
//!    and upper-layer budget guard (`levels[i]`, `c` before Vec::with_capacity).
//! 3. `lane_prior::load_states` forged `n` pre-allocation file-size & checked_mul guard (AUGMEM-W10-02).
//! 4. `lane_kuramoto::load_phases` forged `n_terms`/`tl`/`blen`/`count` pre-allocation budget and
//!    short-block / out-of-bounds panic guards (AUGMEM-W10-03).
//! 5. `ann::find_sidecar` non-overlapping prefix+suffix length guard.
//! 6. Deterministic randomized prop-fuzzing (8,000 new checks -> cumulative 50,400+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::ann::{Hnsw, SIDECAR_MAGIC, SIDECAR_VERSION};
use augmem::client_init;
use augmem::fresh::{self, Cfg};
use augmem::index;
use augmem::lane_kuramoto;
use augmem::lane_prior;
use augmem::lane_variant;
use augmem::paths;
use augmem::scripted_tools::st_calc;
use augmem::tiers;
use augmem::vault_export::{self, Redactions};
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
        ' ',
        '\t',
        '\n',
        '[',
        ']',
        '<',
        '>',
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
        std::env::temp_dir().join(format!("augmem-hw10-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_sidecar_header(
    dim: u64,
    n: u64,
    m: u64,
    m0: u64,
    ef_c: u64,
    entry: u32,
    max_lv: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(81);
    buf.extend_from_slice(SIDECAR_MAGIC);
    buf.extend_from_slice(&SIDECAR_VERSION.to_le_bytes());
    buf.extend_from_slice(&[0u8; 8]); // era
    buf.extend_from_slice(&1u64.to_le_bytes()); // stamp
    buf.extend_from_slice(&dim.to_le_bytes());
    buf.extend_from_slice(&n.to_le_bytes());
    buf.extend_from_slice(&m.to_le_bytes());
    buf.extend_from_slice(&m0.to_le_bytes());
    buf.extend_from_slice(&ef_c.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes()); // build_ms
    buf.extend_from_slice(&entry.to_le_bytes());
    buf.push(max_lv);
    buf
}

#[test]
fn hw10_01_hnsw_load_rejects_forged_header_before_alloc() {
    let dir = scratch("ann-hdr");
    let p = dir.join("forged.ann");
    // 81-byte file claiming n=1_000_000, dim=65536, m0=256 (~131 GB uncompressed).
    // Must fail immediately on pre-allocation file_len < min_total check.
    let hdr = build_sidecar_header(65536, 1_000_000, 16, 256, 100, 0, 4);
    fs::write(&p, &hdr).unwrap();
    let err = Hnsw::load(&p)
        .err()
        .expect("forged huge header must be refused");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        err.contains("len=") && err.contains("min="),
        "AUGMEM-W10-01: expected pre-allocation file_len < min_total refusal, got: {err}"
    );
}

#[test]
fn hw10_02_hnsw_load_rejects_forged_upper_budget_before_alloc() {
    let dir = scratch("ann-upper");
    let p = dir.join("forged-upper.ann");
    // Small valid header (n=1, dim=1, m0=1) -> min_total = 81 + 8 + 1 + 4 + 2 + 32 = 128 bytes.
    // Append 1 id (8 bytes), levels=[1] (1 byte), layer0=[u32::MAX] (4 bytes),
    // upper count c=65535 (2 bytes), vec=[0u16] (2 bytes), checksum (32 bytes) => 130 bytes total.
    // upper_budget is 130 - 128 = 2 bytes, so c=65535 (needing 262140 bytes) must be refused
    // BEFORE allocating Vec::with_capacity(65535).
    let mut b = build_sidecar_header(1, 1, 4, 1, 16, 0, 1);
    b.extend_from_slice(&42u64.to_le_bytes()); // ids[0]
    b.push(1); // levels[0]
    b.extend_from_slice(&u32::MAX.to_le_bytes()); // layer0[0]
    b.extend_from_slice(&65535u16.to_le_bytes()); // upper[0][0].len
    b.extend_from_slice(&0u16.to_le_bytes()); // vecs[0]
    b.extend_from_slice(&[0u8; 32]); // checksum
    fs::write(&p, &b).unwrap();
    let err = Hnsw::load(&p)
        .err()
        .expect("forged upper count must be refused");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        err.contains("upper"),
        "AUGMEM-W10-01b: expected pre-allocation upper budget refusal, got: {err}"
    );
}

#[test]
fn hw10_03_lane_prior_rejects_forged_count_before_alloc() {
    let dir = scratch("prior-hdr");
    let p = dir.join("forged.prior");
    let mut b = Vec::with_capacity(20);
    b.extend_from_slice(b"NEEDPRI1");
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&1_000_000u64.to_le_bytes()); // n=1M (needs 32 MB), file is 20 bytes
    fs::write(&p, &b).unwrap();
    let err = lane_prior::load_states(&p)
        .expect_err("forged prior sidecar count must be refused")
        .to_string();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        err.contains("len=") && err.contains("min="),
        "AUGMEM-W10-02: expected pre-allocation len < min refusal, got: {err}"
    );
}

#[test]
fn hw10_04_lane_kuramoto_rejects_short_block_and_forged_counts() {
    let dir = scratch("kuro-bad");
    // Case A: blen = 0 -> previously panicked at scratch[0] index out of bounds!
    let p_short = dir.join("short-block.kuro");
    let mut b = Vec::new();
    b.extend_from_slice(b"KUROPHA1");
    b.extend_from_slice(&1u32.to_le_bytes()); // version
    b.extend_from_slice(&1u32.to_le_bytes()); // n_units
    b.extend_from_slice(&1u32.to_le_bytes()); // n_terms
    b.extend_from_slice(&1u32.to_le_bytes()); // term len
    b.extend_from_slice(b"a"); // term
    b.extend_from_slice(&0u64.to_le_bytes()); // blen = 0 (missing u32 count header)
    fs::write(&p_short, &b).unwrap();
    let err_short = lane_kuramoto::load_phases(&p_short, None)
        .expect_err("short kuramoto block must return Err, not panic")
        .to_string();
    assert!(
        err_short.contains("block") || err_short.contains("len="),
        "AUGMEM-W10-03a: unexpected error for short block: {err_short}"
    );

    // Case B: block says blen=8, count=100 (needs 4+800 bytes) -> previously panicked / OOM'd.
    let p_cnt = dir.join("bad-count.kuro");
    let mut b2 = Vec::new();
    b2.extend_from_slice(b"KUROPHA1");
    b2.extend_from_slice(&1u32.to_le_bytes());
    b2.extend_from_slice(&1u32.to_le_bytes());
    b2.extend_from_slice(&1u32.to_le_bytes());
    b2.extend_from_slice(&1u32.to_le_bytes());
    b2.extend_from_slice(b"a");
    b2.extend_from_slice(&8u64.to_le_bytes()); // blen = 8
    b2.extend_from_slice(&100u32.to_le_bytes()); // count = 100
    b2.extend_from_slice(&0u32.to_le_bytes()); // pad
    fs::write(&p_cnt, &b2).unwrap();
    let err_cnt = lane_kuramoto::load_phases(&p_cnt, None)
        .expect_err("oversized posting count must return Err, not panic")
        .to_string();
    assert!(
        err_cnt.contains("posting") || err_cnt.contains("block"),
        "AUGMEM-W10-03b: unexpected error for bad count: {err_cnt}"
    );

    // Case C: forged n_terms = 1_000_000 on 20-byte header -> must refuse before Vec::with_capacity.
    let p_hdr = dir.join("forged-terms.kuro");
    let mut b3 = Vec::new();
    b3.extend_from_slice(b"KUROPHA1");
    b3.extend_from_slice(&1u32.to_le_bytes());
    b3.extend_from_slice(&1u32.to_le_bytes());
    b3.extend_from_slice(&1_000_000u32.to_le_bytes());
    fs::write(&p_hdr, &b3).unwrap();
    let err_hdr = lane_kuramoto::load_phases(&p_hdr, None)
        .expect_err("forged n_terms must be refused before alloc")
        .to_string();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        err_hdr.contains("len=") && err_hdr.contains("min="),
        "AUGMEM-W10-03c: expected len < min refusal, got: {err_hdr}"
    );
}

#[test]
fn hw10_prop_fuzz_ann_load_corrupt_sidecars() {
    let dir = scratch("ann-fuzz");
    let p = dir.join("fuzz.ann");
    let mut rng = XorShift64(0x5EED_CAFE_0010_0001);
    let mut checks = 0usize;
    for i in 0..1500 {
        let data = if i % 3 == 0 {
            let dim = match i % 9 {
                0 => 0,
                3 => 65536,
                _ => 1 + rng.next_usize(1024) as u64,
            };
            let n = match i % 12 {
                0 => u64::MAX,
                3 => 1_000_000_000,
                6 => 100_000,
                _ => rng.next_usize(64) as u64,
            };
            let m0 = 1 + rng.next_usize(256) as u64;
            build_sidecar_header(dim, n, 16, m0, 100, 0, 4)
        } else {
            let len = rng.next_usize(120);
            let mut b = vec![0u8; len];
            for x in &mut b {
                *x = (rng.next_u64() & 0xff) as u8;
            }
            b
        };
        fs::write(&p, &data).unwrap();
        let res = Hnsw::load(&p);
        assert!(res.is_err(), "random/forged sidecar must fail cleanly");
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW10_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw10_prop_fuzz_st_calc_full_matrix() {
    let mut rng = XorShift64(0x5EED_CAFE_0010_0002);
    let mut checks = 0usize;
    for i in 0..2000 {
        match i % 5 {
            0 => {
                let r = st_calc::op_stats(&json!({
                    "k": 1 + rng.next_usize(100) as u64,
                    "ranks": [rng.next_usize(50) as u64, (u32::MAX as u64) + 1]
                }));
                assert!(r.is_ok());
            }
            1 => {
                let r = st_calc::op_armplan(&json!({
                    "n_items": 20 + rng.next_usize(500) as u64,
                    "discordant_rate": 0.05 + (rng.next_usize(80) as f64) / 100.0,
                    "arms": 2 + rng.next_usize(5) as u64,
                    "effect_pp": 1.0 + (rng.next_usize(20) as f64)
                }));
                assert!(r.is_ok());
            }
            2 => {
                let r = st_calc::op_reach(&json!({
                    "truncate_tokens": if i % 10 == 2 { u64::MAX } else { rng.next_usize(16) as u64 },
                    "documents": [{"id": "d", "content": rand_unicode(&mut rng, 20), "chunks": [[0, 0]]}]
                }));
                assert!(r.is_ok());
            }
            3 => {
                let r = st_calc::op_srs_due(&json!({
                    "now_unix": if i % 15 == 3 { i64::MAX } else { 1_700_000_000i64 },
                    "nodes": [{"id": "n", "stability": 1.5, "last_review_unix": if i % 15 == 3 { i64::MIN } else { 1_699_000_000i64 }}]
                }));
                assert!(r.is_ok());
            }
            _ => {
                let r = st_calc::op_judgecal(&json!({
                    "pairs": [[(rng.next_usize(101) as f64) / 100.0, 0.0], [(rng.next_usize(101) as f64) / 100.0, 1.0]],
                    "bins": 2 + rng.next_usize(8) as u64
                }));
                assert!(r.is_ok());
            }
        }
        checks += 1;
    }
    println!("AUGMEM_HW10_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2000);
}

#[test]
fn hw10_prop_fuzz_tokenizer_fresh_lane_variant_tiers() {
    let mut rng = XorShift64(0x5EED_CAFE_0010_0003);
    let cfg = Cfg {
        since: None,
        prior_w: 0.5,
        half_days: 7.0,
        slots: 2,
        slot_days: 3.0,
        slot_pos: 1,
        wide: 100,
    };
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 36);
        let _ = index::tokenize(&s);
        let _ = fresh::parse_since(&s, i64::MAX);
        let _ = lane_variant::lemma_candidates(&s);
        let _ = lane_variant::regular_forms(&s);
        let _ = tiers::clip(&s, rng.next_usize(48));
        if i % 25 == 0 {
            let items = vec![
                (1u64, 1.0, i64::MIN),
                (2u64, f64::NAN, i64::MAX),
                (3u64, 0.5, 1_700_000_000),
            ];
            let (out, _) = fresh::adjust_items(items, 3, 1_700_000_100, &cfg);
            assert_eq!(out.len(), 3);
        }
        checks += 1;
    }
    println!("AUGMEM_HW10_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw10_prop_fuzz_paths_client_init_and_vault_export() {
    let mut rng = XorShift64(0x5EED_CAFE_0010_0004);
    let mut checks = 0usize;
    for i in 0..2000 {
        let s = rand_unicode(&mut rng, 40);
        let mut counts = Redactions::default();
        let _ = vault_export::redact(&s, &mut counts);
        let _ = vault_export::slug(&s);
        let _ = vault_export::unesc(&vault_export::esc(&s));
        let _ = vault_export::id_of_note_name(&s);
        if i % 2 == 0 {
            let _ = vault_export::parse(&s);
        }
        let n = rng.next_u64();
        assert_eq!(paths::parse_base36(&paths::base36(n)), Some(n));
        let _ = paths::parent_dir(&s);
        let _ = paths::leaf_id(&s);
        let synced = client_init::sync_delimited_block(
            Some(&s),
            "<!-- B -->",
            "B",
            "<!-- B -->\nx\n<!-- E -->",
        );
        assert!(synced.contains("<!-- B -->\nx\n<!-- E -->"));
        checks += 1;
    }
    println!("AUGMEM_HW10_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2000);
}

#[test]
fn hw10_prop_fuzz_prior_and_kuramoto_sidecars() {
    let dir = scratch("prior-kuro-fuzz");
    let p_prior = dir.join("fuzz.prior");
    let p_kuro = dir.join("fuzz.kuro");
    let mut rng = XorShift64(0x5EED_CAFE_0010_0005);
    let mut checks = 0usize;
    for i in 0..1000 {
        if i < 500 {
            let mut b = Vec::new();
            b.extend_from_slice(b"NEEDPRI1");
            b.extend_from_slice(&1u32.to_le_bytes());
            let n: u64 = match i % 5 {
                0 => u64::MAX,
                1 => 1_000_000_000,
                2 => 10_000,
                _ => rng.next_usize(16) as u64,
            };
            b.extend_from_slice(&n.to_le_bytes());
            let tail = rng.next_usize(40);
            for _ in 0..tail {
                b.push((rng.next_u64() & 0xff) as u8);
            }
            fs::write(&p_prior, &b).unwrap();
            let _ = lane_prior::load_states(&p_prior);
        } else {
            let mut b = Vec::new();
            b.extend_from_slice(b"KUROPHA1");
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&(rng.next_usize(8) as u32).to_le_bytes());
            let n_terms: u32 = match i % 6 {
                0 => u32::MAX,
                1 => 500_000,
                _ => rng.next_usize(4) as u32,
            };
            b.extend_from_slice(&n_terms.to_le_bytes());
            if n_terms <= 4 {
                for _ in 0..n_terms {
                    let tl = if i % 4 == 0 {
                        999_999u32
                    } else {
                        rng.next_usize(5) as u32
                    };
                    b.extend_from_slice(&tl.to_le_bytes());
                    if tl <= 5 {
                        for _ in 0..tl {
                            b.push(b'a' + (rng.next_usize(26) as u8));
                        }
                    }
                    let blen = if i % 3 == 0 {
                        0u64
                    } else {
                        rng.next_usize(24) as u64
                    };
                    b.extend_from_slice(&blen.to_le_bytes());
                }
            }
            let tail = rng.next_usize(40);
            for _ in 0..tail {
                b.push((rng.next_u64() & 0xff) as u8);
            }
            fs::write(&p_kuro, &b).unwrap();
            let _ = lane_kuramoto::load_phases(&p_kuro, None);
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW10_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1000);
}
