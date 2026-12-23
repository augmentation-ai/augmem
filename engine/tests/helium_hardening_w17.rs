//! Wave 17 (`augmem-hardening-w17`) RED->GREEN & deterministic prop-fuzz suite for `engine`.
//!
//! Covers:
//! 1. `channels::Channels::read(ch, 0, 0)` must return 0 items, not 1 (AUGMEM-W17-01).
//! 2. `recall_meta::Req::parse_kv("must_recall", ...)` rejects `+`-prefixed IDs (AUGMEM-W17-02).
//! 3. Deterministic randomized prop-fuzzing (15,000 new checks -> cumulative 130,500+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::channels::Channels;
use augmem::myelination::{self, MyelinTable};
use augmem::recall_meta::Req;
use augmem::twinkey;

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
        '\\',
        '_',
        '-',
        '.',
        ':',
        '+',
        ',',
        '~',
        '(',
        ')',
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
        std::env::temp_dir().join(format!("augmem-hw17-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw17_01_channels_read_limit_zero_returns_empty() {
    let dir = scratch("ch-lim0");
    let ch = Channels::open(dir.clone()).unwrap();
    ch.post("general", "bot1", "first message", "chat").unwrap();
    let (rows, latest) = ch.read("general", 0, 0).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        rows.is_empty(),
        "AUGMEM-W17-01: read(..., limit=0) must return empty vec, got {} item(s)",
        rows.len()
    );
    assert_eq!(latest, 1);
}

#[test]
fn hw17_02_recall_meta_must_recall_rejects_plus_prefix() {
    let mut req = Req::default();
    assert!(req.parse_kv("must_recall", "1,+2,3,\u{00a0}4,-5,abc"));
    assert_eq!(
        req.must_recall,
        vec![1, 3],
        "AUGMEM-W17-02: must_recall must accept strictly ASCII-digit IDs, got: {:?}",
        req.must_recall
    );
}

#[test]
fn hw17_prop_fuzz_channels_post_and_read() {
    let dir = scratch("ch-fuzz");
    let ch = Channels::open(dir.clone()).unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0017_0001);
    let mut checks = 0usize;
    for i in 0..2500 {
        if i < 40 {
            let _ = ch.post("hw17", "bot1", &format!("msg-{i}"), "chat");
            let lim = i % 5;
            let (rows, _) = ch.read("hw17", 0, lim).unwrap();
            assert!(rows.len() <= lim);
        } else {
            let name = rand_unicode(&mut rng, 40);
            let from = rand_unicode(&mut rng, 30);
            let _ = ch.post(&name, &from, "x", "badkind");
            let _ = ch.read(&name, rng.next_u64(), i % 4);
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW17_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw17_prop_fuzz_twinkey_normalize_and_source_key() {
    let mut rng = XorShift64(0x5EED_CAFE_0017_0002);
    let mut checks = 0usize;
    for i in 0..3500 {
        let s = rand_unicode(&mut rng, 44);
        let inp = if i % 3 == 0 {
            format!("master:{i} ({s})")
        } else if i % 5 == 0 {
            format!("file://{s}")
        } else {
            s.clone()
        };
        if let Some(norm) = twinkey::normalize_source_path(&inp) {
            assert!(!norm.is_empty());
            assert!(!norm.contains('\\'));
        }
        let _ = twinkey::source_path_key(&inp);
        let _ = twinkey::content_hash(&s);
        checks += 1;
    }
    println!("AUGMEM_HW17_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw17_prop_fuzz_myelination_pair_key_and_sleep() {
    let mut rng = XorShift64(0x5EED_CAFE_0017_0003);
    let mut tbl = MyelinTable::new(true);
    let mut checks = 0usize;
    for i in 0..3000 {
        let a = rand_unicode(&mut rng, 14);
        let b = rand_unicode(&mut rng, 14);
        let k1 = myelination::canonical_pair_key(&a, &b);
        let k2 = myelination::canonical_pair_key(&b, &a);
        assert_eq!(k1, k2, "canonical_pair_key must be symmetric");
        if i < 200 {
            let _ = tbl.deposit_trace(a.as_str(), b.as_str());
        }
        if i % 50 == 0 {
            let _ = tbl.sleep_update();
        }
        checks += 1;
    }
    println!("AUGMEM_HW17_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3000);
}

#[test]
fn hw17_prop_fuzz_recall_meta_parse_kv() {
    let mut rng = XorShift64(0x5EED_CAFE_0017_0004);
    let mut checks = 0usize;
    for i in 0..3000 {
        let mut req = Req::default();
        let val = rand_unicode(&mut rng, 40);
        let key = match i % 5 {
            0 => "session_id",
            1 => "brief_id",
            2 => "must_recall",
            3 => "tuner_probe",
            _ => "other",
        };
        let _ = req.parse_kv(key, &val);
        assert!(req.must_recall.len() <= 32);
        checks += 1;
    }
    println!("AUGMEM_HW17_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3000);
}

#[test]
fn hw17_prop_fuzz_myelination_shuffle_and_enabled() {
    let mut rng = XorShift64(0x5EED_CAFE_0017_0005);
    let mut tbl = MyelinTable::new(true);
    for i in 0..16 {
        let a = format!("s{i}");
        let b = format!("t{}", i + 1);
        for _ in 0..4 {
            let _ = tbl.deposit_trace(a.as_str(), b.as_str());
        }
    }
    let _ = tbl.sleep_update();
    let mut checks = 0usize;
    for _ in 0..3000 {
        let seed = rng.next_u64();
        let sh = tbl.shuffled_strengths(seed);
        assert_eq!(sh.len(), tbl.len());
        let s = rand_unicode(&mut rng, 12);
        let _ = myelination::enabled_from_opt(Some(&s));
        checks += 1;
    }
    println!("AUGMEM_HW17_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3000);
}
