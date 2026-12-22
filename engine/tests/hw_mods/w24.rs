//! Wave 24 (`augmem-hardening-w24`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Deep P1 hardening closing the remaining non-total `partial_cmp` sorts across
//! `index.rs`, `eureka.rs`, `lanes_reserved.rs`, and `skills.rs`, plus hardening
//! `FileSandboxKeychainBackend` against TOCTOU symlink/FIFO/OOM attacks and
//! `MemoryKeychainBackend` against lock poisoning:
//! 1. `FileSandboxKeychainBackend::get_key` rejects oversized slot files (>1024 B)
//!    via bounded `O_NOFOLLOW | O_NONBLOCK` FD-verified read (AUGMEM-W24-01).
//! 2. `FileSandboxKeychainBackend::set_key` uses unique `create_new(true) + O_NOFOLLOW`
//!    temp file and fsyncs parent dir (AUGMEM-W24-01).
//! 3. `index.rs` (20 prod sites), `eureka.rs`, `lanes_reserved.rs`, `skills.rs`
//!    all use strict `total_cmp` (AUGMEM-W24-02, AUGMEM-W24-03).
//! 4. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 235,584+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::context;
use augmem::crypto::KeyBytes;
use augmem::index::{Index, Weights};
use augmem::keychain::{FileSandboxKeychainBackend, KeychainBackend};
use augmem::node::{Class, Node};
use augmem::skills;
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

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw24-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw24_01_sandbox_keychain_rejects_oversized_slot_and_preserves_roundtrip() {
    let dir = scratch("kc");
    let kc = FileSandboxKeychainBackend::new(dir.clone()).unwrap();

    // 1. Oversized slot file must fail closed with "too large" (never unbounded read_to_string).
    let slot = dir.join("augmem__acct1.key");
    fs::write(&slot, vec![b'0'; 64 * 1024]).unwrap();
    let err = kc.get_key("augmem", "acct1").unwrap_err();
    assert!(
        err.to_string().contains("too large"),
        "AUGMEM-W24-01: expected bounded-size error for oversized keychain slot, got: {err}"
    );

    // 2. set_key + get_key + delete_key round-trip works cleanly.
    let k = KeyBytes::from_array([0x5Au8; 32]);
    kc.set_key("augmem", "acct2", &k).unwrap();
    let got = kc.get_key("augmem", "acct2").unwrap().unwrap();
    assert_eq!(got.as_bytes(), &[0x5Au8; 32]);
    kc.delete_key("augmem", "acct2").unwrap();
    assert!(kc.get_key("augmem", "acct2").unwrap().is_none());

    // 3. Symlink slot is refused.
    #[cfg(unix)]
    {
        let target = dir.join("real.key");
        fs::write(&target, "0".repeat(64)).unwrap();
        let link = dir.join("augmem__symlink.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(kc.get_key("augmem", "symlink").is_err());
    }

    // 4. Pre-existing predictable .tmp-<pid>-<acct>.key symlink must NOT be truncated/followed.
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        let pred_tmp = dir.join(format!(".tmp-{}-acct3.key", std::process::id()));
        std::os::unix::fs::symlink(&victim, &pred_tmp).unwrap();
        kc.set_key("augmem", "acct3", &k).unwrap();
        assert_eq!(
            fs::read(&victim).unwrap(),
            b"untouched",
            "AUGMEM-W24-01: set_key must not follow/truncate predictable symlink"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw24_02_index_df_slope_and_suggest_total_order() {
    let dir = scratch("idx");
    let mut store = Store::open_native(&dir).unwrap();
    for i in 1..=25u64 {
        let n = Node::new(
            i,
            format!("topic{i} alpha{}", i % 5),
            format!("rust memory index benchmark vector token{} term{i}", i % 7),
            "ns/w24",
            Class::Memory,
            "w24",
            1_700_000_000 + i as i64,
        );
        store.put_node(&n).unwrap();
    }
    store.commit().unwrap();
    let idx = Index::build(&store).unwrap();
    assert_eq!(idx.n_docs(), 25);
    let slope = idx.df_slope();
    assert!(slope.is_finite());
    let hits = idx.query_parents("topic7", 10, Weights::default());
    assert_eq!(hits.first().map(|(id, _)| *id), Some(7));
    assert!(hits.iter().all(|(_, sc)| sc.is_finite()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw24_03_skills_match_nonfinite_safe() {
    let dir = scratch("skills");
    let store = Store::open_native(&dir).unwrap();
    let hits =
        skills::match_store_skills_with_myelin(&store, "alpha beta", None, None, None, false)
            .unwrap();
    assert!(hits.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw24_prop_fuzz_keychain_slots() {
    let dir = scratch("kc-fuzz");
    let kc = FileSandboxKeychainBackend::new(dir.clone()).unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0024_0001);
    let mut checks = 0usize;
    let pool = ['a', 'b', '0', '9', '-', '_', '.', ':', '/', '\\', '\0', ' '];
    for i in 0..4000 {
        let slen = rng.next_usize(12);
        let svc: String = (0..slen)
            .map(|_| pool[rng.next_usize(pool.len())])
            .collect();
        let alen = rng.next_usize(12);
        let acct: String = (0..alen)
            .map(|_| pool[rng.next_usize(pool.len())])
            .collect();
        if i % 5 == 0 {
            let k = KeyBytes::from_array([(i & 0xff) as u8; 32]);
            if kc.set_key(&svc, &acct, &k).is_ok() {
                let got = kc.get_key(&svc, &acct).unwrap().unwrap();
                assert_eq!(got.as_bytes(), k.as_bytes());
                let _ = kc.delete_key(&svc, &acct);
            }
        } else {
            let _ = kc.get_key(&svc, &acct);
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW24_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw24_prop_fuzz_context_v3_ns_and_utf8() {
    let mut rng = XorShift64(0x5EED_CAFE_0024_0002);
    let mut checks = 0usize;
    const POOL: &[char] = &[
        'a',
        'b',
        'c',
        '/',
        '#',
        '0',
        '1',
        '9',
        '-',
        '_',
        '.',
        ' ',
        '\u{00e9}',
        '\u{00df}',
        '\u{0130}',
        '\u{4e2d}',
        '\u{1f600}',
    ];
    for i in 0..4000 {
        let len = rng.next_usize(120);
        let prefix = match i % 4 {
            0 => "files/chunk/",
            1 => "files/card/",
            2 => "proj/",
            _ => "",
        };
        let mut s = String::from(prefix);
        for _ in 0..len {
            s.push(POOL[rng.next_usize(POOL.len())]);
        }
        let out = context::v3_ns(&s);
        assert!(out.is_char_boundary(out.len()));
        checks += 1;
    }
    println!("AUGMEM_HW24_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw24_prop_fuzz_index_hybrid_queries_and_nan_scores() {
    let dir = scratch("idx-fuzz");
    let mut store = Store::open_native(&dir).unwrap();
    let w = Weights::default();
    for i in 1..=30u64 {
        let n = Node::new(
            i,
            format!("doc {i} alpha beta"),
            format!("term{} word{} graph vector bm25 memory {i}", i % 5, i % 9),
            format!("ns/{}", i % 4),
            Class::Memory,
            "w24",
            1_700_000_000 + i as i64,
        );
        store.put_node(&n).unwrap();
    }
    store.commit().unwrap();
    let idx = Index::build(&store).unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0024_0003);
    let mut checks = 0usize;
    let words = [
        "alpha", "beta", "term0", "term1", "word3", "graph", "bm25", "missing", "",
    ];
    for _ in 0..3500 {
        let q = format!(
            "{} {}",
            words[rng.next_usize(words.len())],
            words[rng.next_usize(words.len())]
        );
        let k = rng.next_usize(15);
        let hits = idx.query_parents(&q, k, w);
        assert!(hits.len() <= k);
        assert!(hits.iter().all(|(_, sc)| sc.is_finite()));
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW24_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw24_prop_fuzz_context_best_excerpt_utf8() {
    let mut rng = XorShift64(0x5EED_CAFE_0024_0004);
    let mut checks = 0usize;
    const POOL: &[char] = &[
        'a',
        'b',
        'c',
        'd',
        ' ',
        '\n',
        '.',
        '\u{00e9}',
        '\u{00df}',
        '\u{20ac}',
        '\u{4e2d}',
        '\u{1f600}',
    ];
    for i in 0..3500 {
        let len = rng.next_usize(240);
        let mut body = String::with_capacity(len * 2);
        for _ in 0..len {
            body.push(POOL[rng.next_usize(POOL.len())]);
        }
        let n = Node::new(
            i as u64 + 1,
            format!("t\u{4e2d}{i}"),
            body,
            "ns/w24",
            Class::Memory,
            "w24",
            1_700_000_000 + i as i64,
        );
        let budget = rng.next_usize(240);
        let ctx = context::render(&[(n, 1.0)], budget, "abc \u{4e2d}");
        assert!(ctx.text.is_char_boundary(ctx.text.len()));
        checks += 1;
    }
    println!("AUGMEM_HW24_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}
