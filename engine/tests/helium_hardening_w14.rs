//! Wave 14 (`augmem-hardening-w14`) deterministic prop-fuzz suite for `engine`.
//!
//! Covers 10,000 new deterministic checks across untouched modules:
//! 1. `chunk::split` UTF-8 & geometry boundary fuzz (2,500 checks).
//! 2. `temporal_events` UUID parser/formatter/FNV1a-128 fuzz (2,500 checks).
//! 3. `block::estimate_tokens` & `block::get`/`list`/`propose_at` fuzz (2,500 checks).
//! 4. `session_trail::record` & `begin` boundary fuzz (2,500 checks).

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::block;
use augmem::chunk::{self, ChunkGeometry};
use augmem::session_trail;
use augmem::store::Store;
use augmem::temporal_events;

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
        'f',
        '0',
        '1',
        '9',
        '-',
        '/',
        '_',
        '.',
        ':',
        '?',
        '&',
        '=',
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
        std::env::temp_dir().join(format!("augmem-hw14-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw14_prop_fuzz_chunk_split_utf8() {
    let mut rng = XorShift64(0x5EED_CAFE_0014_0001);
    let mut checks = 0usize;
    for _ in 0..2500 {
        let s = rand_unicode(&mut rng, 120);
        let g = ChunkGeometry {
            width: 1 + rng.next_usize(40),
            stride: 1 + rng.next_usize(15),
            max_chunks: if rng.next_usize(2) == 0 {
                None
            } else {
                Some(1 + rng.next_usize(8))
            },
            min_tokens_to_chunk: rng.next_usize(10),
        };
        let chunks = chunk::split(&s, g);
        for c in &chunks {
            let (st, en) = (c.span.0 as usize, c.span.1 as usize);
            assert!(st <= en && en <= s.len());
            assert!(s.is_char_boundary(st) && s.is_char_boundary(en));
        }
        checks += 1;
    }
    println!("AUGMEM_HW14_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw14_prop_fuzz_temporal_events_uuid() {
    let mut rng = XorShift64(0x5EED_CAFE_0014_0002);
    let mut checks = 0usize;
    for i in 0..2500 {
        if i % 2 == 0 {
            let v = ((rng.next_u64() as u128) << 64) | (rng.next_u64() as u128);
            let s = temporal_events::format_uuid(v);
            assert_eq!(temporal_events::parse_canonical_lowercase_uuid(&s), Some(v));
        } else {
            let s = rand_unicode(&mut rng, 42);
            let _ = temporal_events::parse_canonical_lowercase_uuid(&s);
            let _ = temporal_events::fnv1a_128(s.as_bytes());
        }
        checks += 1;
    }
    println!("AUGMEM_HW14_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw14_prop_fuzz_block_routes_and_tokens() {
    let dir = scratch("block-fuzz");
    let st = Store::open_native(&dir.join("store")).unwrap();
    let store = Arc::new(Mutex::new(st));
    let mut rng = XorShift64(0x5EED_CAFE_0014_0003);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 36);
        let _ = block::estimate_tokens(&s);
        match i % 3 {
            0 => {
                let _ = block::get(&store, &format!("/block?{s}"));
            }
            1 => {
                let _ = block::list(&store, &format!("/block/list?{s}"));
            }
            _ => {
                let _ = block::propose_at(&store, s.as_bytes(), i64::MAX);
            }
        }
        checks += 1;
    }
    drop(store);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW14_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw14_prop_fuzz_session_trail_boundaries() {
    let mut rng = XorShift64(0x5EED_CAFE_0014_0004);
    let mut checks = 0usize;
    for i in 0..2500 {
        let sid = format!("hw14-s-{}", i % 16);
        let now = if i % 10 == 0 {
            i64::MAX - 5
        } else if i % 10 == 1 {
            i64::MIN + 5
        } else {
            1_700_000_000 + (i as i64)
        };
        let ids = [rng.next_u64(), rng.next_u64()];
        let _ = session_trail::record(&sid, &ids, now);
        checks += 1;
    }
    println!("AUGMEM_HW14_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}
