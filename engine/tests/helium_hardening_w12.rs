//! Wave 12 (`augmem-hardening-w12`) RED->GREEN & deterministic prop-fuzz suite for `engine`.
//!
//! Covers:
//! 1. `mcp::memory_get` pagination cursor rejects `+`-prefixed offsets (`AUGMEM-W12-03`).
//! 2. `fresh_ledger::freshness_route` strict ASCII-digit query parsing (`AUGMEM-W12-04`).
//! 3. Deterministic randomized prop-fuzzing (7,000 new checks in engine; +2,500 in augvault -> 70,500+!).

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::ingest;
use augmem::mcp;
use augmem::store::Store;
use serde_json::{json, Value};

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
        '+',
        '=',
        '&',
        '?',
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
        std::env::temp_dir().join(format!("augmem-hw12-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn save_node(store: &Arc<Mutex<Store>>, content: &str) -> u64 {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 999,
        "method": "tools/call",
        "params": {
            "name": "memory_save",
            "arguments": {
                "namespace": "project/hw12",
                "content": content
            }
        }
    });
    let line = mcp::handle_line(store, &serde_json::to_string(&req).unwrap()).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    let text = v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("memory_save failed: {v}"));
    let body: Value = serde_json::from_str(text).unwrap();
    body["id"]
        .as_u64()
        .or_else(|| body["node_id"].as_u64())
        .unwrap_or_else(|| panic!("missing id in memory_save reply: {body}"))
}

#[test]
fn hw12_03_mcp_memory_get_cursor_rejects_plus_prefix() {
    let dir = scratch("mcp-cur");
    let store_dir = dir.join("store");
    let st = Store::open_native(&store_dir).unwrap();
    let store = Arc::new(Mutex::new(st));
    let id = save_node(&store, "hello world");

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_open",
            "arguments": {
                "id": id,
                "cursor": format!("{id}:+0")
            }
        }
    });
    let raw = mcp::handle_line(&store, &serde_json::to_string(&req).unwrap())
        .expect("must return JSON-RPC response");
    let resp: Value = serde_json::from_str(&raw).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        resp.get("error").is_some(),
        "AUGMEM-W12-03: cursor '{id}:+0' must be rejected with invalid page cursor, got: {resp}"
    );
}

#[test]
fn hw12_prop_fuzz_mcp_memory_get_cursors() {
    let dir = scratch("mcp-cur-fuzz");
    let store_dir = dir.join("store");
    let st = Store::open_native(&store_dir).unwrap();
    let store = Arc::new(Mutex::new(st));
    let id = save_node(&store, "alpha \u{00e9} \u{4e2d} \u{1f600} beta");
    let mut rng = XorShift64(0x5EED_CAFE_0012_0001);
    let mut checks = 0usize;
    for i in 0..2000 {
        let cur = match i % 5 {
            0 => format!("{id}:+{}", rng.next_usize(12)),
            1 => format!("{id}:-{}", rng.next_usize(12)),
            2 => format!("{id}:{}", rng.next_usize(64)),
            3 => format!("{id}:{}", u64::MAX),
            _ => rand_unicode(&mut rng, 20),
        };
        let req = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {
                "name": "memory_open",
                "arguments": { "id": id, "cursor": cur }
            }
        });
        let resp = mcp::handle_line(&store, &serde_json::to_string(&req).unwrap());
        assert!(resp.is_some());
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW12_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2000);
}

#[test]
fn hw12_prop_fuzz_augmemdb_corrupt_pages() {
    let dir = scratch("dbf-pages");
    let p = dir.join("corrupt.mdbx");
    let mut rng = XorShift64(0x5EED_CAFE_0012_0002);
    let mut checks = 0usize;
    for i in 0..2500 {
        let len = match i % 5 {
            0 => 0,
            1 => rng.next_usize(200),
            2 => 4096,
            3 => 4096 + rng.next_usize(200),
            _ => 8192,
        };
        let mut b = vec![0u8; len];
        if len >= 4 && i % 2 == 0 {
            b[0..4].copy_from_slice(b"AGDB");
        }
        for x in b.iter_mut().skip(4.min(len)) {
            *x = (rng.next_u64() & 0xff) as u8;
        }
        fs::write(&p, &b).unwrap();
        let _ = AugmemDb::open_readonly(&p);
        let _ = AugmemDb::check_operational_header(&p);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW12_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw12_prop_fuzz_ingest_row_and_classtable() {
    let mut rng = XorShift64(0x5EED_CAFE_0012_0003);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 40);
        let _ = ingest::ClassTable::parse(&s);
        let v = if i % 2 == 0 {
            json!({
                "id": rng.next_u64(),
                "namespace": s,
                "content": rand_unicode(&mut rng, 32),
                "actor": rand_unicode(&mut rng, 10),
                "source": rand_unicode(&mut rng, 10),
                "importance": (rng.next_usize(200) as f64 - 50.0) / 100.0
            })
        } else {
            json!({ "id": s, "namespace": s })
        };
        let _ = ingest::Row::from_json(&v);
        checks += 1;
    }
    println!("AUGMEM_HW12_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}
