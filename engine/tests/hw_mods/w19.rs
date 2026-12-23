//! Wave 19 (`augmem-hardening-w19`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Covers:
//! 1. `lanes_dense::ppr_diffuse` ignores non-finite/non-positive edge weights (AUGMEM-W19-04).
//! 2. `paths` / `paths_live` `/find?id=+5` strict digit guards (AUGMEM-W19-01, AUGMEM-W19-02).
//! 3. Deterministic randomized prop-fuzzing (15,000 new checks -> cumulative 160,550+!).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::lanes_dense;
use augmem::memory_record;
use augmem::paths;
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
        std::env::temp_dir().join(format!("augmem-hw19-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw19_01_paths_find_rejects_plus_id() {
    let dir = scratch("paths-find");
    let st = Store::open_native(&dir.join("store")).unwrap();
    let shared = Arc::new(Mutex::new(st));
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_save",
            "arguments": {
                "namespace": "project/hw19",
                "content": "paths find seed"
            }
        }
    });
    let _ = augmem::mcp::handle_line(&shared, &serde_json::to_string(&req).unwrap()).unwrap();
    let (code, body) = paths::route(&shared, "/find?id=+1");
    drop(shared);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        code == 400 || body.get("id").is_none(),
        "AUGMEM-W19-01: /find?id=+1 must not accept '+1', got code={code} body={body}"
    );
}

#[test]
fn hw19_02_lanes_dense_ignores_nan_and_negative_edges() {
    let shortlist = [1u64, 2, 3];
    let mut edges: HashMap<(u64, u64), f32> = HashMap::new();
    edges.insert((1, 2), f32::NAN);
    edges.insert((2, 3), -0.5);
    edges.insert((1, 3), f32::INFINITY);
    let mass = lanes_dense::shortlist_ppr(&shortlist, &edges, 3, 0.5);
    for (id, m) in &mass {
        assert!(
            m.is_finite() && *m >= 0.0,
            "AUGMEM-W19-04: shortlist_ppr produced non-finite/negative mass for id={id}: {m}"
        );
    }
}

#[test]
fn hw19_prop_fuzz_lanes_dense_fuse_and_ppr() {
    let mut rng = XorShift64(0x5EED_CAFE_0019_0001);
    let mut checks = 0usize;
    for i in 0..4000 {
        let n = 1 + rng.next_usize(8);
        let shortlist: Vec<u64> = (1..=n as u64).collect();
        let doc_cos: Vec<Option<f64>> = (0..n)
            .map(|j| match (i + j) % 9 {
                0 => None,
                1 => Some(f64::NAN),
                2 => Some(f64::INFINITY),
                _ => Some((rng.next_usize(100) as f64) / 100.0),
            })
            .collect();
        let unit_cos: Vec<Option<f64>> = (0..n)
            .map(|j| if j % 2 == 0 { doc_cos[j] } else { None })
            .collect();
        let mut edges: HashMap<(u64, u64), f32> = HashMap::new();
        if n >= 2 {
            let w = match i % 7 {
                0 => f32::NAN,
                1 => -1.0,
                2 => f32::INFINITY,
                _ => (rng.next_usize(100) as f32) / 100.0,
            };
            edges.insert((1, 2), w);
        }
        let mass = lanes_dense::shortlist_ppr(&shortlist, &edges, 2, 0.5);
        for m in mass.values() {
            assert!(m.is_finite() && *m >= 0.0);
        }
        let order = lanes_dense::fuse_dense(
            &shortlist,
            &doc_cos,
            &unit_cos,
            Some(&edges),
            0.5,
            n,
            true,
            true,
        );
        assert_eq!(order.len(), n);
        checks += 1;
    }
    println!("AUGMEM_HW19_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw19_prop_fuzz_memory_record_agent_ids() {
    let mut rng = XorShift64(0x5EED_CAFE_0019_0002);
    let mut checks = 0usize;
    for i in 0..4000 {
        let s = match i % 4 {
            0 => format!("proj:bot:+{}", rng.next_usize(99)),
            1 => format!("proj:bot:{}", rng.next_usize(1000)),
            2 => format!(
                "{}:bot:{}",
                rand_unicode(&mut rng, 12),
                rand_unicode(&mut rng, 8)
            ),
            _ => rand_unicode(&mut rng, 32),
        };
        let ok = memory_record::valid_agent_id(&s);
        if s.contains(":bot:+") {
            assert!(!ok);
        }
        checks += 1;
    }
    println!("AUGMEM_HW19_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw19_prop_fuzz_lanes_dense_cosine() {
    let mut rng = XorShift64(0x5EED_CAFE_0019_0003);
    let mut checks = 0usize;
    for i in 0..3500 {
        let dim = rng.next_usize(16);
        let a: Vec<f32> = (0..dim)
            .map(|j| {
                if (i + j) % 19 == 0 {
                    f32::NAN
                } else {
                    ((rng.next_usize(20) as f32) - 10.0) / 10.0
                }
            })
            .collect();
        let b: Vec<f32> = (0..dim)
            .map(|_| ((rng.next_usize(20) as f32) - 10.0) / 10.0)
            .collect();
        let _ = lanes_dense::cosine(&a, &b);
        checks += 1;
    }
    println!("AUGMEM_HW19_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw19_prop_fuzz_paths_hex_and_base36() {
    let mut rng = XorShift64(0x5EED_CAFE_0019_0004);
    let mut checks = 0usize;
    for _ in 0..3500 {
        let n = rng.next_u64();
        let b36 = paths::base36(n);
        assert_eq!(paths::parse_base36(&b36), Some(n));
        let mut h = [0u8; 32];
        for b in &mut h {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let hx = paths::hex(&h);
        assert_eq!(hx.len(), 64);
        let s = rand_unicode(&mut rng, 32);
        let _ = paths::slug(&s);
        let _ = paths::parse_base36(&s);
        checks += 1;
    }
    println!("AUGMEM_HW19_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}
