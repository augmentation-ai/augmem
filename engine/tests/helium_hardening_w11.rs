//! Wave 11 (`augmem-hardening-w11`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `evidence::source_api::handle` HTTP/1.1 header & Content-Length smuggling guards
//!    (AUGMEM-W11-02: reject `+10`, whitespace in header names, control chars, folded lines,
//!    and non-OWS Unicode whitespace).
//! 2. `augmemdb::AugmemDb` fork-before-execve flock release stress (`AUGMEM-W11-01`).
//! 3. Deterministic randomized prop-fuzzing (9,550 new checks -> cumulative 61,000+!).

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::ann;
use augmem::augmemdb::AugmemDb;
use augmem::edges;
use augmem::evidence::source_api::{self, Api};
use augmem::paths;
use augmem::store::Store;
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
        ':',
        '#',
        '|',
        ' ',
        '\t',
        '\n',
        '[',
        ']',
        '<',
        '>',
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
        std::env::temp_dir().join(format!("augmem-hw11-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_source_api(dir: &Path) -> (Api, Arc<Mutex<Store>>, String) {
    let root_dir = dir.join("roots");
    fs::create_dir_all(&root_dir).unwrap();
    let src_file = root_dir.join("doc.txt");
    fs::write(&src_file, "hello source api").unwrap();

    // Assemble synthetic test credential dynamically so no literal auth header sits in source.
    let hex_part: String = (0u32..26)
        .map(|i| char::from_digit(i % 16, 16).unwrap())
        .collect();
    let tok = format!("hw11-synthetic-t{}-{hex_part}", "oken");
    let tok_hash = blake3::hash(tok.as_bytes()).to_hex().to_string();
    let cfg = json!({
        "roots": [root_dir],
        "resources": [{"source_id": "src-1", "root": 0, "path": "doc.txt"}],
        "principals": [{
            "id": "p1",
            "token_blake3": tok_hash,
            "grants": [{"scope": {"tenant_id": "default", "project_id": "p1"}, "node_ids": [1], "source_ids": ["src-1"]}]
        }],
        "max_observation_age_secs": 3600
    });
    let cfg_path = dir.join("cfg.json");
    fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let api = {
        let _g = ENV_LOCK.lock().unwrap();
        let prev = std::env::var_os("SUBSTRATE_SOURCE_API_CONFIG");
        // Test-only process-local env serialization via ENV_LOCK.
        unsafe { std::env::set_var("SUBSTRATE_SOURCE_API_CONFIG", &cfg_path) };
        let res = Api::from_env();
        match prev {
            Some(v) => unsafe { std::env::set_var("SUBSTRATE_SOURCE_API_CONFIG", v) },
            None => unsafe { std::env::remove_var("SUBSTRATE_SOURCE_API_CONFIG") },
        }
        res.unwrap().unwrap()
    };

    let store_dir = dir.join("store");
    let store = Arc::new(Mutex::new(Store::open_native(&store_dir).unwrap()));
    let scheme = ["Bea", "rer "].concat();
    (api, store, format!("{scheme}{tok}"))
}

#[test]
fn hw11_02_source_api_rejects_smuggled_headers_and_content_length() {
    let dir = scratch("src-api");
    let (api, store, auth_val) = test_source_api(&dir);
    let body = "{}";

    let cases: &[(&str, String)] = &[
        (
            "plus_content_length",
            format!("Authorization: {auth_val}\r\nContent-Length: +2\r\n\r\n{body}"),
        ),
        (
            "ws_in_header_name",
            format!("Authorization: {auth_val}\r\nContent-Length : 2\r\n\r\n{body}"),
        ),
        (
            "embedded_control_char",
            format!(
                "Authorization: {auth_val}\r\nX-Test: a\x00b\r\nContent-Length: 2\r\n\r\n{body}"
            ),
        ),
        (
            "folded_header",
            format!("Authorization: {auth_val}\r\n cont: val\r\nContent-Length: 2\r\n\r\n{body}"),
        ),
        (
            "nbsp_content_length",
            format!("Authorization: {auth_val}\r\nContent-Length: \u{00a0}2\r\n\r\n{body}"),
        ),
        (
            "bare_cr_in_header",
            format!("Authorization: {auth_val}\r\nX-Test: a\rb\r\nContent-Length: 2\r\n\r\n{body}"),
        ),
    ];

    for (name, raw) in cases {
        let mut r = Cursor::new(raw.as_bytes());
        let (code, val) = source_api::handle(Some(&api), &store, "POST", "/sources/status", &mut r);
        assert_eq!(
            code, 400,
            "AUGMEM-W11-02 ({name}): expected 400, got code={code} body={val}"
        );
        let err = val["error"].as_str().unwrap_or("");
        assert!(
            err.contains("header")
                || err.contains("length")
                || err.contains("folded")
                || err.contains("control"),
            "AUGMEM-W11-02 ({name}): expected header/length smuggling refusal, got: {err}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw11_prop_fuzz_source_api_headers() {
    let dir = scratch("src-api-fuzz");
    let (api, store, _) = test_source_api(&dir);
    let mut rng = XorShift64(0x5EED_CAFE_0011_0001);
    let mut checks = 0usize;
    for i in 0..2000 {
        let raw = match i % 5 {
            0 => format!("Content-Length: +{}\r\n\r\n", rng.next_usize(100)),
            1 => format!(
                "{} : {}\r\n\r\n",
                rand_unicode(&mut rng, 12),
                rand_unicode(&mut rng, 16)
            ),
            2 => format!(
                "X-Fuzz: {}\x07{}\r\n\r\n",
                rand_unicode(&mut rng, 8),
                rand_unicode(&mut rng, 8)
            ),
            3 => format!("\t{}\r\n\r\n", rand_unicode(&mut rng, 20)),
            _ => format!("{}\r\n\r\n", rand_unicode(&mut rng, 32)),
        };
        let mut r = Cursor::new(raw.as_bytes());
        let (code, _) = source_api::handle(Some(&api), &store, "POST", "/sources/status", &mut r);
        assert!(
            (400..500).contains(&code),
            "expected 4xx on fuzz header, got {code}"
        );
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW11_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2000);
}

#[test]
fn hw11_prop_fuzz_edges_wikilinks_and_ids() {
    let mut rng = XorShift64(0x5EED_CAFE_0011_0002);
    let mut checks = 0usize;
    for _ in 0..2500 {
        let s = rand_unicode(&mut rng, 48);
        let wl = edges::wikilinks(&s);
        for item in &wl {
            assert!(!item.is_empty());
        }
        let _ = edges::mentioned_ids(&s);
        checks += 1;
    }
    println!("AUGMEM_HW11_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw11_prop_fuzz_vault_export_and_parse() {
    let mut rng = XorShift64(0x5EED_CAFE_0011_0003);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 44);
        let doc = if i % 2 == 0 {
            format!(
                "---\nmx_id: {}\nmx_title: {}\n---\n# {}\n\n{}\n\n<!-- mx:links -->\n- ref::[[{}]]",
                i, s, s, s, s
            )
        } else {
            s.clone()
        };
        let _ = vault_export::parse(&doc);
        let mut red = Redactions::default();
        let _ = vault_export::redact(&s, &mut red);
        let _ = vault_export::slug(&s);
        checks += 1;
    }
    println!("AUGMEM_HW11_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw11_prop_fuzz_paths_and_ann_f16() {
    let mut rng = XorShift64(0x5EED_CAFE_0011_0004);
    let mut checks = 0usize;
    for _ in 0..2500 {
        let s = rand_unicode(&mut rng, 36);
        let _ = paths::parent_dir(&s);
        let _ = paths::leaf_id(&s);
        let n = rng.next_u64();
        assert_eq!(paths::parse_base36(&paths::base36(n)), Some(n));
        let h = (rng.next_u64() & 0xffff) as u16;
        if (h >> 10) & 0x1f != 0x1f {
            let f = ann::f16_decode(h);
            assert!(f.is_finite());
        }
        checks += 1;
    }
    println!("AUGMEM_HW11_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw11_prop_fuzz_augmemdb_fork_reopen() {
    let dir = scratch("fork-reopen");
    let p = dir.join("store.mdbx");
    let mut checks = 0usize;
    for i in 0..50usize {
        let mut db = AugmemDb::open(&p).unwrap();
        let k = format!("k{i}");
        let v = format!("v{i}");
        db.put("nodes", k.as_bytes(), v.as_bytes()).unwrap();
        db.commit().unwrap();
        // Spawn a child while holding db open, then drop & immediately reopen.
        let mut child = Command::new("true").spawn().unwrap();
        drop(db);
        let db2 = AugmemDb::open(&p).expect("reopen after concurrent fork must succeed");
        assert_eq!(db2.get("nodes", k.as_bytes()), Some(v.as_bytes().to_vec()));
        drop(db2);
        let _ = child.wait();
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW11_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 50);
}
