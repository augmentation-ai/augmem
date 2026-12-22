//! Wave 4 (`augmem-hardening-w4`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `EraId::parse` & serde JSON deserialization UTF-8 boundary panic (AUGMEM-W4-01).
//! 2. `lane_variant::{regular_forms, lemma_candidates}` UTF-8 boundary panics (AUGMEM-W4-02).
//! 3. `lanes_temporal` overflow panics (tested via `lanes_temporal::tests` inside lib) (AUGMEM-W4-03).
//! 4. `scripted_tools::st_calc::op_srs_due` i64 overflow panic & float sort safety (AUGMEM-W4-04).
//! 5. `scripted_tools::st_finding::project` `h8` UTF-8 boundary panic (AUGMEM-W4-05).
//! 6. Randomized prop-fuzzing (>= 4,800 checks) across tokenizer, chunker, tiers, ident_split,
//!    lane_variant, EraId/ship::decode, st_calc/st_finding/temporal_events, and AugmemDb compact.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::chunk::{self, ChunkGeometry};
use augmem::encode::EraId;
use augmem::ident_split;
use augmem::index;
use augmem::lane_variant;
use augmem::scripted_tools::st_calc;
use augmem::scripted_tools::st_finding::{self, Persisted};
use augmem::ship;
use augmem::temporal_events::TemporalEventGraph;
use augmem::tiers;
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
    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn rand_unicode_string(rng: &mut XorShift64, max_chars: usize) -> String {
    const POOL: &[char] = &[
        'a',
        'b',
        'c',
        'd',
        'e',
        'f',
        'g',
        'h',
        'i',
        'n',
        'o',
        'r',
        's',
        't',
        'u',
        'w',
        'x',
        'y',
        'z',
        'A',
        'Z',
        '0',
        '9',
        '_',
        '-',
        '.',
        '/',
        ' ',
        '\t',
        '\n',
        ':',
        '=',
        '\u{00e9}',  // 2-byte UTF-8
        '\u{00df}',  // 2-byte UTF-8 sharp s (expands on uppercase)
        '\u{0130}',  // 2-byte UTF-8 dotted I (expands on lowercase!)
        '\u{212a}',  // 3-byte UTF-8 Kelvin sign (shrinks to 'k' on lowercase!)
        '\u{3000}',  // 3-byte UTF-8 ideographic space (bytes e3 80 80: twin trailing bytes!)
        '\u{4e2d}',  // 3-byte CJK
        '\u{1f600}', // 4-byte emoji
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
    let dir = std::env::temp_dir().join(format!("augmem-hw4-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw4_01_era_id_parse_rejects_multibyte_utf8_without_panic() {
    // 16 bytes total: '0' (1 byte) + U+00E9 (2 bytes, crosses byte index 2) + 13 '0's.
    let bad = "0\u{00e9}0000000000000";
    assert_eq!(bad.len(), 16);
    let res = EraId::parse(bad);
    assert!(
        res.is_err(),
        "AUGMEM-W4-01: EraId::parse must return Err for non-ASCII 16-byte input"
    );

    let deser: Result<EraId, _> = serde_json::from_value(json!(bad));
    assert!(
        deser.is_err(),
        "AUGMEM-W4-01: serde EraId deserialize must fail cleanly"
    );

    let good = "0123456789abcdef";
    let ok = EraId::parse(good).expect("valid 16 hex chars");
    assert_eq!(ok.to_string(), good);
}

#[test]
fn hw4_02_lane_variant_handles_unicode_without_panic() {
    // regular_forms: "ab\u{00e9}" has len 4, last byte is UTF-8 continuation byte.
    let rf = lane_variant::regular_forms("ab\u{00e9}");
    assert!(
        rf.is_empty(),
        "AUGMEM-W4-02: regular_forms must skip non-ASCII inputs cleanly"
    );

    // lemma_candidates: U+3000 encodes as E3 80 80, so after stripping "ed",
    // undouble() sees b[n-1] == b[n-2] == 0x80 and previously sliced s[..n - 1]!
    let lc = lane_variant::lemma_candidates("ab\u{3000}ed");
    assert!(
        !lc.is_empty(),
        "AUGMEM-W4-02: lemma_candidates must return token without panicking"
    );

    let lc_ing = lane_variant::lemma_candidates("a\u{3000}ing");
    assert!(!lc_ing.is_empty());

    let lc_er = lane_variant::lemma_candidates("a\u{3000}er");
    assert!(!lc_er.is_empty());

    // Normal ASCII still inflects identically.
    let forms = lane_variant::regular_forms("deploy");
    assert!(forms.contains(&"deploys".to_string()));
    assert!(forms.contains(&"deployed".to_string()));
    assert!(forms.contains(&"deploying".to_string()));
    let cands = lane_variant::lemma_candidates("deployments");
    assert!(cands.contains(&"deploy".to_string()));
}

#[test]
fn hw4_03_st_calc_op_srs_due_handles_extreme_i64_without_overflow() {
    let args = json!({
        "now_unix": i64::MAX,
        "target_retention": 0.9,
        "limit": 10,
        "nodes": [
            {"id": "extreme_neg", "stability": 1.0, "last_review_unix": -1i64},
            {"id": "extreme_min", "stability": 2.0, "last_review_unix": i64::MIN},
            {"id": "normal", "stability": 1.0, "last_review_unix": i64::MAX - 86_400 * 5}
        ]
    });
    let res = st_calc::op_srs_due(&args).expect("op_srs_due must not panic on extreme i64");
    assert_eq!(res["nodes"], 3);
    assert!(res["due_count"].as_u64().unwrap() >= 2);
}

#[test]
fn hw4_04_st_finding_project_handles_multibyte_receipt_hashes() {
    let finding = json!({
        "id": "f-w4-01",
        "op": "srs_due",
        "severity": "warning",
        "summary": "unicode receipt hash check",
        "evidence_refs": ["ref1"],
        "receipt": {
            "args_sha256": "abcdefg\u{00e9}1234",
            "output_sha256": "123456\u{1f600}abcd"
        }
    });
    let persisted = Persisted {
        state: "verified",
        id: Some(42),
        duplicate: false,
        reason: "ok".into(),
        readback: Value::Null,
    };
    let post = st_finding::project(&finding, &persisted, "room_alpha")
        .expect("AUGMEM-W4-04: project must not panic on multibyte receipt hash");
    assert!(post.text.contains("args=abcdefg"));
    assert!(post.text.contains("out=123456"));
}

#[test]
fn hw4_prop_fuzz_tokenizer_chunk_tiers_and_lane_variant() {
    let mut rng = XorShift64(0x5EED_CAFE_0004_0001);
    let mut checks = 0usize;
    for i in 0..1500 {
        let s = rand_unicode_string(&mut rng, 48);
        let toks = index::tokenize(&s);
        // Every emitted token must be non-empty (>2 bytes) and valid UTF-8.
        for t in &toks {
            assert!(t.len() > 2);
        }

        let g = ChunkGeometry {
            width: 1 + rng.next_usize(8),
            stride: 1 + rng.next_usize(6),
            max_chunks: if rng.next_bool() {
                Some(1 + rng.next_usize(4))
            } else {
                None
            },
            min_tokens_to_chunk: rng.next_usize(5),
        };
        let chunks = chunk::split(&s, g);
        for c in &chunks {
            assert!((c.span.0 as usize) <= (c.span.1 as usize));
            assert!((c.span.1 as usize) <= s.len());
            assert_eq!(&s[c.span.0 as usize..c.span.1 as usize], c.text.as_str());
        }

        let max_b = rng.next_usize(64);
        let clipped = tiers::clip(&s, max_b);
        if s.len() <= max_b {
            assert_eq!(clipped, s);
        } else {
            assert!(clipped.ends_with("..."));
            assert!(clipped.len() <= max_b.max(3));
        }
        let _ = tiers::one_line(&s);
        let _ = tiers::first_sentence(&s);
        let _ = ident_split::expand_identifiers(&s);

        let _ = lane_variant::lemma_candidates(&s);
        let _ = lane_variant::regular_forms(&s);

        if i % 100 == 0 {
            let _ = lane_variant::eligible(&s);
        }
        checks += 1;
    }
    println!("AUGMEM_HW4_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw4_prop_fuzz_era_id_and_ship_decode() {
    let mut rng = XorShift64(0x5EED_CAFE_0004_0002);
    let mut checks = 0usize;
    for i in 0..1200 {
        // EraId fuzzing: half random unicode, half hex-ish.
        let s = if i % 2 == 0 {
            rand_unicode_string(&mut rng, 20)
        } else {
            let n = 14 + rng.next_usize(5);
            let hex: &[u8] = b"0123456789abcdefABCDEFxz\x00";
            let mut out = String::with_capacity(n);
            for _ in 0..n {
                let b = hex[rng.next_usize(hex.len())];
                if b == 0 {
                    out.push('\u{00e9}');
                } else {
                    out.push(b as char);
                }
            }
            out
        };
        if let Ok(era) = EraId::parse(&s) {
            let rt = EraId::parse(&era.to_string()).expect("round-trip EraId");
            assert_eq!(era, rt);
        }

        // ship::decode fuzzing: random bytes, truncated magic, forged trailer.
        let len = rng.next_usize(128);
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        if i % 3 == 0 && buf.len() >= 48 {
            buf[..8].copy_from_slice(b"SHIPv1\0\0");
            // Forge a valid blake3 trailer over garbage body so Cur::take sees arbitrary lengths.
            let body_len = buf.len() - 32;
            let h = blake3::hash(&buf[..body_len]);
            buf[body_len..].copy_from_slice(h.as_bytes());
        }
        // Must never panic, only Ok or Err.
        let _ = ship::decode(&buf);
        checks += 1;
    }
    println!("AUGMEM_HW4_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}

#[test]
fn hw4_prop_fuzz_st_calc_finding_and_temporal_events() {
    let mut rng = XorShift64(0x5EED_CAFE_0004_0003);
    let mut graph = TemporalEventGraph::new(true);
    let mut checks = 0usize;
    for i in 0..1200 {
        // 1. st_calc::op_srs_due with extreme & normal timestamps.
        let now = match i % 5 {
            0 => i64::MAX,
            1 => i64::MIN,
            _ => (rng.next_u64() as i64) / 2,
        };
        let last = match (i / 5) % 5 {
            0 => i64::MIN,
            1 => i64::MAX,
            _ => (rng.next_u64() as i64) / 2,
        };
        let stab = match i % 7 {
            0 => 0.0,
            1 => -5.0,
            2 => 1e9,
            _ => ((rng.next_usize(1000) + 1) as f64) / 10.0,
        };
        let due = st_calc::op_srs_due(&json!({
            "now_unix": now,
            "target_retention": 0.9,
            "limit": 5,
            "nodes": [{"id": format!("n{i}"), "stability": stab, "last_review_unix": last}]
        }));
        assert!(due.is_ok());

        // 2. st_finding::project with arbitrary unicode receipt hashes.
        let a_sha = rand_unicode_string(&mut rng, 16);
        let o_sha = rand_unicode_string(&mut rng, 16);
        let sev = match i % 4 {
            0 => "info",
            1 => "notice",
            2 => "warning",
            _ => "critical",
        };
        let finding = json!({
            "id": format!("f-{i}"),
            "op": "fuzz",
            "severity": sev,
            "summary": rand_unicode_string(&mut rng, 20),
            "receipt": {"args_sha256": a_sha, "output_sha256": o_sha}
        });
        let p = Persisted {
            state: "verified",
            id: Some(i as u64 + 1),
            duplicate: false,
            reason: "ok".into(),
            readback: Value::Null,
        };
        let post = st_finding::project(&finding, &p, "room1").expect("project must not panic");
        assert!(post.text.len() <= st_finding::MAX_ROOM_TEXT || post.text.ends_with("..."));

        // 3. TemporalEventGraph upsert / reassign / coactivate invariant.
        let ev = format!("ev-{}", rng.next_usize(12));
        let fact = format!("fact-{}", rng.next_usize(24));
        let nid = 1 + (rng.next_usize(20) as u64);
        let lid = graph.upsert_event_link(&ev, &fact, nid);
        assert_eq!(lid.len(), 36);
        assert_eq!(graph.get_link(&fact).unwrap().event_id, ev);
        assert_eq!(graph.get_link(&fact).unwrap().node_id, nid);
        if i % 10 == 0 {
            let expanded = graph.coactivate_event_siblings(&[(nid, 1.0)]);
            for (sid, sc) in expanded {
                assert_ne!(sid, nid);
                assert!(sc.is_finite() && sc > 0.0);
            }
        }
        checks += 1;
    }
    println!("AUGMEM_HW4_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}

#[test]
fn hw4_prop_fuzz_augmemdb_compact_and_reopen() {
    let dir = scratch("compact");
    let db_path = dir.join("store.dbf");
    let mut rng = XorShift64(0x5EED_CAFE_0004_0004);
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut db = AugmemDb::open(&db_path).expect("open fresh db");
    let mut checks = 0usize;
    let mut compact_gen = 0usize;

    for i in 0..900 {
        let k_id = rng.next_usize(40) as u64;
        let key = k_id.to_be_bytes().to_vec();
        let op = rng.next_usize(10);
        if op < 5 {
            let val_s = rand_unicode_string(&mut rng, 40);
            let val = val_s.into_bytes();
            db.put("nodes", &key, &val).expect("put");
            model.insert(key, val);
        } else if op < 8 {
            let _ = db.del("nodes", &key).expect("del");
            model.remove(&key);
        } else if op == 8 {
            db.commit().expect("commit");
            let got = db.get("nodes", &key);
            assert_eq!(got.as_deref(), model.get(&key).map(Vec::as_slice));
        } else {
            db.commit().expect("commit before compact");
            compact_gen += 1;
            let next_path = dir.join(format!("store-c{compact_gen}.dbf"));
            let rep = db.compact(&next_path).expect("compact");
            assert_eq!(rep.live_records, model.len());
            assert!(
                !next_path.exists(),
                "compact atomically renames staging path onto db_path"
            );
            drop(db);
            db = AugmemDb::open(&db_path).expect("reopen compacted");
            for (k, v) in &model {
                assert_eq!(
                    db.get("nodes", k).as_deref(),
                    Some(v.as_slice()),
                    "live record mismatch after compact gen {compact_gen} step {i}"
                );
            }
        }
        checks += 1;
    }

    db.commit().expect("final commit");
    for (k, v) in &model {
        assert_eq!(db.get("nodes", k).as_deref(), Some(v.as_slice()));
    }
    drop(db);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW4_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 900);
}
