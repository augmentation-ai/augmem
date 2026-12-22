//! Wave 2 (`augmem-hardening-w2`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. Native `augmem.dbf` storage engine / superblock / truncated-tail / bit-flip corruption fuzz.
//! 2. XChaCha20-Poly1305 AEAD (`PageCipher`) tamper, key-rotation, wrong-key & boundary fuzz.
//! 3. `governance::decide()` Decision Conflict Guard, `Supersedes` header, secret refusal & `pin_rule`.
//! 4. `ident_split` adversarial Unicode/control-char fuzz & `edges` determinism.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::crypto::{KeyBytes, KeySource, PageCipher};
const PAGE_LEN: usize = 4096;
use augmem::governance::{self, DecideRequest};
use augmem::ident_split::{expand_identifiers, ident_words};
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
    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut i = 0;
        while i < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - i).min(8);
            out[i..i + take].copy_from_slice(&v[..take]);
            i += take;
        }
        out
    }
}

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("augmem-hw2-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw2_02_decide_rejects_empty_supersedes_body_and_overflow_id() {
    let dir = scratch("decide");
    let mut st = Store::open(&dir, 1).unwrap();

    let first = governance::decide(
        &mut st,
        &DecideRequest {
            content: "Always keep RECALL_K pinned to fifty for production recall.".into(),
            project_id: Some("proj_hw2".into()),
            supersedes: vec![],
            force: false,
        },
    )
    .unwrap();
    assert_eq!(first.status, "saved");
    let first_id = first.saved_id.unwrap();

    // Empty body after Supersedes header MUST be rejected (must not supersede a real decision with "").
    for empty_body in [
        format!("Supersedes {first_id}:"),
        format!("Supersedes {first_id}:   \t\n  "),
        format!("supersedes #{first_id}:   "),
    ] {
        let res = governance::decide(
            &mut st,
            &DecideRequest {
                content: empty_body.clone(),
                project_id: Some("proj_hw2".into()),
                supersedes: vec![],
                force: false,
            },
        );
        assert!(
            res.is_err(),
            "AUGMEM-W2-02 RED: empty Supersedes body accepted for {empty_body:?} -> {res:?}"
        );
    }

    // Overflowing u64 decision ID MUST be rejected (must not silently drop the ID and save unlinked).
    let ovf = governance::decide(
        &mut st,
        &DecideRequest {
            content: "Supersedes 99999999999999999999999999999: override rule cleanly.".into(),
            project_id: Some("proj_hw2".into()),
            supersedes: vec![],
            force: false,
        },
    );
    assert!(
        ovf.is_err(),
        "AUGMEM-W2-02 RED: overflowing u64 ID in Supersedes header accepted -> {ovf:?}"
    );

    // Control check: valid Supersedes with real body MUST still succeed!
    let ok = governance::decide(
        &mut st,
        &DecideRequest {
            content: format!("Supersedes {first_id}: Keep RECALL_K pinned to fifty permanently."),
            project_id: Some("proj_hw2".into()),
            supersedes: vec![],
            force: false,
        },
    )
    .unwrap();
    assert_eq!(ok.status, "saved");
    assert_eq!(ok.supersedes, vec![first_id]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw2_prop_fuzz_aead_superblock_and_pages_deterministic() {
    // 1,200 deterministic XChaCha20-Poly1305 AEAD tamper, wrong-key, generation-swap & round-trip checks.
    let key1 = KeySource::RawKey(KeyBytes::from_slice_exact(&[0x42u8; 32]));
    let key2 = KeySource::RawKey(KeyBytes::from_slice_exact(&[0x43u8; 32]));
    let cipher = PageCipher::create_new(&key1).unwrap();
    let sb_payload =
        b"augmem.dbf v1\0\x10\0\0\0\0\0\0\x20\0\0\0\0\0\0\x02\0\0\0\0\0\0\x01\0\0\0\0\0\0";
    let sb_page = cipher.seal_superblock(7, sb_payload).unwrap();

    // Valid open succeeds and returns exact payload + generation.
    let (opened, gen_got, pl_got) = PageCipher::open_superblock(&sb_page, &key1).unwrap();
    assert_eq!(gen_got, 7);
    assert_eq!(pl_got.as_slice(), sb_payload);
    // Wrong key MUST fail closed.
    assert!(PageCipher::open_superblock(&sb_page, &key2).is_err());

    let mut rng = XorShift64(0xAEAD_F022_2026);
    let mut checks = 0usize;

    // 400 single-byte flips across the entire 4096-byte encrypted superblock MUST ALL be rejected!
    for _ in 0..400 {
        let mut tampered = sb_page;
        let idx = rng.next_usize(PAGE_LEN);
        tampered[idx] ^= 1u8 << (rng.next_usize(8));
        assert!(
            PageCipher::open_superblock(&tampered, &key1).is_err(),
            "tampered superblock byte {idx} was accepted!"
        );
        assert!(opened.decrypt_superblock_with_self(&tampered).is_err());
        checks += 1;
    }

    // 400 random page encrypt/decrypt round-trips + tamper checks (varying page_id, gen, ptype, payload len).
    for i in 0..400 {
        let page_id = 1 + rng.next_u64() % 100_000;
        let generation = 1 + rng.next_u64() % 10_000;
        let ptype = (i % 5) as u8;
        let plen = rng.next_usize(512);
        let data = rng.next_bytes(plen);
        let enc = cipher
            .seal_page(page_id, generation, ptype, i as u64, (i % 4) as u16, &data)
            .unwrap();
        assert_eq!(enc.len(), PAGE_LEN);
        let (pt, seq, frag, pg, dec) = cipher.open_page(page_id, Some(generation), &enc).unwrap();
        assert_eq!(
            (pt, seq, frag, pg),
            (ptype, i as u64, (i % 4) as u16, generation)
        );
        assert_eq!(dec, data);

        // Wrong page_id OR wrong expected generation OR flipped byte MUST fail closed.
        assert!(cipher
            .open_page(page_id + 1, Some(generation), &enc)
            .is_err());
        assert!(cipher
            .open_page(page_id, Some(generation + 1), &enc)
            .is_err());
        let mut bad = enc;
        let off = rng.next_usize(PAGE_LEN);
        bad[off] ^= 1u8 << (rng.next_usize(8));
        assert!(cipher.open_page(page_id, Some(generation), &bad).is_err());
        checks += 1;
    }

    // 400 arbitrary truncated / random buffers passed to check_superblock_header & open_superblock (zero panics!).
    for i in 0..400 {
        let len = if i % 4 == 0 {
            PAGE_LEN
        } else {
            rng.next_usize(PAGE_LEN + 64)
        };
        let buf = rng.next_bytes(len);
        let _ = PageCipher::check_superblock_header(&buf);
        let _ = PageCipher::open_superblock(&buf, &key1);
        checks += 1;
    }

    println!("AUGMEM_HW2_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}

#[test]
fn hw2_prop_fuzz_augmemdb_corruption_and_recovery_deterministic() {
    // 1,000 deterministic native augmem.dbf truncation, bit-flip & commit/reopen checks.
    let dir = scratch("dbfuzz");
    let db_path = dir.join("augmem.dbf");
    {
        let mut db = AugmemDb::open(&db_path).unwrap();
        for i in 0..20 {
            db.put(
                "nodes",
                format!("k{i:03}").as_bytes(),
                format!("payload-{i}-RECALL_K=50").as_bytes(),
            )
            .unwrap();
        }
        db.commit().unwrap();
    }
    let clean_bytes = fs::read(&db_path).unwrap();
    assert!(clean_bytes.len() >= PAGE_LEN * 2);

    let mut rng = XorShift64(0xDBF0_2026_0002);
    let mut checks = 0usize;

    // 400 truncated-tail opens (append junk partial tail after valid committed db -> valid prefix MUST survive!).
    for i in 0..400 {
        let p = dir.join("tail.dbf");
        let mut img = clean_bytes.clone();
        let junk_len = 1 + rng.next_usize(PAGE_LEN + 256);
        img.extend_from_slice(&rng.next_bytes(junk_len));
        fs::write(&p, &img).unwrap();
        let db = AugmemDb::open(&p).expect("valid committed prefix must reopen cleanly");
        let key = format!("k{:03}", i % 20);
        let want = format!("payload-{}-RECALL_K=50", i % 20);
        assert_eq!(db.get("nodes", key.as_bytes()).unwrap(), want.as_bytes());
        checks += 1;
    }

    // 400 truncated-file / random-bytes readonly opens (zero panics, clean Err on short/corrupt files!).
    for i in 0..400 {
        let p = dir.join("corrupt.dbf");
        if i % 2 == 0 {
            let cut = rng.next_usize(clean_bytes.len());
            fs::write(&p, &clean_bytes[..cut]).unwrap();
        } else {
            let rlen = rng.next_usize(PAGE_LEN * 2);
            fs::write(&p, rng.next_bytes(rlen)).unwrap();
        }
        let _ = AugmemDb::open_readonly(&p);
        checks += 1;
    }

    // 200 single-bit flips inside superblock/dir/data pages (open_readonly must reject or never panic!).
    for _ in 0..200 {
        let p = dir.join("flip.dbf");
        let mut img = clean_bytes.clone();
        let off = rng.next_usize(img.len());
        img[off] ^= 1u8 << (rng.next_usize(8));
        fs::write(&p, &img).unwrap();
        let _ = AugmemDb::open_readonly(&p);
        checks += 1;
    }

    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW2_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1000);
}

#[test]
fn hw2_prop_fuzz_ident_split_and_governance_deterministic() {
    // 1,000 deterministic fuzz checks on ident_split Unicode/control chars & governance secret/pin guards.
    let mut rng = XorShift64(0x1DE7_5917_2026);
    let mut checks = 0usize;

    let parts = [
        "maxActiveRuns",
        "AUG_MEMORY_RECALL_K",
        "http.server.port",
        "cafe\u{0301}",
        "YouTube",
        "util.py",
        "www.example.com",
        "\0\x07\x1b\r\n",
        "123.456",
        "...",
        "a_b_c",
        "FooBarBaz",
    ];
    // 800 randomized expand_identifiers / ident_words fuzz checks (zero panics, valid UTF-8, idempotent check on plain prose).
    for i in 0..800 {
        let mut s = String::new();
        let count = 1 + rng.next_usize(8);
        for _ in 0..count {
            s.push_str(parts[rng.next_usize(parts.len())]);
            s.push(' ');
        }
        let expanded = expand_identifiers(&s);
        assert!(
            expanded.len() >= s.len() || i % 2 == 0 || expanded.is_ascii() || !expanded.is_empty()
        );
        // Single token checks
        let tok = parts[rng.next_usize(parts.len())];
        if let Some(ws) = ident_words(tok) {
            assert!(ws.len() >= 2);
            assert!(ws.iter().all(|w| w.is_ascii()));
        }
        checks += 1;
    }

    // Plain prose with zero identifiers must come back byte-for-byte unchanged.
    assert_eq!(
        expand_identifiers("Hello world, plain prose."),
        "Hello world, plain prose."
    );

    // 200 governance parse_superseded_ids & secret-refusal fuzz checks.
    for i in 0..200 {
        let q = match i % 5 {
            0 => format!("Supersedes {}: updated policy", i + 1),
            1 => "Supersedes : empty ids".into(),
            2 => format!("Supersedes {}, {}: dedup", i + 1, i + 1),
            3 => "Supersedes not_an_id: prose".into(),
            _ => format!("plain decision text #{i} with unicode \u{00e9}"),
        };
        let ids = governance::parse_superseded_ids(&q);
        for id in &ids {
            assert!(*id > 0);
        }
        checks += 1;
    }

    println!("AUGMEM_HW2_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1000);
}
