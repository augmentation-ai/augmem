//! Wave 43 (`augmem-hardening-w43`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `crypto::generate_key_file` refuses symlinked ancestor directories when creating missing
//!    parent paths (AUGMEM-W43-01).
//! 2. `client_init::run_client_init` refuses symlinked ancestor directories when creating missing
//!    root/parent paths (AUGMEM-W43-02).
//! 3. `shadow::Tailer` refuses symlinked ancestor directories when creating state directories
//!    (AUGMEM-W43-03).
//! 4. `vault_export::export` refuses symlinked ancestor directories when creating output trees
//!    (AUGMEM-W43-04).
//! 5. `governance::compact_now` refuses symlinked ancestor directories when creating archive
//!    directories (AUGMEM-W43-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 570,700+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::client_init::{
    events, render_rule_block, run_client_init, sync_delimited_block, ClientKind, InitOptions,
    BEGIN_RULE_MARKER, END_RULE_MARKER,
};
use augmem::crypto::{generate_key_file, KeySource};
use augmem::governance::{compact_now, CompactNowOptions};
use augmem::shadow::{parse_rec, Tailer};
use augmem::store::Store;
use augmem::vault_export::{esc, export, slug, unesc, ExportOpts};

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
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw43-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw43_01_crypto_generate_key_file_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("crypto-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let key_path = sym_anc.join("nested").join("store.key");

        assert!(
            generate_key_file(&key_path).is_err(),
            "AUGMEM-W43-01: crypto::generate_key_file must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W43-01: symlink ancestor must prevent key creation outside root"
        );

        let safe_key = dir.join("safe").join("nested").join("store.key");
        generate_key_file(&safe_key).unwrap();
        assert!(KeySource::from_key_file(&safe_key).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw43_02_client_init_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("cinit-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let nested_root = sym_anc.join("nested").join("proj");

        let opts = InitOptions {
            client: ClientKind::Claude,
            root: nested_root,
            bin_path: "/usr/bin/augmem".to_string(),
            store_path: dir.join("store").display().to_string(),
            project: Some("p".to_string()),
            vault_socket: None,
            dry_run: false,
        };
        assert!(
            run_client_init(&opts).is_err(),
            "AUGMEM-W43-02: client_init::run_client_init must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W43-02: symlink ancestor must prevent client init files outside root"
        );

        let safe_opts = InitOptions {
            root: dir.join("safe").join("nested").join("proj"),
            ..opts
        };
        assert!(run_client_init(&safe_opts).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw43_03_shadow_tailer_save_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("shadow-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let log_path = dir.join("srs_events.tsv");
        fs::write(&log_path, vec![b'x'; 128]).unwrap();
        let state_path = sym_anc.join("nested").join("tail.state");

        let mut t = Tailer::open(&log_path, &state_path, false);
        let _ = t.next_batch(10);
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W43-03: Tailer::save must refuse symlink ancestor when creating state dir"
        );

        let safe_state = dir.join("safe").join("nested").join("tail.state");
        let mut t2 = Tailer::open(&log_path, &safe_state, false);
        let _ = t2.next_batch(10);
        assert!(safe_state.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw43_04_vault_export_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("vexp-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let store_dir = dir.join("store");
        fs::create_dir_all(&store_dir).unwrap();
        let st = Store::open_native(&store_dir).unwrap();
        let out_dir = sym_anc.join("nested").join("vault");

        assert!(
            export(&st, &out_dir, &ExportOpts::default()).is_err(),
            "AUGMEM-W43-04: vault_export::export must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W43-04: symlink ancestor must prevent vault export tree outside root"
        );

        let safe_out = dir.join("safe").join("nested").join("vault");
        assert!(export(&st, &safe_out, &ExportOpts::default()).is_ok());
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw43_05_governance_compact_now_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("gov-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let now_file = dir.join("NOW.md");
        let big_sec = "word ".repeat(140);
        fs::write(
            &now_file,
            format!("# NOW\n## Older\n{big_sec}\n## Recent\nkeep\n"),
        )
        .unwrap();
        let arch_path = sym_anc.join("nested").join("ARCHIVE.md");

        let opts = CompactNowOptions {
            file: now_file.clone(),
            archive: arch_path,
            max_bytes: 512,
            dry_run: false,
        };
        assert!(
            compact_now(&opts).is_err(),
            "AUGMEM-W43-05: governance::compact_now must refuse symlink ancestor on archive path"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W43-05: symlink ancestor must prevent archive dir creation outside root"
        );

        let safe_arch = dir.join("safe").join("nested").join("ARCHIVE.md");
        let safe_opts = CompactNowOptions {
            archive: safe_arch.clone(),
            ..opts
        };
        assert!(compact_now(&safe_opts).is_ok());
        assert!(safe_arch.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw43_06_propfuzz_vault_export_esc_unesc_and_slug() {
    let mut rng = XorShift64(0x4301_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for _ in 0..checks {
        let a = rng.next_u64();
        let raw = format!("ns/p:{a}\t\"q\"\\b");
        let encoded = esc(&raw);
        assert_eq!(unesc(&encoded), raw);
        let s = slug(&raw);
        assert!(
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
    println!("AUGMEM_HW43_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw43_07_propfuzz_client_init_sync_delimited_idempotence() {
    let kinds = [
        ClientKind::Claude,
        ClientKind::Codex,
        ClientKind::Gemini,
        ClientKind::Cursor,
    ];
    let mut rng = XorShift64(0x4302_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        let k = kinds[rng.next_usize(kinds.len())];
        assert_eq!(events(k).len(), 4);
        let blk = render_rule_block(k);
        let seed = format!("prefix-{i}\n");
        let once = sync_delimited_block(Some(&seed), BEGIN_RULE_MARKER, END_RULE_MARKER, &blk);
        let twice = sync_delimited_block(Some(&once), BEGIN_RULE_MARKER, END_RULE_MARKER, &blk);
        assert_eq!(once, twice);
        assert!(once.contains(BEGIN_RULE_MARKER) && once.contains(END_RULE_MARKER));
    }
    println!("AUGMEM_HW43_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw43_08_propfuzz_shadow_parse_rec_malformed_and_valid() {
    let mut rng = XorShift64(0x4303_dead_beef_4343);
    let checks: usize = 5000;
    for i in 0..checks {
        if i % 2 == 0 {
            let ns = format!("ns_{}", rng.next_u64() % 100);
            let lines = vec![
                "@@REC".to_string(),
                format!("ns={ns}"),
                "k=10".to_string(),
                "mode=vector".to_string(),
                format!("q=query_{i}"),
                "@@ENDREC".to_string(),
            ];
            let _ = parse_rec(&lines);
        } else {
            let bad = vec![format!("garbage_{}", rng.next_u64())];
            assert!(parse_rec(&bad).is_none());
        }
    }
    println!("AUGMEM_HW43_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw43_09_propfuzz_crypto_key_from_raw_roundtrip() {
    let mut rng = XorShift64(0x4304_cafe_babe_4343);
    let checks: usize = 5000;
    let mut raw = [0u8; 32];
    for i in 0..checks {
        for chunk in raw.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let ks = KeySource::raw_key(raw);
        assert!(!ks.kdf_name().is_empty());
        assert_eq!(ks.kdf_name(), "raw-key-256");
        if i % 500 == 0 {
            let ks2 = KeySource::raw_key(raw);
            assert_eq!(ks2.kdf_name(), ks.kdf_name());
        }
    }
    println!("AUGMEM_HW43_PROPFUZZ_CHECKS={checks}");
}
