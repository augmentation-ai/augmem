//! Wave 52 (`augmem-hardening-w52`) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `crypto::KeySource::from_key_file` and `from_passphrase_file` refuse symlinked ancestor
//!    directories before loading key/passphrase bytes (AUGMEM-W52-01).
//! 2. `inventory::hold_shared_lock` refuses symlinked ancestor directories before opening and
//!    locking store paths (AUGMEM-W52-02).
//! 3. `keychain::OsKeychainProvider::load_key_with_recovery` refuses symlinked ancestor
//!    directories before inspecting or recovering store keys (AUGMEM-W52-03).
//! 4. `governance::compact_now` refuses symlinked ancestor directories on both `--file` and
//!    `--archive` paths before compacting or archiving (AUGMEM-W52-04).
//! 5. `vault_export::load_manifest` refuses symlinked ancestor directories before reading
//!    vault manifest metadata (AUGMEM-W52-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 751,000+).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::crypto::{KeyBytes, KeySource};
use augmem::governance::{compact_now, parse_superseded_ids, CompactNowOptions};
use augmem::inventory::hold_shared_lock;
use augmem::keychain::{
    import_unwrapped_keystore_bytes, pending_slot_account, store_slot_account, KeychainBackend,
    MemoryKeychainBackend, OsKeychainProvider, KEYCHAIN_SERVICE,
};
use augmem::navigation::Registry;
use augmem::vault_export::{load_manifest, MANIFEST_DIR, MANIFEST_FILE};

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
        std::env::temp_dir().join(format!("augmem-hw52-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw52_01_crypto_keysource_from_file_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("crypto-sym-anc");
        let outside = dir.join("outside").join("key_dir");
        fs::create_dir_all(&outside).unwrap();

        let real_key = outside.join("raw.key");
        fs::write(&real_key, [0x52u8; 32]).unwrap();
        let real_pass = outside.join("pass.txt");
        fs::write(&real_pass, "fixture-w52-passphrase-value\n").unwrap();

        assert!(KeySource::from_key_file(&real_key).is_ok());
        assert!(KeySource::from_passphrase_file(&real_pass).is_ok());

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        assert!(
            KeySource::from_key_file(&link_dir.join("raw.key")).is_err(),
            "KeySource::from_key_file must refuse symlinked ancestor directory"
        );
        assert!(
            KeySource::from_passphrase_file(&link_dir.join("pass.txt")).is_err(),
            "KeySource::from_passphrase_file must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw52_02_inventory_hold_shared_lock_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("inv-lock-sym-anc");
        let outside = dir.join("outside").join("store_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_file = outside.join("store.mdbx");
        fs::write(&real_file, b"fixture-store-bytes").unwrap();

        let _ctrl = hold_shared_lock(&real_file).unwrap();
        drop(_ctrl);

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        assert!(
            hold_shared_lock(&link_dir.join("store.mdbx")).is_err(),
            "inventory::hold_shared_lock must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw52_03_keychain_load_key_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("kc-sym-anc");
        let outside = dir.join("outside").join("kc_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_store = outside.join("store.mdbx");
        fs::write(&real_store, b"plain-store-fixture").unwrap();

        let backend = Arc::new(MemoryKeychainBackend::new());
        let account = store_slot_account(&real_store).unwrap();
        backend
            .set_key(
                KEYCHAIN_SERVICE,
                &account,
                &KeyBytes::from_array([0x33u8; 32]),
            )
            .unwrap();
        let mgr = OsKeychainProvider::with_backend(backend);

        assert!(mgr.load_key_with_recovery(&real_store).is_ok());

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_store = link_dir.join("store.mdbx");
        assert!(
            mgr.load_key_with_recovery(&sym_store).is_err(),
            "OsKeychainProvider::load_key_with_recovery must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw52_04_governance_compact_now_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("compact-sym-anc");
        let outside = dir.join("outside").join("now_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_now = outside.join("NOW.md");
        fs::write(&real_now, "# NOW\n\nReceipt #52001\n").unwrap();
        let real_arch = outside.join("NOW-ARCHIVE.md");

        let ctrl = compact_now(&CompactNowOptions {
            file: real_now.clone(),
            archive: real_arch.clone(),
            max_bytes: 2048,
            dry_run: true,
        })
        .unwrap();
        assert!(!ctrl.changed);

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        assert!(
            compact_now(&CompactNowOptions {
                file: link_dir.join("NOW.md"),
                archive: real_arch,
                max_bytes: 2048,
                dry_run: true,
            })
            .is_err(),
            "compact_now must refuse symlinked ancestor directory on --file"
        );
        assert!(
            compact_now(&CompactNowOptions {
                file: real_now,
                archive: link_dir.join("NOW-ARCHIVE.md"),
                max_bytes: 2048,
                dry_run: true,
            })
            .is_err(),
            "compact_now must refuse symlinked ancestor directory on --archive"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw52_05_vault_load_manifest_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("vault-sym-anc");
        let outside = dir.join("outside").join("vault_dir");
        let mdir = outside.join(MANIFEST_DIR);
        fs::create_dir_all(&mdir).unwrap();
        fs::write(mdir.join(MANIFEST_FILE), "").unwrap();

        let ctrl = load_manifest(&outside).unwrap();
        assert!(ctrl.is_empty());

        let link_vault = dir.join("vault_link");
        symlink(&outside, &link_vault).unwrap();
        assert!(
            load_manifest(&link_vault).is_err(),
            "vault_export::load_manifest must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw52_06_prop_governance_parse_superseded_ids_fuzz_5000() {
    let mut rng = XorShift64(0x5206_2026_CAFE_1111);
    const FRAGS: &[&str] = &[
        "Supersedes #1234 ",
        "supersedes 99999 ",
        "#0 ",
        "noise-",
        "\n",
        "Decision #42 ",
        "0xffffffffffffffff ",
        "18446744073709551615 ",
    ];
    let mut s = String::new();
    for _ in 0..5000 {
        s.clear();
        let count = rng.next_usize(8);
        for _ in 0..count {
            s.push_str(FRAGS[rng.next_usize(FRAGS.len())]);
        }
        let ids = parse_superseded_ids(&s);
        assert!(ids.iter().all(|&id| id > 0));
    }
    println!("AUGMEM_HW52_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw52_07_prop_keychain_pending_and_import_fuzz_5000() {
    let mut rng = XorShift64(0x5207_2026_CAFE_2222);
    for i in 0..5000u64 {
        let acct = format!("store:{:08x}", rng.next_u64() as u32);
        let pend = pending_slot_account(&acct);
        assert!(pend.starts_with(&acct));
        assert_ne!(pend, acct);

        let len = if i % 5 == 0 { 32 } else { rng.next_usize(64) };
        let mut raw = vec![0xA5u8; len];
        let res = import_unwrapped_keystore_bytes(&mut raw);
        if len == 32 {
            assert!(res.is_ok());
            assert!(raw.iter().all(|&b| b == 0));
        } else {
            assert!(res.is_err());
        }
    }
    println!("AUGMEM_HW52_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw52_08_prop_navigation_registry_parse_fuzz_5000() {
    let mut rng = XorShift64(0x5208_2026_CAFE_3333);
    const BYTES: &[u8] = b"{}[]:,\"abcdefghijklmnopqrstuvwxyz0123456789 \n";
    let mut buf = Vec::new();
    for i in 0..5000u64 {
        buf.clear();
        if i % 10 == 0 {
            buf.extend_from_slice(br#"{"schema":"project-nav-registry/1","projects":[]}"#);
            assert!(Registry::parse(&buf).is_ok());
        } else {
            let len = rng.next_usize(128);
            for _ in 0..len {
                buf.push(BYTES[rng.next_usize(BYTES.len())]);
            }
            let _ = Registry::parse(&buf);
        }
    }
    println!("AUGMEM_HW52_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw52_09_prop_crypto_keysource_debug_redaction_fuzz_5000() {
    let mut rng = XorShift64(0x5209_2026_CAFE_4444);
    for i in 0..5000u64 {
        let mut raw = [0u8; 32];
        for chunk in raw.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let ks = KeySource::raw_key(raw);
        let dbg = format!("{ks:?}");
        assert!(dbg.contains("REDACTED"));
        assert_eq!(ks.kdf_name(), "raw-key-256");

        let pass = format!("pass-{i}-{:x}", rng.next_u64());
        let pks = KeySource::passphrase(pass.as_bytes()).unwrap();
        let pdbg = format!("{pks:?}");
        assert!(pdbg.contains("REDACTED"));
        assert!(!pdbg.contains(&pass));
        assert_eq!(pks.kdf_name(), "argon2id");
    }
    println!("AUGMEM_HW52_PROPFUZZ_CHECKS=5000");
}
