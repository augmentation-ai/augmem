use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

/// Serializes tests in this integration binary so sibling threads calling
/// `Command::new(CARGO_BIN_EXE_augmem)` (`fork` -> `execve`) cannot briefly
/// inherit another test thread's `AugmemDb` `flock(2)` open file description
/// across the `fork` -> `O_CLOEXEC` window and cause spurious `WouldBlock`.
static REKEY_CLI_TEST_LOCK: Mutex<()> = Mutex::new(());
static TEST_ROOT_SEQ: AtomicU64 = AtomicU64::new(0);

fn lock_rekey_cli_test() -> MutexGuard<'static, ()> {
    REKEY_CLI_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn augmem_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_augmem"));
    for k in [
        "AUGMEM_KEY_FILE",
        "AUGMEM_PASSPHRASE_FILE",
        "AUGMEM_PASSPHRASE",
        "AUGMEM_OLD_KEY_FILE",
        "AUGMEM_OLD_PASSPHRASE_FILE",
        "AUGMEM_OLD_PASSPHRASE",
        "AUGMEM_NEW_KEY_FILE",
        "AUGMEM_NEW_PASSPHRASE_FILE",
        "AUGMEM_NEW_PASSPHRASE",
    ] {
        cmd.env_remove(k);
    }
    cmd
}

#[test]
fn cli_rekey_end_to_end_preserves_0600_and_never_leaks_key_bytes() {
    let _guard = lock_rekey_cli_test();
    let root = fresh_test_root("cli-e2e");

    let store_dir = root.join("enc.store");
    let key1 = root.join("k1.key");
    let key2 = root.join("k2.key");
    let key_stray = root.join("should-not-exist.key");
    let wrong_key = root.join("wrong.key");

    // 1. Create a v1 plaintext store with a record, then keygen + encrypt-store
    std::fs::create_dir_all(&store_dir).unwrap();
    {
        let mut db = substrate::augmemdb::AugmemDb::open(&store_dir.join("store.mdbx")).unwrap();
        db.put("nodes", b"doc1", b"CLI_REKEY_SECRET_RECORD")
            .unwrap();
        db.commit().unwrap();
    }

    let out_kg = augmem_cmd()
        .args(["keygen", "--out", key1.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_kg.status.success(), "{:?}", out_kg);
    let k1_hex = std::fs::read_to_string(&key1).unwrap().trim().to_string();
    assert!(!String::from_utf8_lossy(&out_kg.stdout).contains(&k1_hex));

    let out_wrong = augmem_cmd()
        .args(["keygen", "--out", wrong_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_wrong.status.success());

    let out_enc = augmem_cmd()
        .args([
            "encrypt-store",
            "--store",
            store_dir.to_str().unwrap(),
            "--key-file",
            key1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_enc.status.success(),
        "encrypt-store failed: {}",
        String::from_utf8_lossy(&out_enc.stderr)
    );
    let enc_json: serde_json::Value = serde_json::from_slice(&out_enc.stdout).unwrap();
    let old_uuid = enc_json["store_uuid"].as_str().unwrap().to_string();

    // 2. Wrong old key with --generate-new-key MUST fail without creating stray key file
    let out_bad = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-key-file",
            wrong_key.to_str().unwrap(),
            "--generate-new-key",
            key_stray.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out_bad.status.success());
    assert!(
        !key_stray.exists(),
        "bad old key must not create --generate-new-key file"
    );

    // 3. Valid rekey with --generate-new-key rotates UUID, preserves 0600, leaks 0 key hex
    let out_rk = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-key-file",
            key1.to_str().unwrap(),
            "--generate-new-key",
            key2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_rk.status.success(),
        "rekey failed: {}",
        String::from_utf8_lossy(&out_rk.stderr)
    );
    let k2_hex = std::fs::read_to_string(&key2).unwrap().trim().to_string();
    let rk_stdout = String::from_utf8_lossy(&out_rk.stdout);
    let rk_stderr = String::from_utf8_lossy(&out_rk.stderr);
    assert!(!rk_stdout.contains(&k1_hex) && !rk_stderr.contains(&k1_hex));
    assert!(!rk_stdout.contains(&k2_hex) && !rk_stderr.contains(&k2_hex));

    let rk_json: serde_json::Value = serde_json::from_slice(&out_rk.stdout).unwrap();
    assert_eq!(rk_json["rekeyed"], true);
    assert_eq!(rk_json["old_store_uuid"], old_uuid);
    assert_ne!(rk_json["new_store_uuid"], old_uuid);
    assert_eq!(rk_json["live_records"], 1);

    // 4. Verify 0600 permissions on both key2 and store.mdbx, old key rejected, new key reads data
    let db_file: PathBuf = store_dir.join("store.mdbx");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key2).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let old_ks = substrate::crypto::KeySource::from_key_file(&key1).unwrap();
    let new_ks = substrate::crypto::KeySource::from_key_file(&key2).unwrap();
    assert!(
        substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&old_ks)).is_err()
    );
    let db =
        substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&new_ks)).unwrap();
    assert_eq!(
        db.get("nodes", b"doc1").as_deref(),
        Some(&b"CLI_REKEY_SECRET_RECORD"[..])
    );

    // 5. Help text documents `rekey`
    let out_help = augmem_cmd().args(["rekey", "--help"]).output().unwrap();
    assert!(out_help.status.success());
    let help_text = String::from_utf8_lossy(&out_help.stdout);
    assert!(help_text.contains("augmem rekey"));
    assert!(help_text.contains("--from-plaintext"));
    assert!(help_text.contains("--to-plaintext"));

    let _ = std::fs::remove_dir_all(&root);
}

fn fresh_test_root(tag: &str) -> PathBuf {
    let seq = TEST_ROOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "augmem-rekey-{tag}-{}-{}-{}",
        std::process::id(),
        seq,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn assert_no_tmp_files(dir: &std::path::Path) {
    let stray: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(
        stray.is_empty(),
        "unexpected leftover temp files in {}: {:?}",
        dir.display(),
        stray
    );
}

#[test]
fn cli_rekey_all_transitions_plaintext_key_passphrase_and_back() {
    let _guard = lock_rekey_cli_test();
    let root = fresh_test_root("all-modes");
    let store_dir = root.join("lifecycle.store");
    let db_file = store_dir.join("store.mdbx");
    std::fs::create_dir_all(&store_dir).unwrap();

    // Multi-table, multi-fragment (>2 pages), plus a deleted tombstone record.
    let big_val = vec![b'Z'; 9_500];
    let secret_marker = b"LIFECYCLE_TOP_SECRET_MARKER_9911";
    {
        let mut db = substrate::augmemdb::AugmemDb::open(&db_file).unwrap();
        db.put("nodes", b"k_small", secret_marker).unwrap();
        db.put("nodes", b"k_big", &big_val).unwrap();
        db.put("meta", b"k_meta", b"meta_value_42").unwrap();
        db.put("nodes", b"k_deleted", b"MUST_STAY_DELETED").unwrap();
        db.commit().unwrap();
        db.del("nodes", b"k_deleted").unwrap();
        db.commit().unwrap();
    }

    let key1 = root.join("k1.key");
    let key_stray = root.join("stray-from-plain.key");
    let pass1_file = root.join("p1.pass");
    let pass2_file = root.join("p2.pass");
    let key3 = root.join("k3.key");
    std::fs::write(&pass1_file, "alpha-passphrase-one!\n").unwrap();
    std::fs::write(&pass2_file, "beta-passphrase-two!\n").unwrap();

    // 1. Plaintext v1 -> Encrypted v2 via `augmem rekey --from-plaintext --generate-new-key`
    let out1 = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--from-plaintext",
            "--generate-new-key",
            key1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "rekey --from-plaintext failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(j1["rekeyed"], true);
    assert_eq!(j1["mode"], "plaintext-to-encrypted");
    assert_eq!(j1["format"], "augmem.dbf v2");
    assert_eq!(j1["live_records"], 3);
    let uuid1 = j1["new_store_uuid"].as_str().unwrap().to_string();
    assert_no_tmp_files(&store_dir);

    // Raw encrypted store must contain zero plaintext markers and refuse unencrypted open.
    let raw_v2 = std::fs::read(&db_file).unwrap();
    assert!(!raw_v2
        .windows(secret_marker.len())
        .any(|w| w == secret_marker));
    assert!(substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, None).is_err());

    // Refusing --from-plaintext on already-encrypted store must not create stray key file.
    let out_dup = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--from-plaintext",
            "--generate-new-key",
            key_stray.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out_dup.status.success());
    assert!(!key_stray.exists());

    // 2. Encrypted v2 (raw key) -> Encrypted v2 (Argon2id passphrase)
    let out2 = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-key-file",
            key1.to_str().unwrap(),
            "--new-passphrase-file",
            pass1_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "rekey key->passphrase failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(!String::from_utf8_lossy(&out2.stdout).contains("alpha-passphrase"));
    assert!(!String::from_utf8_lossy(&out2.stderr).contains("alpha-passphrase"));
    let j2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(j2["mode"], "rotate");
    assert_eq!(j2["old_kdf"], "raw-key-256");
    assert_eq!(j2["new_kdf"], "argon2id");
    assert_eq!(j2["old_store_uuid"], uuid1);
    let uuid2 = j2["new_store_uuid"].as_str().unwrap().to_string();
    assert_ne!(uuid2, uuid1);
    assert_no_tmp_files(&store_dir);

    // Old raw key MUST be rejected after swap; new passphrase reads every record byte-exact.
    let k1_src = substrate::crypto::KeySource::from_key_file(&key1).unwrap();
    let p1_src = substrate::crypto::KeySource::from_passphrase_file(&pass1_file).unwrap();
    assert!(
        substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&k1_src)).is_err()
    );
    {
        let ro =
            substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&p1_src)).unwrap();
        assert_eq!(
            ro.get("nodes", b"k_small").as_deref(),
            Some(&secret_marker[..])
        );
        assert_eq!(
            ro.get("nodes", b"k_big").as_deref(),
            Some(big_val.as_slice())
        );
        assert_eq!(
            ro.get("meta", b"k_meta").as_deref(),
            Some(&b"meta_value_42"[..])
        );
        assert!(ro.get("nodes", b"k_deleted").is_none());
    }

    // 3. Encrypted v2 (passphrase 1) -> Encrypted v2 (passphrase 2)
    let out3 = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-passphrase-file",
            pass1_file.to_str().unwrap(),
            "--new-passphrase-file",
            pass2_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out3.status.success(),
        "rekey pass1->pass2 failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let j3: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_ne!(j3["new_store_uuid"], uuid2);
    assert!(
        substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&p1_src)).is_err()
    );
    assert_no_tmp_files(&store_dir);

    // 4. Encrypted v2 (passphrase 2) -> Plaintext v1 (`--to-plaintext`, rekey back)
    let out4 = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-passphrase-file",
            pass2_file.to_str().unwrap(),
            "--to-plaintext",
        ])
        .output()
        .unwrap();
    assert!(
        out4.status.success(),
        "rekey --to-plaintext failed: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    let j4: serde_json::Value = serde_json::from_slice(&out4.stdout).unwrap();
    assert_eq!(j4["rekeyed"], true);
    assert_eq!(j4["mode"], "encrypted-to-plaintext");
    assert_eq!(j4["format"], "augmem.dbf v1");
    assert_eq!(j4["live_records"], 3);
    assert_no_tmp_files(&store_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Old passphrase must be rejected on plaintext store; unencrypted open reads exact records.
    let p2_src = substrate::crypto::KeySource::from_passphrase_file(&pass2_file).unwrap();
    assert!(
        substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&p2_src)).is_err()
    );
    {
        let ro = substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, None).unwrap();
        assert_eq!(
            ro.get("nodes", b"k_small").as_deref(),
            Some(&secret_marker[..])
        );
        assert_eq!(
            ro.get("nodes", b"k_big").as_deref(),
            Some(big_val.as_slice())
        );
        assert_eq!(
            ro.get("meta", b"k_meta").as_deref(),
            Some(&b"meta_value_42"[..])
        );
        assert!(ro.get("nodes", b"k_deleted").is_none());
    }

    // 5. Re-encrypt v1 plaintext -> v2 raw key again to confirm full reversible cycle
    assert!(augmem_cmd()
        .args(["keygen", "--out", key3.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let out5 = augmem_cmd()
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--from-plaintext",
            "--new-key-file",
            key3.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out5.status.success());
    let k3_src = substrate::crypto::KeySource::from_key_file(&key3).unwrap();
    let ro =
        substrate::augmemdb::AugmemDb::open_readonly_with_key(&db_file, Some(&k3_src)).unwrap();
    assert_eq!(
        ro.get("nodes", b"k_small").as_deref(),
        Some(&secret_marker[..])
    );
    assert_eq!(
        ro.get("nodes", b"k_big").as_deref(),
        Some(big_val.as_slice())
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cli_rekey_exclusive_flock_and_failure_safety() {
    let _guard = lock_rekey_cli_test();
    let root = fresh_test_root("flock-safety");
    let store_dir = root.join("locked.store");
    let db_file = store_dir.join("store.mdbx");
    std::fs::create_dir_all(&store_dir).unwrap();

    let key1 = root.join("k1.key");
    let key2 = root.join("k2.key");
    let key_stray = root.join("stray.key");
    assert!(augmem_cmd()
        .args(["keygen", "--out", key1.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(augmem_cmd()
        .args(["keygen", "--out", key2.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());

    // 1. Plaintext store locked by live writer: --from-plaintext MUST fail closed,
    //    leave store byte-identical, and leave 0 temp/stray key files.
    {
        let mut live_writer = substrate::augmemdb::AugmemDb::open(&db_file).unwrap();
        live_writer
            .put("nodes", b"n1", b"LOCKED_PLAIN_VAL")
            .unwrap();
        live_writer.commit().unwrap();
        let before = std::fs::read(&db_file).unwrap();

        let out = augmem_cmd()
            .args([
                "rekey",
                "--store",
                store_dir.to_str().unwrap(),
                "--from-plaintext",
                "--generate-new-key",
                key_stray.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "must refuse locked plaintext store");
        assert!(
            !key_stray.exists(),
            "locked preflight must not generate stray key"
        );
        assert_eq!(std::fs::read(&db_file).unwrap(), before);
        assert_no_tmp_files(&store_dir);
    }

    // Encrypt once unlocked.
    let k1_src = substrate::crypto::KeySource::from_key_file(&key1).unwrap();
    substrate::augmemdb::AugmemDb::encrypt_store(&db_file, &k1_src).unwrap();

    // 2. Encrypted v2 store locked by live writer: BOTH v2->v2 rotate AND --to-plaintext
    //    MUST fail closed leaving store byte-identical and 0 temp files.
    {
        let _live_enc_writer =
            substrate::augmemdb::AugmemDb::open_with_key(&db_file, Some(&k1_src)).unwrap();
        let before = std::fs::read(&db_file).unwrap();

        let out_rot = augmem_cmd()
            .args([
                "rekey",
                "--store",
                store_dir.to_str().unwrap(),
                "--old-key-file",
                key1.to_str().unwrap(),
                "--new-key-file",
                key2.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out_rot.status.success(), "must refuse locked v2 rotate");
        assert_eq!(std::fs::read(&db_file).unwrap(), before);
        assert_no_tmp_files(&store_dir);

        let out_dec = augmem_cmd()
            .args([
                "rekey",
                "--store",
                store_dir.to_str().unwrap(),
                "--old-key-file",
                key1.to_str().unwrap(),
                "--to-plaintext",
            ])
            .output()
            .unwrap();
        assert!(
            !out_dec.status.success(),
            "must refuse locked --to-plaintext"
        );
        assert_eq!(std::fs::read(&db_file).unwrap(), before);
        assert_no_tmp_files(&store_dir);
    }

    // 3. Invalid flag combinations and wrong old key on --to-plaintext fail closed cleanly.
    let before = std::fs::read(&db_file).unwrap();
    for bad_args in [
        vec![
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--from-plaintext",
            "--to-plaintext",
        ],
        vec![
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-key-file",
            key1.to_str().unwrap(),
            "--to-plaintext",
            "--new-key-file",
            key2.to_str().unwrap(),
        ],
        vec![
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-key-file",
            key2.to_str().unwrap(),
            "--to-plaintext",
        ],
    ] {
        let out = augmem_cmd().args(&bad_args).output().unwrap();
        assert!(!out.status.success(), "expected failure for {:?}", bad_args);
        assert_eq!(std::fs::read(&db_file).unwrap(), before);
        assert_no_tmp_files(&store_dir);
    }

    let _ = std::fs::remove_dir_all(&root);
}
