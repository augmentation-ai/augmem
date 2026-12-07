use std::path::PathBuf;
use std::process::Command;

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
    let root = std::env::temp_dir().join(format!(
        "augmem-rekey-cli-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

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
    assert!(String::from_utf8_lossy(&out_help.stdout).contains("augmem rekey"));

    let _ = std::fs::remove_dir_all(&root);
}
