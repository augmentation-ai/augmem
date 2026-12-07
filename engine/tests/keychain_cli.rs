use std::path::Path;
use std::process::Command;

fn augmem_cmd(kc_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_augmem"));
    for k in [
        "AUGMEM_KEY_FILE",
        "AUGMEM_PASSPHRASE_FILE",
        "AUGMEM_PASSPHRASE",
        "AUGMEM_KEYCHAIN",
        "AUGMEM_OLD_KEY_FILE",
        "AUGMEM_OLD_PASSPHRASE_FILE",
        "AUGMEM_OLD_PASSPHRASE",
        "AUGMEM_OLD_KEYCHAIN",
        "AUGMEM_NEW_KEY_FILE",
        "AUGMEM_NEW_PASSPHRASE_FILE",
        "AUGMEM_NEW_PASSPHRASE",
        "AUGMEM_NEW_KEYCHAIN",
    ] {
        cmd.env_remove(k);
    }
    cmd.env("AUGMEM_KEYCHAIN_DIR", kc_dir);
    cmd
}

#[test]
fn cli_keychain_encrypt_rekey_migrate_and_pending_crash_recovery() {
    let root = std::env::temp_dir().join(format!(
        "augmem-keychain-cli-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let store_dir = root.join("kc.store");
    let store_file = store_dir.join("store.mdbx");
    let kc_dir = root.join("keychain");
    let exported_key = root.join("exported.key");
    std::fs::create_dir_all(&store_dir).unwrap();

    // 1. Seed a plaintext v1 store (using `meta` table so `version` index scan passes cleanly).
    {
        let mut db = substrate::augmemdb::AugmemDb::open(&store_file).unwrap();
        db.put("meta", b"doc1", b"KEYCHAIN_E2E_SECRET_ALPHA")
            .unwrap();
        db.put("meta", b"doc2", b"KEYCHAIN_E2E_SECRET_BETA")
            .unwrap();
        db.commit().unwrap();
    }

    // 2. Mutual exclusion: --keychain + --key-file must exit 2 before mutating anything.
    let bad_combo = augmem_cmd(&kc_dir)
        .args([
            "encrypt-store",
            "--store",
            store_dir.to_str().unwrap(),
            "--keychain",
            "--key-file",
            exported_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_combo.status.code(), Some(2));

    // 3. Encrypt plaintext store directly into OS keychain sandbox.
    let out_enc = augmem_cmd(&kc_dir)
        .args([
            "encrypt-store",
            "--store",
            store_dir.to_str().unwrap(),
            "--keychain",
        ])
        .output()
        .unwrap();
    assert!(
        out_enc.status.success(),
        "encrypt-store --keychain failed: {}",
        String::from_utf8_lossy(&out_enc.stderr)
    );
    let enc_json: serde_json::Value = serde_json::from_slice(&out_enc.stdout).unwrap();
    assert_eq!(enc_json["encrypted"], true);
    assert_eq!(enc_json["live_records"], 2);
    assert_eq!(enc_json["keychain"]["backend"], "sandbox-keychain");
    assert_eq!(
        enc_json["keychain"]["service"],
        substrate::keychain::KEYCHAIN_SERVICE
    );
    let account = enc_json["keychain"]["account"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(account.starts_with("store:"));
    let uuid_1 = enc_json["store_uuid"].as_str().unwrap().to_string();

    // Ensure key bytes never appear in stdout/stderr and store/keychain files are 0600/0700.
    let slot_file = kc_dir.join(
        format!("{}__{account}.key", substrate::keychain::KEYCHAIN_SERVICE).replace(':', "_"),
    );
    let k1_hex = std::fs::read_to_string(&slot_file)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(k1_hex.len(), 64);
    assert!(!String::from_utf8_lossy(&out_enc.stdout).contains(&k1_hex));
    assert!(!String::from_utf8_lossy(&out_enc.stderr).contains(&k1_hex));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&store_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&kc_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&slot_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 4. Open encrypted store via CLI using --keychain (`augmem version --store ... --keychain`).
    let out_ver = augmem_cmd(&kc_dir)
        .args([
            "version",
            "--store",
            store_dir.to_str().unwrap(),
            "--keychain",
        ])
        .output()
        .unwrap();
    assert!(
        out_ver.status.success(),
        "version --keychain failed: {}",
        String::from_utf8_lossy(&out_ver.stderr)
    );

    // 5. Two-phase keychain -> keychain rotation (`rekey --old-keychain --new-keychain`).
    let out_rk1 = augmem_cmd(&kc_dir)
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-keychain",
            "--new-keychain",
        ])
        .output()
        .unwrap();
    assert!(
        out_rk1.status.success(),
        "rekey keychain->keychain failed: {}",
        String::from_utf8_lossy(&out_rk1.stderr)
    );
    let rk1_json: serde_json::Value = serde_json::from_slice(&out_rk1.stdout).unwrap();
    assert_eq!(rk1_json["rekeyed"], true);
    let uuid_2 = rk1_json["new_store_uuid"].as_str().unwrap().to_string();
    assert_ne!(uuid_1, uuid_2);
    let k2_hex = std::fs::read_to_string(&slot_file)
        .unwrap()
        .trim()
        .to_string();
    assert_ne!(k1_hex, k2_hex);
    assert!(!String::from_utf8_lossy(&out_rk1.stdout).contains(&k2_hex));

    // 6. Simulate crash right after atomic rename and before slot promotion:
    //    put k2 into `:pending` and overwrite primary with stale k1, then run CLI `--keychain`!
    let pending_file = kc_dir.join(
        format!(
            "{}__{account}:pending.key",
            substrate::keychain::KEYCHAIN_SERVICE
        )
        .replace(':', "_"),
    );
    std::fs::write(&pending_file, format!("{k2_hex}\n")).unwrap();
    std::fs::write(&slot_file, format!("{k1_hex}\n")).unwrap();

    let out_rec = augmem_cmd(&kc_dir)
        .args([
            "version",
            "--store",
            store_dir.to_str().unwrap(),
            "--keychain",
        ])
        .output()
        .unwrap();
    assert!(
        out_rec.status.success(),
        "post-crash :pending recovery failed: {}",
        String::from_utf8_lossy(&out_rec.stderr)
    );
    assert!(
        !pending_file.exists(),
        ":pending slot must be deleted after recovery"
    );
    assert_eq!(
        std::fs::read_to_string(&slot_file).unwrap().trim(),
        k2_hex,
        "primary slot must be promoted to recovered key"
    );

    // 7. Migrate keychain -> key file (`rekey --old-keychain --generate-new-key`),
    //    then migrate key file -> keychain (`rekey --old-key-file --new-keychain`).
    let out_rk2 = augmem_cmd(&kc_dir)
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-keychain",
            "--generate-new-key",
            exported_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_rk2.status.success(),
        "rekey keychain->file failed: {}",
        String::from_utf8_lossy(&out_rk2.stderr)
    );
    assert!(
        !slot_file.exists(),
        "old keychain slot must be removed after migrating out to key file"
    );

    let out_rk3 = augmem_cmd(&kc_dir)
        .args([
            "rekey",
            "--store",
            store_dir.to_str().unwrap(),
            "--old-key-file",
            exported_key.to_str().unwrap(),
            "--new-keychain",
        ])
        .output()
        .unwrap();
    assert!(
        out_rk3.status.success(),
        "rekey file->keychain failed: {}",
        String::from_utf8_lossy(&out_rk3.stderr)
    );
    assert!(slot_file.exists());

    // Final read verification via KeyProvider
    let provider = substrate::keychain::OsKeychainProvider::with_backend(std::sync::Arc::new(
        substrate::keychain::FileSandboxKeychainBackend::new(kc_dir.clone()).unwrap(),
    ));
    let final_key = substrate::crypto::KeyProvider::load_key(&provider, &store_file).unwrap();
    let ro = substrate::augmemdb::AugmemDb::open_readonly_with_key(&store_file, Some(&final_key))
        .unwrap();
    assert_eq!(
        ro.get("meta", b"doc1").as_deref(),
        Some(&b"KEYCHAIN_E2E_SECRET_ALPHA"[..])
    );
    assert_eq!(
        ro.get("meta", b"doc2").as_deref(),
        Some(&b"KEYCHAIN_E2E_SECRET_BETA"[..])
    );

    // Help text documents --keychain flags cleanly
    let out_help = augmem_cmd(&kc_dir)
        .args(["rekey", "--help"])
        .output()
        .unwrap();
    assert!(out_help.status.success());
    assert!(String::from_utf8_lossy(&out_help.stdout).contains("--old-keychain"));
    assert!(String::from_utf8_lossy(&out_help.stdout).contains("--new-keychain"));

    let _ = std::fs::remove_dir_all(&root);
}
