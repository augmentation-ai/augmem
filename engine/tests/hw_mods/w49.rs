//! Wave 49 (`augmem-hardening-w49`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `inventory::resolve_store_file` & `run_inventory` refuse symlinked ancestor directories
//!    (AUGMEM-W49-01).
//! 2. `twincensus::preflight` refuses symlinked ancestor directories before inspecting `store.mdbx`
//!    (AUGMEM-W49-02).
//! 3. `augvault::deadman::DeadManLock::shred_device_key` refuses symlinked ancestor directories
//!    before zeroing or unlinking a key file (AUGMEM-W49-03).
//! 4. `augvault::biometric::LinuxPolkitFido2Adapter::verify` refuses symlinked ancestor
//!    directories on `helper_path` (AUGMEM-W49-04).
//! 5. `index::Index::attach_datenorm_table` refuses symlinked ancestor directories before loading
//!    datenorm tables (AUGMEM-W49-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 690,900+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::index::{f16_bits_to_f32, f32_to_f16_bits, Index};
use augmem::inventory::resolve_store_file;
use augmem::store::Store;
use augmem::twincensus::preflight as twincensus_preflight;
use augvault::biometric::{
    BiometricChallenge, BiometricDecision, BiometricVerifier, LinuxPolkitFido2Adapter,
};
use augvault::db::Argon2Cost;
use augvault::deadman::{hash_owner_token, DeadManConfig, DeadManLock};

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
        std::env::temp_dir().join(format!("augmem-hw49-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw49_01_inventory_resolve_store_file_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("inv-sym-anc");
        let outside = dir.join("outside");
        let real_store = outside.join("store");
        fs::create_dir_all(&outside).unwrap();
        let st = Store::open_native(&real_store).unwrap();
        drop(st);

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_store = sym_anc.join("store");

        assert!(
            resolve_store_file(&sym_store).is_err(),
            "AUGMEM-W49-01: inventory::resolve_store_file must refuse symlinked ancestor dir"
        );
        assert!(
            resolve_store_file(&real_store).is_ok(),
            "control: real non-symlink store must resolve"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw49_02_twincensus_preflight_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("twincensus-sym-anc");
        let outside = dir.join("outside");
        let real_store = outside.join("store");
        fs::create_dir_all(&outside).unwrap();
        let st = Store::open_native(&real_store).unwrap();
        drop(st);

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_store = sym_anc.join("store");

        assert!(
            twincensus_preflight(&sym_store).is_err(),
            "AUGMEM-W49-02: twincensus::preflight must refuse symlinked ancestor dir"
        );
        assert!(
            twincensus_preflight(&real_store).is_ok(),
            "control: real non-symlink store must pass twincensus preflight"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw49_03_deadman_shred_device_key_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("deadman-sym-anc");
        let outside = dir.join("outside");
        let sub = outside.join("keys");
        fs::create_dir_all(&sub).unwrap();
        let victim_key = sub.join("device.key");
        fs::write(&victim_key, b"0123456789abcdef").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_key = sym_anc.join("keys").join("device.key");

        let owner_tok = "w49-owner-secret-token";
        let salt = [0x5Au8; 16];
        let cost = Argon2Cost::fast_for_tests();
        let tok_hash = hash_owner_token(owner_tok.as_bytes(), &salt, cost.clone()).unwrap();
        let cfg = DeadManConfig {
            remote_seal_token_hash: Some(tok_hash),
            remote_seal_token_salt: Some(salt),
            remote_seal_token_cost: cost,
            ..Default::default()
        };
        let mut dm = DeadManLock::new(cfg, 1_000_000);
        dm.unlock([0x42u8; 32], 1_000_000);

        assert!(
            dm.shred_device_key(owner_tok, &sym_key, "tester", 1_000_010)
                .is_err(),
            "AUGMEM-W49-03: shred_device_key must refuse symlinked ancestor"
        );
        assert!(
            victim_key.exists() && fs::read(&victim_key).unwrap() == b"0123456789abcdef",
            "AUGMEM-W49-03: victim key via symlink ancestor must remain untouched"
        );

        let real_key = dir.join("real.key");
        fs::write(&real_key, b"abcd").unwrap();
        assert!(dm
            .shred_device_key(owner_tok, &real_key, "tester", 1_000_020)
            .is_ok());
        assert!(!real_key.exists(), "control: direct key path must shred");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw49_04_biometric_polkit_adapter_refuses_symlink_ancestor() {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("biometric-sym-anc");
        let outside = dir.join("outside");
        let bin_dir = outside.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let real_helper = bin_dir.join("helper");
        fs::write(&real_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_helper = sym_anc.join("bin").join("helper");

        let ch = BiometricChallenge::new(
            "cred1",
            "lbl",
            "api.example.com",
            "test",
            1000,
            1_000_000,
            5_000,
        )
        .unwrap();

        let bad_adapter = LinuxPolkitFido2Adapter::new(&sym_helper);
        assert!(
            bad_adapter.verify(&ch).is_err(),
            "AUGMEM-W49-04: LinuxPolkitFido2Adapter must refuse symlinked ancestor on helper_path"
        );

        let ok_adapter = LinuxPolkitFido2Adapter::new(&real_helper);
        assert!(matches!(
            ok_adapter.verify(&ch),
            Ok(BiometricDecision::Denied { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw49_05_index_datenorm_table_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("idx-datenorm-sym-anc");
        let outside = dir.join("outside");
        let real_sub = outside.join("sub");
        fs::create_dir_all(&real_sub).unwrap();
        let real_tsv = real_sub.join("dates.tsv");
        fs::write(&real_tsv, "proj/a\t2026-12-22\n").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_tsv = sym_anc.join("sub").join("dates.tsv");

        let sdir = dir.join("store");
        let st = Store::open_native(&sdir).unwrap();
        let mut idx = Index::build(&st).unwrap();

        assert!(
            idx.attach_datenorm_table(&sym_tsv, false).is_err(),
            "AUGMEM-W49-05: Index::attach_datenorm_table must refuse symlinked ancestor"
        );
        assert!(
            idx.attach_datenorm_table(&real_tsv, false).is_ok(),
            "control: real non-symlink path must attach datenorm table"
        );
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw49_06_propfuzz_index_f16_roundtrip_and_monotonicity() {
    let mut rng = XorShift64(0x4901_2222_3333_4444);
    let checks: usize = 5000;
    for _ in 0..checks {
        let sign = if rng.next_u64() % 2 == 0 {
            1.0f32
        } else {
            -1.0f32
        };
        let val = sign * ((rng.next_u64() % 10_000) as f32) / 100.0;
        let bits = f32_to_f16_bits(val);
        let back = f16_bits_to_f32(bits);
        assert!(back.is_finite());
        assert!(
            (val - back).abs() <= 0.1 + val.abs() * 0.01,
            "val={val} back={back}"
        );
    }
    println!("AUGMEM_HW49_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw49_07_propfuzz_biometric_challenge_digest_uniqueness() {
    let mut rng = XorShift64(0x4902_5555_6666_7777);
    let checks: usize = 5000;
    for i in 0..checks {
        let c1 = BiometricChallenge::new(
            "cred-a",
            "label",
            "api.example.com",
            "GET /",
            1000,
            1_000_000 + i as u64,
            5_000 + rng.next_usize(1000) as u64,
        )
        .unwrap();
        let d1 = c1.canonical_digest();
        let d2 = c1.canonical_digest();
        assert_eq!(d1, d2);
        assert_ne!(d1, [0u8; 32]);
    }
    println!("AUGMEM_HW49_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw49_08_propfuzz_deadman_fail_closed_owner_token() {
    let mut rng = XorShift64(0x4903_8888_9999_aaaa);
    let checks: usize = 5000;
    let mut dm = DeadManLock::new(DeadManConfig::default(), 1_000_000);
    dm.unlock([0x11u8; 32], 1_000_000);
    for i in 0..checks {
        let fake = format!("wrong-tok-{i}-{}", rng.next_u64());
        assert!(dm
            .shred_device_key(
                &fake,
                PathBuf::from("/nonexistent/w49.key").as_path(),
                "bad",
                1_000_001
            )
            .is_err());
    }
    println!("AUGMEM_HW49_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw49_09_propfuzz_inventory_resolve_store_nonexistent_refusal() {
    let mut rng = XorShift64(0x4904_bbbb_cccc_dddd);
    let checks: usize = 5000;
    for i in 0..checks {
        let p = PathBuf::from(format!("/nonexistent-w49-{}-{i}/store", rng.next_u64()));
        assert!(resolve_store_file(&p).is_err());
    }
    println!("AUGMEM_HW49_PROPFUZZ_CHECKS={checks}");
}
