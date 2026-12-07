// v0.2.0 per-page AEAD encryption at rest tests (`augmem.dbf v2`).
//
// Covers:
//   - Raw-key & Argon2id passphrase roundtrips (put, multi-frag, del, commit, commit_delta,
//     discard_staged, fold, compact, readonly refresh)
//   - Zero plaintext leakage on disk (raw bytes scan)
//   - Tamper matrix: data bitflip, page swap (page_id AAD), cross-store transplant (store_uuid AAD),
//     pre-compaction page transplant, dir page bitflip, generation replay/tamper, superblock
//     preamble/wrap/body bitflips (fail-closed, zero plaintext fallback)
//   - v1 backwards-compat + silent-downgrade refusal + atomic `encrypt_store` migration
//   - Power-loss image enumeration (PreBarrier / PostBarrierOldSb / PostBarrierNewSb) for both
//     encrypted `commit()` and encrypted `commit_delta()`, plus `FaultOp` injection
//   - `Store` + `wire.rs` readonly-snapshot cipher isolation

#[cfg(test)]
mod aead_v2_tests {
    use super::db2_legacy::{rows, tmp};
    use super::*;
    use crate::crypto::{KeySource, MAGIC_AEAD};
    use std::io::ErrorKind;

    fn test_key(seed: u8) -> KeySource {
        KeySource::raw_key([seed; 32])
    }

    fn fast_passphrase(s: &[u8]) -> KeySource {
        KeySource::passphrase_with_params(s, 4096, 1, 1).unwrap()
    }

    #[test]
    fn aead_roundtrip_put_del_commit_delta_compact_refresh_raw_key() {
        let (root, p) = tmp("aead-roundtrip");
        let key = test_key(0x11);
        let big: Vec<u8> = (0..12_500u32).map(|i| ((i * 31) % 251) as u8).collect();
        {
            let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
            assert!(db.is_encrypted());
            db.put("nodes", b"k1", b"alpha-secret").unwrap();
            db.put("nodes", b"k2", b"beta-secret").unwrap();
            db.put("blobs", b"big", &big).unwrap();
            db.commit().unwrap();

            // Delta commit + delete
            db.put("nodes", b"k3", b"gamma-delta").unwrap();
            assert!(db.del("nodes", b"k2").unwrap());
            db.commit_delta(100).unwrap();

            // Staged write discarded cleanly
            db.put("nodes", b"k4", b"uncommitted-discard").unwrap();
            assert!(db.get("nodes", b"k4").is_some());
            db.discard_staged().unwrap();
            assert_eq!(db.get("nodes", b"k4"), None);
            assert_eq!(db.get("nodes", b"k3"), Some(b"gamma-delta".to_vec()));
        }

        // Operational preflight accepts encrypted v2 superblock
        AugmemDb::check_operational_header(&p).unwrap();

        // Readonly reader adopts subsequent encrypted delta commit via refresh()
        let mut reader = AugmemDb::open_readonly_with_key(&p, Some(&key)).unwrap();
        assert_eq!(reader.get("nodes", b"k1"), Some(b"alpha-secret".to_vec()));
        assert_eq!(reader.get("nodes", b"k2"), None);
        assert_eq!(reader.get("nodes", b"k3"), Some(b"gamma-delta".to_vec()));
        assert_eq!(reader.get("blobs", b"big"), Some(big.clone()));

        {
            let mut w = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
            w.put("nodes", b"k5", b"refreshed-row").unwrap();
            w.commit_delta(100).unwrap();
        }
        assert_eq!(reader.get("nodes", b"k5"), None);
        assert_eq!(reader.refresh().unwrap(), 1);
        assert_eq!(reader.get("nodes", b"k5"), Some(b"refreshed-row".to_vec()));
        drop(reader);

        // Compact rotates store_uuid and preserves all live rows byte-exact
        let mut w = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
        let old_uuid = *w.cipher_handle().unwrap().store_uuid();
        let rep = w.compact(&root.join("compact.tmp")).unwrap();
        assert_eq!(rep.live_records, 4);
        let new_uuid = *w.cipher_handle().unwrap().store_uuid();
        assert_ne!(old_uuid, new_uuid, "compact must rotate store_uuid");
        drop(w);

        let reopened = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
        assert_eq!(reopened.get("nodes", b"k1"), Some(b"alpha-secret".to_vec()));
        assert_eq!(reopened.get("nodes", b"k2"), None);
        assert_eq!(reopened.get("nodes", b"k3"), Some(b"gamma-delta".to_vec()));
        assert_eq!(reopened.get("nodes", b"k5"), Some(b"refreshed-row".to_vec()));
        assert_eq!(reopened.get("blobs", b"big"), Some(big));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_argon2id_passphrase_roundtrip_and_wrong_key_refused() {
        let (root, p) = tmp("aead-argon2");
        let pass = fast_passphrase(b"top-secret-passphrase-2026");
        {
            let mut db = AugmemDb::open_with_key(&p, Some(&pass)).unwrap();
            db.put("secrets", b"token", b"vault-record-payload")
                .unwrap();
            db.commit().unwrap();
        }

        // Missing key refused
        let err = AugmemDb::open(&p).err().expect("missing key must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Wrong passphrase refused
        let wrong_pass = fast_passphrase(b"wrong-passphrase");
        let err = AugmemDb::open_with_key(&p, Some(&wrong_pass))
            .err()
            .expect("wrong passphrase must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Wrong key mode (raw key on passphrase store) refused
        let wrong_mode = test_key(0x55);
        let err = AugmemDb::open_with_key(&p, Some(&wrong_mode))
            .err()
            .expect("raw key on passphrase store must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Right passphrase succeeds
        let db = AugmemDb::open_with_key(&p, Some(&pass)).unwrap();
        assert_eq!(
            db.get("secrets", b"token"),
            Some(b"vault-record-payload".to_vec())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_zero_plaintext_leakage_on_disk() {
        let (root, p) = tmp("aead-no-leak");
        let key = test_key(0x22);
        let secret_table = "PRIVATE_TABLE_9981";
        let secret_key = b"SENSITIVE_KEY_7731";
        let secret_val = b"TOP_SECRET_MEMORY_PLAINTEXT_MUST_NEVER_APPEAR_ON_DISK";
        {
            let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
            db.put(secret_table, secret_key, secret_val).unwrap();
            db.commit().unwrap();
            db.put(secret_table, b"DELTA_KEY_5521", b"DELTA_SECRET_PAYLOAD_9999")
                .unwrap();
            db.commit_delta(100).unwrap();
        }
        let raw = std::fs::read(&p).unwrap();
        assert_eq!(&raw[0..4], &MAGIC_AEAD);
        for needle in [
            secret_table.as_bytes(),
            secret_key.as_slice(),
            secret_val.as_slice(),
            b"DELTA_KEY_5521".as_slice(),
            b"DELTA_SECRET_PAYLOAD_9999".as_slice(),
        ] {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle),
                "plaintext leaked on disk!"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_tamper_bitflip_page_swap_cross_store_and_pre_compact_transplant_rejected() {
        let (root, p_a) = tmp("aead-tamper-a");
        let p_b = root.join("store_b.mdbx");
        let key = test_key(0x33);

        {
            let mut a = AugmemDb::open_with_key(&p_a, Some(&key)).unwrap();
            a.put("nodes", b"rowA", b"payload-for-row-A").unwrap();
            a.put("nodes", b"rowB", b"payload-for-row-B").unwrap();
            a.commit().unwrap();
        }
        let raw_a_orig = std::fs::read(&p_a).unwrap();
        let page1_a_before_compact = raw_a_orig[PAGE_LEN..2 * PAGE_LEN].to_vec();

        // 1. Ciphertext bitflip in page 1 (rowA) -> AEAD failure
        {
            let mut tampered = raw_a_orig.clone();
            tampered[PAGE_LEN + 200] ^= 0x80;
            let p_flip = root.join("flip.mdbx");
            std::fs::write(&p_flip, &tampered).unwrap();
            let db = AugmemDb::open_with_key(&p_flip, Some(&key)).unwrap();
            let err = db
                .try_get("nodes", b"rowA")
                .expect_err("bitflip must fail AEAD");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(db.get("nodes", b"rowA"), None);
            assert_eq!(db.get("nodes", b"rowB"), Some(b"payload-for-row-B".to_vec()));
        }

        // 2. Page swap within the SAME store (copy page 2 over page 1) -> AAD page_id mismatch
        {
            let mut swapped = raw_a_orig.clone();
            let page2 = raw_a_orig[2 * PAGE_LEN..3 * PAGE_LEN].to_vec();
            swapped[PAGE_LEN..2 * PAGE_LEN].copy_from_slice(&page2);
            let p_swap = root.join("swap.mdbx");
            std::fs::write(&p_swap, &swapped).unwrap();
            let db = AugmemDb::open_with_key(&p_swap, Some(&key)).unwrap();
            let err = db
                .try_get("nodes", b"rowA")
                .expect_err("page swap must fail AAD page_id check");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }

        // 3. Cross-store page transplant (SAME master key, DIFFERENT store_uuid) -> AAD mismatch
        {
            let mut b = AugmemDb::open_with_key(&p_b, Some(&key)).unwrap();
            b.put("nodes", b"rowA", b"attacker-row-from-store-B")
                .unwrap();
            b.commit().unwrap();
            drop(b);
            let raw_b = std::fs::read(&p_b).unwrap();
            let mut transplanted = raw_a_orig.clone();
            transplanted[PAGE_LEN..2 * PAGE_LEN].copy_from_slice(&raw_b[PAGE_LEN..2 * PAGE_LEN]);
            let p_xplant = root.join("xplant.mdbx");
            std::fs::write(&p_xplant, &transplanted).unwrap();
            let db = AugmemDb::open_with_key(&p_xplant, Some(&key)).unwrap();
            let err = db
                .try_get("nodes", b"rowA")
                .expect_err("cross-store transplant must fail store_uuid AAD");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }

        // 4. Pre-compaction page transplant (same path & master key after compact()) -> rejected
        {
            let mut a = AugmemDb::open_with_key(&p_a, Some(&key)).unwrap();
            a.compact(&root.join("compact.tmp")).unwrap();
            drop(a);
            let mut post_compact = std::fs::read(&p_a).unwrap();
            post_compact[PAGE_LEN..2 * PAGE_LEN].copy_from_slice(&page1_a_before_compact);
            std::fs::write(&p_a, &post_compact).unwrap();
            let db = AugmemDb::open_with_key(&p_a, Some(&key)).unwrap();
            let err = db
                .try_get("nodes", b"rowA")
                .expect_err("pre-compaction page transplant must fail rotated store_uuid/DEK");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_tamper_dir_page_superblock_and_generation_replay_rejected() {
        let (root, p) = tmp("aead-dir-gen");
        let key = test_key(0x44);

        {
            let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
            db.put("nodes", b"k1", b"v1").unwrap();
            db.commit().unwrap();
        }
        let commit1_bytes = std::fs::read(&p).unwrap();

        {
            let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
            db.put("nodes", b"k2", b"v2").unwrap();
            db.commit().unwrap();
        }
        let commit2_bytes = std::fs::read(&p).unwrap();

        // 1. Corrupt last page (committed T_DIR page) -> open fails closed
        {
            let mut bad_dir = commit2_bytes.clone();
            let last_page = bad_dir.len() - PAGE_LEN;
            bad_dir[last_page + 64] ^= 0xFF;
            let p_dir = root.join("baddir.mdbx");
            std::fs::write(&p_dir, &bad_dir).unwrap();
            let err = AugmemDb::open_with_key(&p_dir, Some(&key))
                .err()
                .expect("tampered T_DIR must refuse open");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }

        // 2. Generation tamper in T_DIR header -> AAD fails closed
        {
            let mut bad_gen = commit2_bytes.clone();
            let last_page = bad_gen.len() - PAGE_LEN;
            bad_gen[last_page + 8] ^= 0x01;
            let p_gen = root.join("badgen.mdbx");
            std::fs::write(&p_gen, &bad_gen).unwrap();
            let err = AugmemDb::open_with_key(&p_gen, Some(&key))
                .err()
                .expect("generation-mutated T_DIR must refuse open");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }

        // 3. Superblock generation replay on live reader refresh() -> rejected (returns 0)
        {
            let p_replay = root.join("replay.mdbx");
            std::fs::write(&p_replay, &commit2_bytes).unwrap();
            let mut reader = AugmemDb::open_readonly_with_key(&p_replay, Some(&key)).unwrap();
            assert_eq!(reader.get("nodes", b"k2"), Some(b"v2".to_vec()));
            // Overwrite page 0 with older commit 1 superblock + append dummy page so len > commit_end
            let mut replayed = commit2_bytes.clone();
            replayed[..PAGE_LEN].copy_from_slice(&commit1_bytes[..PAGE_LEN]);
            replayed.extend_from_slice(&vec![0u8; PAGE_LEN]);
            std::fs::write(&p_replay, &replayed).unwrap();
            assert_eq!(
                reader.refresh().unwrap(),
                0,
                "refresh must reject older superblock generation replay"
            );
            assert_eq!(reader.get("nodes", b"k2"), Some(b"v2".to_vec()));
        }

        // 4. Superblock tampering across EVERY region fails closed (zero plaintext fallback)
        for &offset in &[0usize, 4, 5, 6, 12, 40, 60, 90, 124, 140, 200, 4095] {
            let mut bad_sb = commit2_bytes.clone();
            bad_sb[offset] ^= 0x01;
            let p_sb = root.join(format!("badsb-{offset}.mdbx"));
            std::fs::write(&p_sb, &bad_sb).unwrap();
            assert!(
                AugmemDb::open_with_key(&p_sb, Some(&key)).is_err(),
                "superblock tamper at byte {offset} must fail closed"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_v1_backwards_compat_and_encrypt_store_atomic_migration() {
        let (root, p) = tmp("aead-migrate");
        let big: Vec<u8> = (0..10_000u32).map(|i| (i % 239) as u8).collect();
        {
            let mut db = AugmemDb::open(&p).unwrap();
            assert!(!db.is_encrypted());
            db.put("nodes", b"live1", b"MIGRATE_SECRET_ALPHA").unwrap();
            db.put("nodes", b"dead1", b"DEAD_VALUE_SHOULD_VANISH")
                .unwrap();
            db.put("blobs", b"big", &big).unwrap();
            db.commit().unwrap();
            db.put("nodes", b"live1", b"MIGRATE_SECRET_OVERWRITTEN")
                .unwrap();
            assert!(db.del("nodes", b"dead1").unwrap());
            db.commit_delta(100).unwrap();
        }

        let key = test_key(0x66);
        // Opening an unencrypted v1 store WITH a key refuses silent plaintext downgrade
        let err = AugmemDb::open_with_key(&p, Some(&key))
            .err()
            .expect("key on v1 plaintext store must refuse silent downgrade");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        // Encrypt-store refuses while writer lock is held
        {
            let _held = AugmemDb::open(&p).unwrap();
            let err = AugmemDb::encrypt_store(&p, &key)
                .expect_err("encrypt_store must refuse while writer holds lock");
            assert_eq!(err.kind(), ErrorKind::WouldBlock);
        }

        // Atomic offline migration succeeds
        let rep = AugmemDb::encrypt_store(&p, &key).unwrap();
        assert_eq!(rep.live_records, 2);
        assert_eq!(rep.kdf, "raw-key-256");

        // Re-running encrypt_store on already-encrypted store refuses cleanly
        let err = AugmemDb::encrypt_store(&p, &key)
            .expect_err("already-encrypted store must refuse encrypt_store");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);

        // Zero plaintext remains on disk
        let raw = std::fs::read(&p).unwrap();
        assert_eq!(&raw[0..4], &MAGIC_AEAD);
        for needle in [
            b"MIGRATE_SECRET_ALPHA".as_slice(),
            b"MIGRATE_SECRET_OVERWRITTEN".as_slice(),
            b"DEAD_VALUE_SHOULD_VANISH".as_slice(),
        ] {
            assert!(!raw.windows(needle.len()).any(|w| w == needle));
        }

        // Unauthenticated open refuses; authenticated open reads exact migrated rows
        assert_eq!(
            AugmemDb::open(&p).err().unwrap().kind(),
            ErrorKind::PermissionDenied
        );
        let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
        assert!(db.is_encrypted());
        assert_eq!(db.len(), 2);
        assert_eq!(
            db.get("nodes", b"live1"),
            Some(b"MIGRATE_SECRET_OVERWRITTEN".to_vec())
        );
        assert_eq!(db.get("nodes", b"dead1"), None);
        assert_eq!(db.get("blobs", b"big"), Some(big));

        // Subsequent encrypted writes work cleanly
        db.put("nodes", b"post-migrate", b"works").unwrap();
        db.commit().unwrap();
        drop(db);
        let db2 = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
        assert_eq!(db2.get("nodes", b"post-migrate"), Some(b"works".to_vec()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_powerloss_images_and_fault_injection_recover_to_n_or_n_plus_1() {
        let key = test_key(0x77);
        for delta in [false, true] {
            let (root, p) = tmp(if delta {
                "aead-pl-delta"
            } else {
                "aead-pl-full"
            });
            {
                let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
                for i in 0u64..15 {
                    db.put("t", &i.to_be_bytes(), &vec![i as u8; 4500]).unwrap();
                }
                db.commit().unwrap();
            }
            let before = std::fs::read(&p).unwrap();
            let state_n = rows(&AugmemDb::open_with_key(&p, Some(&key)).unwrap(), "t");

            {
                let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
                db.put("t", &100u64.to_be_bytes(), &vec![0xAA; 4600])
                    .unwrap();
                db.put("t", &3u64.to_be_bytes(), &vec![0xBB; 5200]).unwrap();
                assert!(db.del("t", &4u64.to_be_bytes()).unwrap());
                if delta {
                    db.commit_delta(1000).unwrap();
                } else {
                    db.commit().unwrap();
                }
            }
            let after = std::fs::read(&p).unwrap();
            let state_n1 = rows(&AugmemDb::open_with_key(&p, Some(&key)).unwrap(), "t");
            assert_ne!(state_n, state_n1);

            let old_sb = &before[..PAGE_LEN];
            let start = before.len();
            let new_pages = (after.len() - start) / PAGE_LEN;
            let mut x: u64 = 0x5EED_CAFE | 1;
            let mut rnd = || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            };
            // Pre-barrier power-loss images (old sb + arbitrary zeroed/truncated new pages)
            for k in 0..40 {
                let mut img = after.clone();
                img[..PAGE_LEN].copy_from_slice(old_sb);
                for pg in 0..new_pages {
                    if rnd() % 2 == 0 {
                        let o = start + pg * PAGE_LEN;
                        img[o..o + PAGE_LEN].fill(0);
                    }
                }
                let cut = start + (rnd() as usize % (new_pages + 1)) * PAGE_LEN;
                img.truncate(cut);
                let img_p = root.join(format!("img-{k}.mdbx"));
                std::fs::write(&img_p, &img).unwrap();
                let got = rows(&AugmemDb::open_with_key(&img_p, Some(&key)).unwrap(), "t");
                assert_eq!(got, state_n, "pre-barrier image must recover exact state N");
            }
            // Post-barrier old SB -> exact state N
            let mut post_old = after.clone();
            post_old[..PAGE_LEN].copy_from_slice(old_sb);
            let p_old = root.join("post-old.mdbx");
            std::fs::write(&p_old, &post_old).unwrap();
            assert_eq!(
                rows(&AugmemDb::open_with_key(&p_old, Some(&key)).unwrap(), "t"),
                state_n
            );
            // Post-barrier new SB -> exact state N+1
            let p_new = root.join("post-new.mdbx");
            std::fs::write(&p_new, &after).unwrap();
            assert_eq!(
                rows(&AugmemDb::open_with_key(&p_new, Some(&key)).unwrap(), "t"),
                state_n1
            );

            // Fault injection on BarrierSync poisons handle and leaves old seal intact
            {
                let mut db = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
                db.put("t", &777u64.to_be_bytes(), b"barrier-fail").unwrap();
                db.health.plan.fail = Some((FaultOp::BarrierSync, 1));
                assert!(db.commit().is_err());
                assert!(db.is_poisoned());
                assert!(db.put("t", &778u64.to_be_bytes(), b"blocked").is_err());
            }
            let recovered = AugmemDb::open_with_key(&p, Some(&key)).unwrap();
            assert_eq!(recovered.get("t", &777u64.to_be_bytes()), None);
            assert_eq!(rows(&recovered, "t"), state_n1);

            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn aead_store_and_readonly_snapshot_cipher_isolation() {
        let (root, _) = tmp("aead-store-snap");
        let store_dir = root.join("enc.store");
        let key = test_key(0x88);
        let mut st = crate::store::Store::open_native_with_key(&store_dir, Some(&key)).unwrap();
        assert!(st.is_encrypted());
        let n = crate::node::Node::new(
            1,
            "Encrypted note",
            "ISOLATED_ENCRYPTED_STORE_SECRET_CONTENT",
            "user/private",
            crate::node::Class::Memory,
            "test",
            1_700_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();

        // Background readonly snapshot reuses in-process Arc<PageCipher> (wire.rs pattern)
        let snap_path = st.snapshot_path().unwrap();
        let snap_cipher = st.snapshot_cipher();
        assert!(snap_cipher.is_some());
        let snapshot =
            crate::store::Store::open_native_readonly_file_with_cipher(&snap_path, snap_cipher)
                .unwrap();
        assert!(snapshot.is_encrypted());
        let loaded = snapshot.get_node(1).unwrap().unwrap();
        assert_eq!(loaded.content, "ISOLATED_ENCRYPTED_STORE_SECRET_CONTENT");

        // Index build works seamlessly over encrypted readonly snapshot
        let ix = crate::index::Index::build(&snapshot).unwrap();
        assert!(ix.n_docs() >= 1);

        // Zero plaintext on disk
        let raw = std::fs::read(&snap_path).unwrap();
        assert!(!raw
            .windows(b"ISOLATED_ENCRYPTED_STORE_SECRET_CONTENT".len())
            .any(|w| w == b"ISOLATED_ENCRYPTED_STORE_SECRET_CONTENT"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
