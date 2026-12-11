#[cfg(test)]
pub(crate) mod db2_store_tests {
    use super::*;
    use crate::augmemdb::db2_legacy::{tmp, LegacyModel};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    fn fresh_dir(name: &str) -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "db2-store-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn mk(st: &mut Store, title: &str, content: &str, ns: &str, now: i64) -> Node {
        // Distinct save attempts for the same fact retain its validity interval.
        // Creation time is transport metadata; valid_from is semantic identity.
        let mut node = Node::new(st.alloc_ids(1), title, content, ns, Class::Memory, "test", now);
        node.valid_from = 0;
        node
    }

    /// The /save flow for a client with NO idempotency key: dedup decides, ONE commit_delta on insert,
    /// and NO discard_staged on Existing (nothing was staged).
    fn save_dedup(st: &mut Store, node: &Node) -> (u64, bool) {
        match st.put_node_dedup(node).unwrap() {
            DedupOutcome::Inserted(id) => {
                st.commit_delta(10_000).unwrap();
                (id, false)
            }
            DedupOutcome::Existing(id) => (id, true),
        }
    }

    /// Flip one byte inside the LAST data page whose payload contains `needle` (breaks its CRC, keeps
    /// the directory entry, so a plain `get` says "absent" and a strict get says "unreadable").
    pub(crate) fn corrupt_last_data_page_containing(file: &Path, needle: &[u8]) {
        use crate::augmemdb::{page_decode, PAGE_LEN, T_DATA};
        let mut all = std::fs::read(file).unwrap();
        let mut hit = None;
        for (i, pg) in all.chunks(PAGE_LEN).enumerate() {
            if let Some((t, _, _, _, payload)) = page_decode(pg) {
                if t == T_DATA && payload.windows(needle.len()).any(|w| w == needle) {
                    hit = Some(i);
                }
            }
        }
        let i = hit.expect("no data page contains the needle");
        all[i * PAGE_LEN + 100] ^= 0xFF;
        std::fs::write(file, all).unwrap();
    }

    #[test]
    fn db2_c1_a_store_written_by_the_pre_patch_format_opens_reads_and_continues() {
        let (dir, file) = tmp("legacy-store");
        let now = 1_800_000_000i64;
        let n1 = Node::new(1, "First", "legacy body one", "project/legacy", Class::Memory, "test", now);
        let n2 = Node::new(2, "Second", "legacy body two", "project/legacy", Class::Memory, "test", now + 1);
        let mut m = LegacyModel::new();
        m.put("nodes", &1u64.to_be_bytes(), &serde_json::to_vec(&n1).unwrap());
        m.put("nodes", &2u64.to_be_bytes(), &serde_json::to_vec(&n2).unwrap());
        m.put("meta", b"change_stamp", &7u64.to_le_bytes());
        m.put("meta", b"wire-save:legacy", b"{\"id\":2}");
        m.commit();
        m.put("meta", b"change_stamp", &8u64.to_le_bytes());
        m.commit_delta(); // the live store's steady state: a v2 superblock with a delta chain
        std::fs::write(&file, &m.bytes).unwrap();
        let before = std::fs::read(&file).unwrap();

        Store::check_native_path(&dir).unwrap();
        let mut st = Store::open_native(&dir).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), before, "opening an intact pre-patch store must not write");
        assert_eq!(st.next_id(), 3);
        assert_eq!(st.change_stamp().unwrap(), 8);
        assert_eq!(st.get_node(1).unwrap().unwrap().title, "First");
        assert_eq!(st.get_node(2).unwrap().unwrap().content, "legacy body two");
        assert_eq!(st.get_raw_strict("meta", b"wire-save:legacy").unwrap().as_deref(), Some(&b"{\"id\":2}"[..]));
        assert!(!st.is_poisoned());

        // continue: the stamp keeps counting from the old value, in the same sealed commit as the node
        let n3 = Node::new(st.alloc_ids(1), "Third", "new body", "project/legacy", Class::Memory, "test", now + 2);
        st.put_node(&n3).unwrap();
        st.commit_delta(10_000).unwrap();
        assert_eq!(st.change_stamp().unwrap(), 9);
        // legacy rows are NOT covered by the opt-in dedup index (documented limit): same content inserts
        let again = mk(&mut st, "First", "legacy body one", "project/legacy", now + 3);
        assert_eq!(st.put_node_dedup(&again).unwrap(), DedupOutcome::Inserted(again.id));
        st.commit_delta(10_000).unwrap();
        drop(st);

        let snap = Store::open_native_readonly_file(&file).unwrap();
        assert_eq!(snap.change_stamp().unwrap(), 10);
        assert_eq!(snap.node_ids().unwrap(), vec![1, 2, 3, 4]);
        drop(snap);
        let st = Store::open_native(&dir).unwrap();
        assert_eq!(st.next_id(), 5);
        assert_eq!(st.get_node(3).unwrap().unwrap().title, "Third");
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c2_retry_after_a_lost_ack_without_an_idempotency_key_leaves_one_node() {
        let dir = fresh_dir("lost-ack");
        let mut st = Store::open_native(&dir).unwrap();
        let a = mk(&mut st, "t", "the body", "project/db2", 1);
        let (id, dup) = save_dedup(&mut st, &a);
        assert!(!dup);
        drop(st); // the commit was durable; the process dies before the client reads the reply
        let mut st = Store::open_native(&dir).unwrap();
        let b = mk(&mut st, "t", "the body", "project/db2", 2); // the retry: fresh id, same save
        let (id2, dup2) = save_dedup(&mut st, &b);
        assert!(dup2, "the retry must be answered from the dedup record");
        assert_eq!(id2, id);
        assert_eq!(st.node_ids().unwrap(), vec![id], "exactly one node");
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c2b_crash_before_the_commit_loses_node_and_dedup_record_together() {
        let dir = fresh_dir("crash-before-commit");
        let probe;
        {
            let mut st = Store::open_native(&dir).unwrap();
            let a = mk(&mut st, "t", "body", "project/db2", 1);
            probe = a.clone();
            assert_eq!(st.put_node_dedup(&a).unwrap(), DedupOutcome::Inserted(a.id));
            assert_eq!(st.existing_node_for(&a).unwrap(), Some(a.id), "visible inside the staged batch");
            // killed before commit_delta
        }
        let mut st = Store::open_native(&dir).unwrap();
        assert!(st.node_ids().unwrap().is_empty());
        assert_eq!(st.existing_node_for(&probe).unwrap(), None, "the dedup record vanished with the node");
        let b = mk(&mut st, "t", "body", "project/db2", 2);
        let (id, dup) = save_dedup(&mut st, &b);
        assert!(!dup);
        assert_eq!(st.node_ids().unwrap(), vec![id]);
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c3_dedup_does_not_cross_owner_spaces_or_titles_and_retries_still_dedupe() {
        // [D6 with the key fix] the dedup slot is per FULL identity, so space B / another title cannot
        // overwrite space A's slot and break A's retry.
        let dir = fresh_dir("dedup-identity");
        let mut st = Store::open_native(&dir).unwrap();
        let mut a = mk(&mut st, "title", "same body", "project/a", 1);
        a.owner_space = Some("space-a".into());
        assert_eq!(st.put_node_dedup(&a).unwrap(), DedupOutcome::Inserted(a.id));
        st.commit_delta(10_000).unwrap();
        let mut b = mk(&mut st, "title", "same body", "project/a", 2);
        b.owner_space = Some("space-b".into());
        assert_eq!(st.put_node_dedup(&b).unwrap(), DedupOutcome::Inserted(b.id), "must not return space-a's id");
        let c = mk(&mut st, "other title", "same body", "project/a", 3);
        assert_eq!(st.put_node_dedup(&c).unwrap(), DedupOutcome::Inserted(c.id));
        let d = mk(&mut st, "title", "same body", "project/other-ns", 4);
        assert_eq!(st.put_node_dedup(&d).unwrap(), DedupOutcome::Inserted(d.id));
        st.commit_delta(10_000).unwrap();
        // retries of each identity find their own row, in any order
        let mut b2 = mk(&mut st, "title", "same body", "project/a", 5);
        b2.owner_space = Some("space-b".into());
        assert_eq!(st.put_node_dedup(&b2).unwrap(), DedupOutcome::Existing(b.id));
        let mut a2 = mk(&mut st, "title", "same body", "project/a", 6);
        a2.owner_space = Some("space-a".into());
        assert_eq!(st.put_node_dedup(&a2).unwrap(), DedupOutcome::Existing(a.id));
        let c2 = mk(&mut st, "other title", "same body", "project/a", 7);
        assert_eq!(st.put_node_dedup(&c2).unwrap(), DedupOutcome::Existing(c.id));
        assert_eq!(st.node_ids().unwrap(), vec![a.id, b.id, c.id, d.id]);
        // a deleted row no longer dedupes: the same save may be stored again
        assert!(st.delete_node(a.id).unwrap());
        st.commit_delta(10_000).unwrap();
        assert_eq!(st.existing_node_for(&a2).unwrap(), None);
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c4_dedup_reports_an_unreadable_target_row_instead_of_inserting_a_duplicate() {
        let dir = fresh_dir("dedup-corrupt");
        let mut st = Store::open_native(&dir).unwrap();
        let a = mk(&mut st, "t", "unique-body-xyz", "project/a", 1);
        assert_eq!(st.put_node_dedup(&a).unwrap(), DedupOutcome::Inserted(a.id));
        st.commit_delta(10_000).unwrap();
        corrupt_last_data_page_containing(&dir.join("store.mdbx"), b"unique-body-xyz");
        assert!(st.get_node(a.id).is_err(), "corrupt nodes must not masquerade as missing rows");
        let b = mk(&mut st, "t", "unique-body-xyz", "project/a", 2);
        assert!(st.put_node_dedup(&b).is_err(), "unreadable original: error, not a silent duplicate");
        assert_eq!(st.node_ids().unwrap(), vec![a.id], "nothing was staged");
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c5_put_node_dedup_keeps_the_write_path_refusals_and_error_classes_are_distinct() {
        let dir = fresh_dir("refusals");
        let mut st = Store::open_native(&dir).unwrap();
        let secret = Node::new(st.alloc_ids(1), "t", "k", "project/a", Class::Secret, "test", 1);
        let e = st.put_node_dedup(&secret).unwrap_err();
        assert!(matches!(e, StoreError::SecretRefused));
        assert!(e.is_refusal() && !e.is_transient());
        let titleless = Node::new(st.alloc_ids(1), "  ", "body", "project/a", Class::Memory, "test", 1);
        let e = st.put_node_dedup(&titleless).unwrap_err();
        assert!(matches!(e, StoreError::TitleRequired));
        assert!(e.is_refusal() && !e.is_transient());
        assert!(st.node_ids().unwrap().is_empty());
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();

        assert!(StoreError::Busy("x".into()).is_transient());
        assert!(!StoreError::Busy("x".into()).is_refusal());
        assert!(StoreError::Busy("native open: x".into()).to_string().starts_with("busy: "));
        for e in [
            StoreError::Backend("disk".into()),
            StoreError::Codec("bad".into()),
            StoreError::NotOurStore,
            StoreError::FormatMismatch { found: 2, expected: 1 },
        ] {
            assert!(!e.is_refusal() && !e.is_transient(), "{e} is server-side, never a 4xx");
        }
        for e in [
            StoreError::SecretRefused,
            StoreError::TitleRequired,
            StoreError::BlockLocked(1),
            StoreError::LockedNode { id: 1 },
        ] {
            assert!(e.is_refusal() && !e.is_transient(), "{e}");
        }
    }

    #[test]
    fn db2_c6_the_change_stamp_never_resets_to_one() {
        // healthy path: identical to the old behaviour (absent -> 1, then +1 per commit, both commit kinds)
        let dir = fresh_dir("stamp-healthy");
        {
            let mut st = Store::open_native(&dir).unwrap();
            assert_eq!(st.change_stamp().unwrap(), 0);
            st.put_raw("meta", b"k", b"v").unwrap();
            st.commit().unwrap();
            assert_eq!(st.change_stamp().unwrap(), 1);
            st.put_raw("meta", b"k", b"v2").unwrap();
            st.commit_delta(10_000).unwrap();
            assert_eq!(st.change_stamp().unwrap(), 2);
            st.commit_delta(10_000).unwrap(); // an empty commit still bumps
            assert_eq!(st.change_stamp().unwrap(), 3);
        }
        {
            let st = Store::open_native(&dir).unwrap();
            assert_eq!(st.change_stamp().unwrap(), 3, "stable across restart");
        }
        std::fs::remove_dir_all(&dir).unwrap();

        // A previously healthy handle also refuses a corrupted stamp; no invented floor.
        let dir = fresh_dir("stamp-floor");
        let mut st = Store::open_native(&dir).unwrap();
        st.put_raw("meta", b"k", b"v").unwrap();
        st.commit().unwrap();
        assert!(st.change_stamp().unwrap() > 0);
        corrupt_last_data_page_containing(&dir.join("store.mdbx"), b"change_stamp");
        assert!(st.get_raw_strict("meta", b"change_stamp").is_err(), "setup: the stamp page is unreadable");
        st.put_raw("meta", b"k2", b"v2").unwrap();
        assert!(st.commit().is_err(), "corrupt persisted stamp must refuse the commit");
        assert!(st.get_raw_strict("meta", b"change_stamp").is_err(), "corruption must remain visible");
        drop(st);
        std::fs::remove_dir_all(&dir).unwrap();

        // no floor (a restart onto an unreadable stamp page): fail closed, never fabricate
        let dir = fresh_dir("stamp-nofloor");
        {
            let mut st = Store::open_native(&dir).unwrap();
            st.put_raw("meta", b"k", b"v").unwrap();
            st.commit().unwrap();
        }
        corrupt_last_data_page_containing(&dir.join("store.mdbx"), b"change_stamp");
        let mut st = Store::open_native(&dir).unwrap();
        st.put_raw("meta", b"k2", b"v2").unwrap();
        assert!(st.commit().is_err(), "a corrupt stamp must fail the commit, not reset to 1");
        st.discard_staged().unwrap();
        drop(st);
        std::fs::remove_dir_all(&dir).unwrap();

        // wrong-length stamp row (never written by any commit): same fail-closed rule, no floor
        let dir = fresh_dir("stamp-badlen");
        let mut st = Store::open_native(&dir).unwrap();
        st.put_raw("meta", b"change_stamp", b"abc").unwrap();
        assert!(st.commit().is_err());
        st.discard_staged().unwrap();
        drop(st);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn db2_c7_busy_open_is_transient_and_open_native_wait_retries_until_release() {
        let dir = fresh_dir("busy");
        let holder = Store::open_native(&dir).unwrap();
        match Store::open_native(&dir) {
            Err(e) => {
                assert!(matches!(e, StoreError::Busy(_)), "got {e}");
                assert!(e.is_transient() && !e.is_refusal());
            }
            Ok(_) => panic!("a second writer must be refused"),
        }
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let releaser = std::thread::spawn(move || {
            rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(150));
            drop(holder);
        });
        tx.send(()).unwrap();
        let t0 = Instant::now();
        let st = match Store::open_native_wait(&dir, Duration::from_secs(10)) {
            Ok(s) => s,
            Err(e) => panic!("lock released within the window, got {e}"),
        };
        releaser.join().unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(50), "it really waited");
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c8_readonly_snapshot_open_rides_out_a_torn_superblock_read_but_not_real_corruption() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = fresh_dir("torn-sb-read");
        {
            let mut st = Store::open_native(&dir).unwrap();
            st.put_raw("meta", b"k", b"v").unwrap();
            st.commit().unwrap();
        }
        let file = dir.join("store.mdbx");
        let good = std::fs::read(&file).unwrap();
        let page0 = good[..4096].to_vec();
        let mut torn = good.clone();
        for b in &mut torn[..4096] {
            *b = 0xAB;
        }
        std::fs::write(&file, &torn).unwrap();
        let (f2, restore) = (file.clone(), page0.clone());
        let fixer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let mut f = std::fs::OpenOptions::new().write(true).open(&f2).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&restore).unwrap();
        });
        let snap = match Store::open_native_readonly_file(&file) {
            Ok(s) => s,
            Err(e) => panic!("a transient torn read must be retried, got {e}"),
        };
        fixer.join().unwrap();
        assert_eq!(snap.get_raw("meta", b"k").unwrap().as_deref(), Some(&b"v"[..]));
        drop(snap);
        // permanent corruption still errors, as Backend (not Busy), after the bounded retries
        std::fs::write(&file, &torn).unwrap();
        let t0 = Instant::now();
        match Store::open_native_readonly_file(&file) {
            Err(StoreError::Backend(_)) => {}
            Err(e) => panic!("wrong error class: {e}"),
            Ok(_) => panic!("a store with a destroyed superblock must not open read-only"),
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "retries are bounded");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c9_discard_staged_never_hands_out_the_id_of_an_unreadable_row() {
        // [regression: scan_max_id] without ENGRAM_STREAM the old scan iterated decodable rows only, so an
        // undecodable node's id could be re-issued and overwrite it.
        let dir = fresh_dir("next-id");
        let mut st = Store::open_native(&dir).unwrap();
        for i in 1..=3u64 {
            let body = format!("c{i}-unique-body-{i}");
            st.put_node(&Node::new(i, "t", body, "ns/a", Class::Memory, "test", 1)).unwrap();
        }
        st.commit().unwrap();
        corrupt_last_data_page_containing(&dir.join("store.mdbx"), b"c3-unique-body-3");
        assert_eq!(st.alloc_ids(100), 4);
        st.put_node(&Node::new(50, "t", "staged", "ns/a", Class::Memory, "test", 1)).unwrap();
        st.discard_staged().unwrap();
        assert_eq!(st.next_id(), 4, "directory max (3) + 1: id 3 is unreadable but NOT free");
        drop(st);
        let st = Store::open_native(&dir).unwrap();
        assert_eq!(st.next_id(), 4);
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db2_c10_a_polling_reader_is_served_between_two_sync_commits() {
        // The store mutex is held across the whole two-sync commit. A blocking lock() waiter must still get
        // through between commits. Bounds are deliberately loose (this is a starvation canary, not a
        // benchmark); the measured wait profile is printed for the receipt.
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};
        let dir = fresh_dir("lock-fairness");
        let store = Arc::new(Mutex::new(Store::open_native(&dir).unwrap()));
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (s, stop) = (Arc::clone(&store), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut i = 0u64;
                let mut commit_time = Duration::ZERO;
                while !stop.load(Ordering::Relaxed) {
                    {
                        let mut g = s.lock().unwrap();
                        g.put_raw("meta", format!("k{i}").as_bytes(), b"v").unwrap();
                        let t = Instant::now();
                        g.commit_delta(10_000).unwrap();
                        commit_time += t.elapsed();
                    }
                    i += 1;
                    std::thread::sleep(Duration::from_micros(200));
                }
                (i, commit_time)
            })
        };
        let mut waits = Vec::new();
        for _ in 0..30 {
            let t0 = Instant::now();
            let g = store.lock().unwrap();
            let _ = g.change_stamp().unwrap();
            drop(g);
            waits.push(t0.elapsed());
            std::thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::Relaxed);
        let (commits, commit_time) = writer.join().unwrap();
        waits.sort();
        let max = *waits.last().unwrap();
        eprintln!(
            "db2_c10: {commits} commits, mean commit {:?}, reader wait p50 {:?} max {max:?}",
            commit_time / (commits.max(1) as u32),
            waits[waits.len() / 2]
        );
        assert!(commits >= 1, "the writer made progress");
        assert!(max < Duration::from_secs(5), "reader waited {max:?} for the store lock");
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn exact_dedup_preserves_provenance_navigation_and_validity() {
        let dir = fresh_dir("semantic-identity");
        let mut st = Store::open_native(&dir).unwrap();
        let a = mk(&mut st, "title", "body", "project/a", 1);
        st.put_node_dedup(&a).unwrap();
        st.commit_delta(10_000).unwrap();
        let mut same = a.clone(); same.id = st.alloc_ids(1); same.created_at = 99;
        assert_eq!(st.existing_node_for(&same).unwrap(), Some(a.id));
        for variant in 0..5 {
            let mut b = same.clone(); b.id = st.alloc_ids(1);
            match variant {
                0 => b.source = Some("different-source".into()),
                1 => b.actor = "different-actor".into(),
                2 => b.event_at = Some(42.0),
                3 => b.valid_from = 42,
                _ => b.project_navigation = Some(serde_json::from_value(serde_json::json!({"project":"augmentation-ai","git":"https://example.test/new-repo"})).unwrap()),
            }
            assert_eq!(st.existing_node_for(&b).unwrap(), None, "distinct semantic field {variant}");
            assert_eq!(st.put_node_dedup(&b).unwrap(), DedupOutcome::Inserted(b.id));
            st.commit_delta(10_000).unwrap();
        }
    }

    #[test]
    fn malformed_dedup_receipt_and_exhausted_stamp_are_errors() {
        let dir = fresh_dir("invalid-receipts");
        let mut st = Store::open_native(&dir).unwrap();
        let a = mk(&mut st, "title", "body", "project/a", 1);
        let key = Store::dedup_key(&a).unwrap();
        for bad in [b"bad".to_vec(), 0u64.to_be_bytes().to_vec()] {
            st.put_raw("meta", &key, &bad).unwrap();
            assert!(st.put_node_dedup(&a).is_err());
        }
        st.put_raw("meta", b"change_stamp", &u64::MAX.to_le_bytes()).unwrap();
        assert!(st.commit_delta(10_000).is_err());
        st.put_raw("meta", b"change_stamp", b"bad").unwrap();
        assert!(st.change_stamp().is_err());
        assert!(st.commit().is_err());
    }

    /// The release smoke first-start path: a store directory that does not exist
    /// yet, parent fsync, then `Store::open_native` (which fsyncs again and
    /// creates `store.mdbx`).
    #[test]
    fn fresh_native_store_syncs_its_parent_directory_and_opens() {
        let parent = fresh_dir("fresh-native-parent");
        std::fs::create_dir_all(&parent).unwrap();
        let store_dir = parent.join("first-start-store");
        assert!(!store_dir.exists());
        crate::augmemdb::AugmemDb::sync_parent_dir(&store_dir)
            .expect("parent of a fresh store directory must sync");
        let st = Store::open_native(&store_dir).expect("open a new native store");
        drop(st);
        assert!(store_dir.join("store.mdbx").is_file());
        let err = crate::augmemdb::AugmemDb::sync_parent_dir(&parent.join("missing").join("store.mdbx"))
            .expect_err("a missing parent is an error, never a skipped sync");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn poisoned_store_discard_reports_uncertainty_without_touching_backend() {
        struct Poisoned;
        impl Backend for Poisoned {
            fn poisoned(&self)->bool{true}
            fn get(&self,_:&str,_:&[u8])->Result<Option<Vec<u8>>>{panic!("poisoned discard must not scan")}
            fn put(&mut self,_:&str,_:&[u8],_:&[u8])->Result<()>{panic!("poisoned discard must not write")}
            fn iterate(&self,_:&str,_:&mut dyn FnMut(&[u8],&[u8])->bool)->Result<()>{panic!("poisoned discard must not scan")}
            fn commit(&mut self)->Result<()>{panic!("poisoned discard must not commit")}
            fn len(&self,_:&str)->Result<u64>{panic!("poisoned discard must not scan")}
            fn ensure_table(&mut self,_:&str)->Result<()>{panic!("poisoned discard must not write")}
            fn del(&mut self,_:&str,_:&[u8])->Result<bool>{panic!("poisoned discard must not write")}
            fn discard_staged(&mut self)->Result<()>{panic!("poisoned discard must not reopen")}
        }
        let mut store=Store {backend:Box::new(Poisoned),backend_name:"test-poisoned",next_id:5,lock_enforce:true,retrieval_dirty:Default::default(),write_hook:None};
        let error=store.discard_staged().unwrap_err().to_string();
        assert!(error.contains("cannot confirm") && error.contains("poisoned"));
        assert_eq!(store.next_id,5);
        assert!(store.is_poisoned());
    }

}
