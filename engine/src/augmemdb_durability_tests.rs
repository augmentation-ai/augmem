// Durability tests for the store file format (augmemdb.rs).
//
// Everything here is #[cfg(test)], plain #[test], std only, and uses unique temp dirs under
// std::env::temp_dir() (pid + counter); nothing touches a live store. Tests marked [regression] check behaviour
// that differs from the earlier write path on purpose. They read private items of augmemdb.rs
// (`health`, `dir`, `DirEnt`, `Record`, `page_encode`, `super_page`, `FaultOp`, `FaultPlan`), so they are compiled
// as part of that module; Part A0 is `pub(crate)` so the store.rs tests can reuse it.
//
// Covered:
//   backward-compat open test of a store written by the earlier (v1) format ........ A1 (byte-identical), A2, C1
//   replay-order equivalence on old logs + big values whole (D3) ................. A3, A3b
//   fault injection at every write-path step incl. the poisoned path ............ B1..B11
//   retry after lost ack -> a single node (dedup opt-in) ......................... C2, C3, C4
//   concurrent reader not starved by the two-sync commit ......................... A7 (file level), C10 (store lock)

// =====================================================================================================================
// PART A0: the pre-patch writer, re-implemented over the UNTOUCHED primitives (pub(crate) so store.rs can use it)
// =====================================================================================================================
#[cfg(test)]
pub(crate) mod db2_legacy {
    use super::*;

    pub(crate) fn tmp(name: &str) -> (PathBuf, PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "db2-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("store.mdbx");
        (root, p)
    }

    pub(crate) fn rows(db: &AugmemDb, table: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut r = db.rows_of(table);
        r.sort();
        r
    }

    /// What the earlier (v1) put / del / commit / commit_delta wrote, byte for byte, but built in memory from
    /// the primitives the patch does not touch (`page_encode`, `DirEnt::entry_bytes`, `Record::encode`,
    /// `super_page`, `super_page_v2`). It never calls AugmemDb's write path, so
    /// `patched file == model.bytes` proves the patched writer still emits the old format, and
    /// `AugmemDb::open(model.bytes)` proves the patched reader still opens files the old code wrote.
    /// Only layouts the live system produces are modelled (non-empty directory; the old stale-dir_start
    /// quirk after an emptied directory is deliberately not reproduced).
    pub(crate) struct LegacyModel {
        pub(crate) bytes: Vec<u8>,
        next_seq: u64,
        commits: u64,
        dir: HashMap<(String, Vec<u8>), DirEnt>,
        delta: HashMap<(String, Vec<u8>), Option<DirEnt>>,
        dir_start: u64,
        base_end: u64,
    }

    impl LegacyModel {
        pub(crate) fn new() -> Self {
            LegacyModel {
                bytes: super_page(0, 0, 1, 0),
                next_seq: 1,
                commits: 0,
                dir: HashMap::new(),
                delta: HashMap::new(),
                dir_start: 0,
                base_end: PAGE_LEN as u64,
            }
        }

        pub(crate) fn put(&mut self, table: &str, key: &[u8], value: &[u8]) {
            let blob = Record {
                table: table.to_string(),
                key: key.to_vec(),
                value: value.to_vec(),
            }
            .encode();
            let seq = self.next_seq;
            self.next_seq += 1;
            let page_idx = (self.bytes.len() / PAGE_LEN) as u32;
            let usable = PAGE_LEN - 32;
            let nfrags = blob.len().div_ceil(usable).max(1) as u16;
            for chunk in blob.chunks(usable) {
                self.bytes
                    .extend_from_slice(&page_encode(T_DATA, seq, 0, nfrags, chunk));
            }
            let e = DirEnt { page: page_idx, nfrags, seq: seq as u32, page_gen: 0 };
            self.dir.insert((table.to_string(), key.to_vec()), e);
            self.delta.insert((table.to_string(), key.to_vec()), Some(e));
        }

        pub(crate) fn del(&mut self, table: &str, key: &[u8]) {
            assert!(
                self.dir.remove(&(table.to_string(), key.to_vec())).is_some(),
                "model del of an absent key"
            );
            let mut payload = Vec::new();
            payload.extend_from_slice(&(table.len() as u32).to_le_bytes());
            payload.extend_from_slice(table.as_bytes());
            payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
            payload.extend_from_slice(key);
            let seq = self.next_seq;
            self.next_seq += 1;
            self.bytes
                .extend_from_slice(&page_encode(T_DEL, seq, 0, 1, &payload));
            self.delta.insert((table.to_string(), key.to_vec()), None);
        }

        pub(crate) fn commit(&mut self) {
            let seq = self.next_seq;
            self.next_seq += 1;
            self.bytes
                .extend_from_slice(&page_encode(T_COMMIT, seq, 0, 0, &seq.to_le_bytes()));
            let at = self.bytes.len() as u64;
            let dir_start = if self.dir.is_empty() { 0 } else { at };
            if !self.dir.is_empty() {
                let usable = PAGE_LEN - 32;
                let mut ents: Vec<(&(String, Vec<u8>), &DirEnt)> = self.dir.iter().collect();
                ents.sort_by_key(|(_, e)| e.seq);
                let mut payload: Vec<u8> = Vec::new();
                let mut out: Vec<u8> = Vec::new();
                for ((t, k), e) in ents {
                    let eb = DirEnt::entry_bytes(t.as_bytes(), k, e);
                    if payload.len() + eb.len() > usable {
                        out.extend_from_slice(&page_encode(T_DIR, 0, 0, 0, &payload));
                        payload.clear();
                    }
                    payload.extend_from_slice(&eb);
                }
                if !payload.is_empty() {
                    out.extend_from_slice(&page_encode(T_DIR, 0, 0, 0, &payload));
                }
                self.bytes.extend_from_slice(&out);
            }
            let new_end = self.bytes.len() as u64;
            let sb = super_page(dir_start, new_end, self.next_seq, self.commits + 1);
            self.bytes[..PAGE_LEN].copy_from_slice(&sb);
            self.commits += 1;
            if dir_start > 0 {
                self.dir_start = dir_start;
            }
            self.base_end = new_end;
            self.delta.clear();
        }

        pub(crate) fn commit_delta(&mut self) {
            assert!(
                !self.delta.is_empty() && self.dir_start != 0 && self.base_end != 0,
                "model covers the real delta path only"
            );
            let seq = self.next_seq;
            self.next_seq += 1;
            self.bytes
                .extend_from_slice(&page_encode(T_COMMIT, seq, 0, 0, &seq.to_le_bytes()));
            let delta_start = self.bytes.len() as u64;
            let usable = PAGE_LEN - 32;
            let mut ents: Vec<(&(String, Vec<u8>), &Option<DirEnt>)> = self.delta.iter().collect();
            ents.sort_by(|a, b| a.0.cmp(b.0));
            let mut payload: Vec<u8> = Vec::new();
            let mut out: Vec<u8> = Vec::new();
            for ((t, k), e) in ents {
                let ent = e.unwrap_or(DirEnt { page: 0, nfrags: 0, seq: 0, page_gen: 0 });
                let eb = DirEnt::entry_bytes(t.as_bytes(), k, &ent);
                if payload.len() + eb.len() > usable {
                    out.extend_from_slice(&page_encode(T_DIR, 0, 0, 0, &payload));
                    payload.clear();
                }
                payload.extend_from_slice(&eb);
            }
            if !payload.is_empty() {
                out.extend_from_slice(&page_encode(T_DIR, 0, 0, 0, &payload));
            }
            self.bytes.extend_from_slice(&out);
            let delta_end = self.bytes.len() as u64;
            let sb = super_page_v2(&SuperBlock {
                base_start: self.dir_start,
                base_end: self.base_end,
                next_seq: self.next_seq,
                commits: self.commits + 1,
                delta: Some((delta_start, delta_end)),
                archive: None,
            });
            self.bytes[..PAGE_LEN].copy_from_slice(&sb);
            self.commits += 1;
            // like the old writer: the delta stays (it is cumulative), base_end / dir_start unchanged
        }
    }
}

// =====================================================================================================================
// PART A: backward compatibility, replay equivalence, small API tests, reader-vs-commit
// =====================================================================================================================
#[cfg(test)]
mod db2_compat_tests {
    use super::db2_legacy::{rows, tmp, LegacyModel};
    use super::*;
    use std::time::{Duration, Instant};

    fn put2(m: &mut LegacyModel, db: &mut AugmemDb, t: &str, k: &[u8], v: &[u8]) {
        m.put(t, k, v);
        db.put(t, k, v).unwrap();
    }

    fn del2(m: &mut LegacyModel, db: &mut AugmemDb, t: &str, k: &[u8]) {
        m.del(t, k);
        assert!(db.del(t, k).unwrap());
    }

    #[test]
    fn db2_a1_patched_writer_emits_files_byte_identical_to_the_pre_patch_format() {
        let (root, p) = tmp("golden");
        let mut m = LegacyModel::new();
        let mut db = AugmemDb::open(&p).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), m.bytes, "fresh file");

        // commit 1: full. small rows, a 3-page row, an overwrite and a delete in the same window.
        for i in 0u64..40 {
            put2(&mut m, &mut db, "nodes", &i.to_be_bytes(), &vec![i as u8; 50 + i as usize * 41]);
        }
        put2(&mut m, &mut db, "nodes", &100u64.to_be_bytes(), &vec![0xAB; 9000]);
        put2(&mut m, &mut db, "meta", b"change_stamp", &1u64.to_le_bytes());
        put2(&mut m, &mut db, "nodes", &3u64.to_be_bytes(), b"overwritten in the same window");
        del2(&mut m, &mut db, "nodes", &5u64.to_be_bytes());
        m.commit();
        db.commit().unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), m.bytes, "full commit");

        // commit 2: delta (v2 superblock).
        put2(&mut m, &mut db, "nodes", &200u64.to_be_bytes(), &vec![7u8; 5000]);
        put2(&mut m, &mut db, "meta", b"change_stamp", &2u64.to_le_bytes());
        del2(&mut m, &mut db, "nodes", &6u64.to_be_bytes());
        m.commit_delta();
        db.commit_delta(10_000).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), m.bytes, "first delta commit");

        // commit 3: second (cumulative) delta.
        put2(&mut m, &mut db, "nodes", &201u64.to_be_bytes(), b"second delta row");
        put2(&mut m, &mut db, "nodes", &200u64.to_be_bytes(), &vec![8u8; 4100]);
        m.commit_delta();
        db.commit_delta(10_000).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), m.bytes, "second delta commit");

        // commit 4: fold (full commit re-bases and writes a v1 superblock again).
        m.commit();
        db.fold().unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), m.bytes, "fold");

        // commit 5: delta on top of the re-based chain.
        put2(&mut m, &mut db, "nodes", &300u64.to_be_bytes(), b"after fold");
        m.commit_delta();
        db.commit_delta(10_000).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), m.bytes, "delta after fold");
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a2_files_written_by_the_pre_patch_code_open_read_and_continue() {
        for use_delta in [false, true] {
            let (root, p) = tmp(if use_delta { "legacy-v2" } else { "legacy-v1" });
            let mut m = LegacyModel::new();
            for i in 0u64..25 {
                m.put("nodes", &i.to_be_bytes(), &vec![i as u8; 300]);
            }
            m.put("nodes", &90u64.to_be_bytes(), &vec![9u8; 10_000]);
            m.commit();
            if use_delta {
                m.put("nodes", &1u64.to_be_bytes(), b"changed after base");
                m.del("nodes", &2u64.to_be_bytes());
                m.commit_delta();
            }
            std::fs::write(&p, &m.bytes).unwrap();

            let mut want: Vec<(Vec<u8>, Vec<u8>)> = (0u64..25)
                .map(|i| (i.to_be_bytes().to_vec(), vec![i as u8; 300]))
                .collect();
            want.push((90u64.to_be_bytes().to_vec(), vec![9u8; 10_000]));
            if use_delta {
                want.retain(|(k, _)| k.as_slice() != 2u64.to_be_bytes().as_slice());
                for (k, v) in want.iter_mut() {
                    if k.as_slice() == 1u64.to_be_bytes().as_slice() {
                        *v = b"changed after base".to_vec();
                    }
                }
            }
            want.sort();

            let before = std::fs::read(&p).unwrap();
            AugmemDb::check_operational_header(&p).unwrap();
            // 1. read-only open sees everything and writes nothing
            {
                let ro = AugmemDb::open_readonly(&p).unwrap();
                assert_eq!(rows(&ro, "nodes"), want);
            }
            assert_eq!(std::fs::read(&p).unwrap(), before, "open_readonly must not touch the file");
            // 2. a writer open of an intact store is the lazy path: no replay, no truncate, no rewrite
            let mut db = AugmemDb::open(&p).unwrap();
            assert_eq!(rows(&db, "nodes"), want);
            assert_eq!(std::fs::read(&p).unwrap(), before, "open of an intact pre-patch store must not rewrite it");
            assert!(!db.is_poisoned());
            // 3. continue with the patched code, both commit kinds
            db.put("nodes", &500u64.to_be_bytes(), b"new row").unwrap();
            db.commit_delta(10_000).unwrap();
            db.put("nodes", &501u64.to_be_bytes(), b"another").unwrap();
            db.commit().unwrap();
            drop(db);
            let db = AugmemDb::open(&p).unwrap();
            assert_eq!(db.count_of("nodes") as usize, want.len() + 2);
            for (k, v) in &want {
                assert_eq!(db.get("nodes", k).as_deref(), Some(v.as_slice()));
            }
            assert_eq!(db.get("nodes", &500u64.to_be_bytes()), Some(b"new row".to_vec()));
            assert_eq!(db.get("nodes", &501u64.to_be_bytes()), Some(b"another".to_vec()));
            drop(db);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn db2_a3_replay_of_pre_patch_logs_equals_the_lazy_open_and_keeps_big_values_whole() {
        // [regression: D3] in the earlier (v1) replay every replayed DirEnt gets nfrags = 1 (v1 pages carry frag = 0), so
        // 2-page values come back truncated after a replay recovery, and the chain written next makes
        // that permanent.
        let (root, p) = tmp("replay-equiv");
        let mut m = LegacyModel::new();
        for i in 0u64..12 {
            m.put("t", &i.to_be_bytes(), &vec![i as u8 + 1; 6000 + i as usize]); // 2 pages each
        }
        m.commit();
        m.put("t", &3u64.to_be_bytes(), &vec![0xEE; 9000]); // overwrite across windows
        m.del("t", &4u64.to_be_bytes());
        m.put("t", &50u64.to_be_bytes(), b"small");
        m.commit();
        m.del("t", &5u64.to_be_bytes()); // window 3 sealed by a DELTA commit
        m.put("t", &51u64.to_be_bytes(), &vec![0x42; 12_000]);
        m.commit_delta();
        std::fs::write(&p, &m.bytes).unwrap();
        let lazy = {
            let db = AugmemDb::open_readonly(&p).unwrap();
            rows(&db, "t")
        };
        assert_eq!(lazy.len(), 12, "12 rows - 2 deleted + 2 new");
        {
            let mut f = OpenOptions::new().write(true).open(&p).unwrap();
            f.write_all(&vec![0u8; PAGE_LEN]).unwrap(); // lose the superblock: open() must replay
            f.sync_all().unwrap();
        }
        assert!(AugmemDb::check_operational_header(&p).is_err(), "the operational gate refuses; this is the offline recovery path");
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(rows(&db, "t"), lazy, "replay must rebuild exactly the state the superblock described");
        drop(db);
        let db = AugmemDb::open(&p).unwrap(); // the upgrade wrote a chain: this open is lazy
        assert_eq!(rows(&db, "t"), lazy, "and it stays whole on the next, lazy open");
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a3b_replay_applies_staged_puts_and_deletes_in_seq_order() {
        // [regression: L15 replay order] HashMap order made "last put wins" and "delete then re-create"
        // depend on hashing; all deletes ran after all puts.
        let (root, p) = tmp("replay-order");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("t", b"k", b"A").unwrap();
            db.put("t", b"k", b"B").unwrap(); // overwrite inside one commit window
            db.put("t", b"gone", b"x").unwrap();
            assert!(db.del("t", b"gone").unwrap());
            db.put("t", b"gone", b"y").unwrap(); // put AFTER delete, same window
            db.put("t", b"del", b"z").unwrap();
            assert!(db.del("t", b"del").unwrap());
            db.commit().unwrap();
        }
        {
            let mut f = OpenOptions::new().write(true).open(&p).unwrap();
            f.write_all(&vec![0u8; PAGE_LEN]).unwrap();
            f.sync_all().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"k"), Some(b"B".to_vec()), "last put wins, not hash order");
        assert_eq!(db.get("t", b"gone"), Some(b"y".to_vec()), "put after delete is kept");
        assert_eq!(db.get("t", b"del"), None, "delete after put is kept");
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a4_emptied_store_then_continued_delta_writes_reopen_cleanly() {
        // [regression: L15 unconditional dir_start] stale dir_start after an emptied directory made the
        // next commit_delta seal a base extent that is not a directory chain; the next open refused.
        let (root, p) = tmp("emptied-continue");
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", b"k", b"v").unwrap();
        db.commit().unwrap();
        assert!(db.del("nodes", b"k").unwrap());
        db.commit().unwrap(); // empty directory: superblock (0, end)
        db.put("nodes", b"k2", b"v2").unwrap();
        db.commit_delta(1000).unwrap(); // dir_start == 0 -> must fall back to a FULL commit
        assert_eq!(db.extent_info().2, 0, "re-based: no delta chain");
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", b"k"), None);
        assert_eq!(db.get("nodes", b"k2"), Some(b"v2".to_vec()));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a5_try_get_surfaces_corruption_that_get_reports_as_absent() {
        let (root, p) = tmp("try-get");
        let page = {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("meta", b"r", b"receipt").unwrap();
            db.commit().unwrap();
            db.dir[&("meta".to_string(), b"r".to_vec())].page
        };
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(page as u64 * PAGE_LEN as u64 + 100)).unwrap();
            f.write_all(&[0xFF, 0xFF]).unwrap();
            f.sync_all().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("meta", b"r"), None, "legacy get folds corruption into absent (unchanged)");
        assert!(db.try_get("meta", b"r").is_err(), "strict get reports it");
        assert_eq!(db.try_get("meta", b"never-written").unwrap(), None);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a6_open_wait_retries_only_lock_contention() {
        let (root, p) = tmp("open-wait");
        let holder = AugmemDb::open(&p).unwrap();
        let e = AugmemDb::open_wait(&p, Duration::ZERO).err().expect("writer lock is held");
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "wait == 0 is exactly open()");
        let t0 = Instant::now();
        let e = AugmemDb::open_wait(&root.join("missing-dir").join("store.mdbx"), Duration::from_secs(5))
            .err()
            .expect("parent directory does not exist");
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(t0.elapsed() < Duration::from_secs(1), "NotFound must not be retried");
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let releaser = std::thread::spawn(move || {
            rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(150));
            drop(holder);
        });
        tx.send(()).unwrap();
        let t0 = Instant::now();
        let db = AugmemDb::open_wait(&p, Duration::from_secs(10)).expect("lock released within the window");
        releaser.join().unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(50), "it really waited");
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a6b_parent_directory_sync_accepts_real_paths_and_reports_missing_parents() {
        let (root, p) = tmp("dirsync");
        AugmemDb::sync_parent_dir(&p).unwrap();
        assert!(AugmemDb::sync_parent_dir(&root.join("nope").join("store.mdbx")).is_err());
        AugmemDb::sync_parent_dir(Path::new("store.mdbx")).unwrap(); // parent "" means "."
        std::fs::remove_dir_all(root).unwrap();
    }

    /// First-start creates a new store directory, fsyncs that directory's parent,
    /// then opens `store.mdbx`, which fsyncs the new directory. On Windows both
    /// opens are directory handles; a missing parent stays an error.
    #[test]
    fn db2_a6c_fresh_store_directory_parent_sync_opens_a_new_native_file() {
        let (root, _) = tmp("fresh-parent-sync");
        let store_dir = root.join("first-start-store");
        assert!(!store_dir.exists());
        AugmemDb::sync_parent_dir(&store_dir).expect("parent of a fresh store directory must sync");
        std::fs::create_dir(&store_dir).unwrap();
        let file = store_dir.join("store.mdbx");
        let db = AugmemDb::open(&file).expect("opening a new native store syncs its parent directory");
        drop(db);
        assert!(file.is_file());
        let err = AugmemDb::sync_parent_dir(&root.join("missing").join("store.mdbx"))
            .expect_err("a missing parent is an error, never a skipped sync");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a7_readers_are_not_blocked_or_torn_by_the_two_sync_commit_loop() {
        // The commit now does fdatasync (barrier) + superblock write + fsync. A reader holds no lock the
        // writer's syncs could stall: it uses its own fd and adopts only sealed superblocks. Assert that
        // (a) refresh() never waits on the writer, (b) every adopted view is internally complete and
        // monotonic, (c) the last commit is eventually adopted.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let (root, p) = tmp("reader-vs-commit");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("t", &0u64.to_be_bytes(), b"seed").unwrap();
            db.commit().unwrap();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (p, stop) = (p.clone(), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut db = AugmemDb::open(&p).unwrap();
                let mut n = 1u64;
                while !stop.load(Ordering::Relaxed) && n < 400 {
                    db.put("t", &n.to_be_bytes(), &vec![n as u8; 700]).unwrap();
                    db.commit_delta(10_000).unwrap(); // barrier + superblock + ack
                    n += 1;
                }
                n
            })
        };
        let mut ro = loop {
            match AugmemDb::open_readonly(&p) {
                Ok(r) => break r,
                Err(_) => std::thread::sleep(Duration::from_millis(5)), // page 0 mid-write: retry, as Native::readonly_file does
            }
        };
        let (mut last, mut adopted, mut max_gap) = (ro.count_of("t"), 0u32, Duration::ZERO);
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(3) {
            let t1 = Instant::now();
            let r = ro.refresh().unwrap();
            max_gap = max_gap.max(t1.elapsed());
            if r == 1 {
                adopted += 1;
                let c = ro.count_of("t");
                assert!(c >= last, "reader view went backwards: {c} < {last}");
                for k in 0..c {
                    assert!(ro.get("t", &k.to_be_bytes()).is_some(), "sealed view of {c} rows misses key {k}");
                }
                last = c;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        stop.store(true, Ordering::Relaxed);
        let written = writer.join().unwrap();
        assert!(adopted >= 1, "the reader never adopted a commit");
        assert!(max_gap < Duration::from_secs(2), "refresh() waited {max_gap:?} on the writer");
        let _ = ro.refresh();
        assert_eq!(ro.count_of("t"), written, "the final sealed commit is adopted");
        drop(ro);
        std::fs::remove_dir_all(root).unwrap();
    }
}

// =====================================================================================================================
// PART B: fault injection (needs the cfg(test) FaultPlan)
// =====================================================================================================================
#[cfg(test)]
mod db2_fault_tests {
    use super::db2_legacy::{rows, tmp};
    use super::*;

    fn bytes(p: &Path) -> Vec<u8> {
        std::fs::read(p).unwrap()
    }

    fn open_with_one_row(p: &Path) -> AugmemDb {
        let mut db = AugmemDb::open(p).unwrap();
        db.put("t", b"k", b"sealed").unwrap();
        db.commit().unwrap();
        db
    }

    #[test]
    fn db2_b1_barrier_precedes_the_superblock_write_precedes_the_ack_sync() {
        let (root, p) = tmp("order");
        let mut db = open_with_one_row(&p);
        db.health.plan.log.clear();
        db.put("t", b"k2", b"v").unwrap();
        db.commit_delta(1000).unwrap();
        let log = db.health.plan.log.clone();
        let at = |op: FaultOp| {
            log.iter()
                .position(|o| *o == op)
                .unwrap_or_else(|| panic!("{op:?} never issued: {log:?}"))
        };
        assert!(at(FaultOp::PutWrite) < at(FaultOp::CommitPageWrite));
        assert!(at(FaultOp::CommitPageWrite) < at(FaultOp::ChainWrite));
        assert!(at(FaultOp::ChainWrite) < at(FaultOp::BarrierSync), "chain must be synced before page 0 is touched");
        assert!(at(FaultOp::BarrierSync) < at(FaultOp::SbWrite), "THE barrier: no page-0 write before the fdatasync");
        assert!(at(FaultOp::SbWrite) < at(FaultOp::SbSync));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b2_barrier_failure_poisons_leaves_page_zero_alone_and_a_restart_sees_the_old_seal() {
        let (root, p) = tmp("barrier-fail");
        let mut db = open_with_one_row(&p);
        let page0 = bytes(&p)[..PAGE_LEN].to_vec();
        db.put("t", b"k", b"never-acked").unwrap();
        let staged_len = bytes(&p).len();
        db.health.plan.fail = Some((FaultOp::BarrierSync, 1));
        assert!(db.commit().is_err());
        assert!(db.is_poisoned());
        assert_eq!(&bytes(&p)[..PAGE_LEN], &page0[..], "page 0 must be untouched when the barrier fails");
        assert!(bytes(&p).len() > staged_len, "poisoned: COMMIT + chain are left in place, not rewound");
        // every write entry point refuses
        assert!(db.put("t", b"x", b"y").is_err());
        assert!(db.del("t", b"k").is_err());
        assert!(db.commit().is_err());
        assert!(db.commit_delta(10).is_err());
        assert!(db.fold().is_err());
        assert!(db.compact(&root.join("c.tmp")).is_err());
        assert!(!root.join("c.tmp").exists(), "[D4] compact must refuse BEFORE creating the tmp file");
        // reads keep working; discard_staged writes nothing and does not clear the poison [D1]
        assert_eq!(db.get("t", b"k"), Some(b"never-acked".to_vec()));
        let before = bytes(&p);
        db.discard_staged().unwrap();
        assert!(db.is_poisoned());
        assert_eq!(bytes(&p), before, "a poisoned handle must not touch the file");
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert!(!db.is_poisoned(), "a restart re-reads durable state");
        assert_eq!(db.get("t", b"k"), Some(b"sealed".to_vec()));
        assert_eq!(bytes(&p).len() as u64, db.extent_info().1, "unacked tail truncated at open");
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b3_torn_superblock_write_poisons_and_discard_staged_writes_nothing() {
        // [regression: D1] pre-D1, discard_staged reopens via open_locked, meets the torn page 0 and
        // replay-upgrades (truncate + chain + page 0 + sync).
        let (root, p) = tmp("sb-partial");
        let mut db = open_with_one_row(&p);
        db.put("t", b"k", b"never-acked").unwrap();
        db.health.plan.partial = true;
        db.health.plan.fail = Some((FaultOp::SbWrite, 1));
        assert!(db.commit().is_err());
        assert!(db.is_poisoned());
        assert!(page_decode(&bytes(&p)[..PAGE_LEN]).is_none(), "page 0 is torn: first half new, second half old");
        assert!(AugmemDb::check_operational_header(&p).is_err(), "the operational gate refuses a torn page 0");
        let before = bytes(&p);
        db.discard_staged().unwrap();
        assert!(db.is_poisoned());
        assert_eq!(bytes(&p), before, "a poisoned handle must not run the writing reopen path");
        drop(db);
        // Offline recovery: the barrier made the new COMMIT durable, so replay recovers N+1.
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"k"), Some(b"never-acked".to_vec()));
        drop(db);
        AugmemDb::check_operational_header(&p).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b4_ack_sync_failure_poisons_but_the_commit_may_be_durable() {
        let (root, p) = tmp("sbsync-fail");
        let mut db = open_with_one_row(&p);
        db.put("t", b"k", b"v2").unwrap();
        db.health.plan.fail = Some((FaultOp::SbSync, 1));
        assert!(db.commit().is_err());
        assert!(db.is_poisoned());
        drop(db);
        // process-kill model: page 0 was written, so the NEW seal is what a restart sees. A client that got
        // the error MUST retry idempotently (receipt / dedup) or it duplicates.
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"k"), Some(b"v2".to_vec()));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b5_partial_put_write_is_rewound_and_the_next_put_is_clean() {
        let (root, p) = tmp("put-partial");
        let mut db = open_with_one_row(&p);
        let len0 = bytes(&p).len();
        db.health.plan.partial = true;
        db.health.plan.fail = Some((FaultOp::PutWrite, 2)); // 2nd page of a 3-page record, half written
        assert!(db.put("t", b"big", &vec![7u8; 10_000]).is_err());
        assert_eq!(bytes(&p).len(), len0, "torn record pages must be cut");
        assert!(!db.is_poisoned(), "a failed staging write is retryable, not fatal");
        assert_eq!(db.get("t", b"big"), None, "a failed put leaves no directory entry");
        db.put("t", b"big", &vec![8u8; 10_000]).unwrap();
        db.commit().unwrap();
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"big"), Some(vec![8u8; 10_000]));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b6_failed_tombstone_leaves_the_key_live_and_poison_blocks_del() {
        // [regression: D2] the earlier write path removed the directory entry BEFORE writing the tombstone: a failed
        // write leaves the key gone in memory, a later FULL commit makes the delete durable although the
        // caller saw Err, a later DELTA commit does not.
        let (root, p) = tmp("del-fail");
        let mut db = open_with_one_row(&p);
        let len0 = bytes(&p).len();
        db.health.plan.partial = true;
        db.health.plan.fail = Some((FaultOp::Tombstone, 1));
        assert!(db.del("t", b"k").is_err());
        assert_eq!(bytes(&p).len(), len0, "torn tombstone cut");
        assert_eq!(db.get("t", b"k"), Some(b"sealed".to_vec()), "directory entry must survive a failed tombstone");
        db.commit().unwrap(); // a full commit must NOT make the failed delete durable
        drop(db);
        let mut db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"k"), Some(b"sealed".to_vec()));
        assert!(db.del("t", b"k").unwrap(), "and a retry of the delete works");
        db.commit_delta(10).unwrap();
        drop(db);
        assert_eq!(AugmemDb::open(&p).unwrap().get("t", b"k"), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b7_repeated_chain_failures_never_leak_stale_bytes_into_a_sealed_extent() {
        let (root, p) = tmp("enospc");
        let mut db = open_with_one_row(&p);
        db.put("t", b"a", b"1").unwrap();
        let staged_len = bytes(&p).len();
        for attempt in 1..=2 {
            db.health.plan.partial = false;
            db.health.plan.fail = Some((FaultOp::ChainWrite, 1));
            assert!(db.commit().is_err(), "attempt {attempt}");
            assert!(!db.is_poisoned());
            assert_eq!(bytes(&p).len(), staged_len, "attempt {attempt}: rewound to the staged tail");
        }
        db.health.plan.partial = true;
        db.health.plan.fail = Some((FaultOp::CommitPageWrite, 1)); // a half COMMIT page, then error
        assert!(db.commit().is_err());
        assert_eq!(bytes(&p).len(), staged_len, "half COMMIT page rewound");
        db.health.plan.partial = false;
        db.commit().unwrap();
        assert_eq!(bytes(&p).len() as u64, db.extent_info().1, "no stale bytes inside the sealed extent");
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!((db.get("t", b"a"), db.count_of("t")), (Some(b"1".to_vec()), 2));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b8_failed_delta_commit_keeps_the_delta_and_the_retry_is_exact() {
        let (root, p) = tmp("failed-delta");
        let mut db = AugmemDb::open(&p).unwrap();
        for i in 0u64..20 {
            db.put("nodes", &i.to_be_bytes(), b"base").unwrap();
        }
        db.commit().unwrap();
        db.put("nodes", &100u64.to_be_bytes(), b"a").unwrap();
        let staged_len = bytes(&p).len();
        db.health.plan.fail = Some((FaultOp::ChainWrite, 1));
        assert!(db.commit_delta(1000).is_err());
        assert!(!db.is_poisoned());
        assert_eq!(bytes(&p).len(), staged_len, "delta COMMIT page rewound");
        assert_eq!(db.extent_info().2, 1, "delta entry is kept so the retry still carries it");
        db.put("nodes", &101u64.to_be_bytes(), b"b").unwrap();
        db.commit_delta(1000).unwrap();
        assert_eq!(bytes(&p).len() as u64, db.extent_info().1);
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.count_of("nodes"), 22);
        assert_eq!(db.get("nodes", &100u64.to_be_bytes()), Some(b"a".to_vec()));
        assert_eq!(db.get("nodes", &101u64.to_be_bytes()), Some(b"b".to_vec()));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b9_set_len_failure_in_the_seal_is_retryable_not_poisoning() {
        let (root, p) = tmp("setlen");
        let mut db = open_with_one_row(&p);
        db.put("t", b"x", b"1").unwrap();
        let staged_len = bytes(&p).len();
        db.health.plan.fail = Some((FaultOp::SetLen, 1));
        assert!(db.commit().is_err());
        assert!(!db.is_poisoned(), "no sync has been issued yet: durable state is still known");
        assert_eq!(bytes(&p).len(), staged_len);
        db.commit().unwrap();
        drop(db);
        assert_eq!(AugmemDb::open(&p).unwrap().get("t", b"x"), Some(b"1".to_vec()));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_b10_every_fault_point_recovers_to_exactly_the_old_or_the_new_seal() {
        // Process-kill model (everything write()n survives). For each (commit kind, fault op, partial) the
        // failed commit is followed by a drop and a reopen; the recovered rows must be state N or N+1 as the protocol dictates: faults at or before the barrier recover to N; a superblock write
        // that never started recovers to N; a torn superblock recovers to N+1 (offline replay); a failed ack fsync after a
        // complete superblock recovers to N+1.
        let ops = [
            (FaultOp::CommitPageWrite, true),
            (FaultOp::CommitPageWrite, false),
            (FaultOp::ChainWrite, false),
            (FaultOp::SetLen, false),
            (FaultOp::BarrierSync, false),
            (FaultOp::SbWrite, false),
            (FaultOp::SbWrite, true),
            (FaultOp::SbSync, false),
        ];
        for delta in [false, true] {
            for (op, partial) in ops {
                let label = format!("delta={delta} op={op:?} partial={partial}");
                let (root, p) = tmp("matrix");
                {
                    let mut db = AugmemDb::open(&p).unwrap();
                    for i in 0u64..20 {
                        db.put("t", &i.to_be_bytes(), &vec![i as u8; 5000]).unwrap(); // 2 pages each
                    }
                    db.commit().unwrap();
                }
                let state_n = {
                    let db = AugmemDb::open(&p).unwrap();
                    rows(&db, "t")
                };
                let mut state_n1 = state_n.clone();
                state_n1.retain(|(k, _)| {
                    k.as_slice() != 3u64.to_be_bytes().as_slice() && k.as_slice() != 4u64.to_be_bytes().as_slice()
                });
                state_n1.push((100u64.to_be_bytes().to_vec(), vec![0xAA; 5000]));
                state_n1.push((3u64.to_be_bytes().to_vec(), vec![0xBB; 6000]));
                state_n1.sort();

                let mut db = AugmemDb::open(&p).unwrap();
                db.put("t", &100u64.to_be_bytes(), &vec![0xAA; 5000]).unwrap();
                db.put("t", &3u64.to_be_bytes(), &vec![0xBB; 6000]).unwrap();
                assert!(db.del("t", &4u64.to_be_bytes()).unwrap());
                db.health.plan.partial = partial;
                db.health.plan.fail = Some((op, 1));
                let r = if delta { db.commit_delta(10_000) } else { db.commit() };
                assert!(r.is_err(), "{label}: the injected fault must surface");
                let must_poison = matches!(op, FaultOp::BarrierSync | FaultOp::SbWrite | FaultOp::SbSync);
                assert_eq!(db.is_poisoned(), must_poison, "{label}");
                drop(db);

                let recovered = {
                    let db = AugmemDb::open(&p).unwrap_or_else(|e| panic!("{label}: reopen failed: {e}"));
                    rows(&db, "t")
                };
                let want_new = matches!((op, partial), (FaultOp::SbWrite, true) | (FaultOp::SbSync, _));
                if want_new {
                    assert_eq!(recovered, state_n1, "{label}: expected the NEW seal");
                } else {
                    assert_eq!(recovered, state_n, "{label}: expected the OLD seal");
                }
                AugmemDb::check_operational_header(&p)
                    .unwrap_or_else(|e| panic!("{label}: operational header after recovery: {e}"));
                std::fs::remove_dir_all(root).unwrap();
            }
        }
    }

    #[test]
    fn db2_b11_poison_is_per_handle_and_cleared_only_by_a_restart() {
        let (root, p) = tmp("poison-scope");
        let mut db = open_with_one_row(&p);
        db.health.poisoned = true;
        assert!(db.is_poisoned());
        assert!(db.put("t", b"x", b"y").is_err());
        assert_eq!(db.get("t", b"k"), Some(b"sealed".to_vec()), "reads still work");
        db.discard_staged().unwrap();
        assert!(db.is_poisoned(), "discard_staged must not clear the poison");
        drop(db);
        let mut db = AugmemDb::open(&p).unwrap();
        assert!(!db.is_poisoned());
        db.put("t", b"x", b"y").unwrap();
        db.commit().unwrap();
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }
}

// =====================================================================================================================
// PART C: store level (append to engine/src/store.rs)
// =====================================================================================================================
