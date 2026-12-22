//! Wave 37 (`augmem-hardening-w37`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `augmemdb::{open_db_file_owner_only, open_readonly_inner, check_operational_header, compact}`
//!    enforces `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, and `O_DIRECTORY | O_NOFOLLOW` parent
//!    sync (AUGMEM-W37-01).
//! 2. `vault_export::export` refuses symlink directories (`out`, `.mx`, `.obsidian`, and note
//!    subdirectories) via `ensure_non_symlink_dir` (`O_DIRECTORY | O_NOFOLLOW`) (AUGMEM-W37-02).
//! 3. `shadow::{Tailer::open, Tailer::save}` unifies `Tailer::open` to a single `O_NOFOLLOW |
//!    O_NONBLOCK` FD + `is_file()` check and refuses symlink `state.parent()` directories via
//!    `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W37-03).
//! 4. `tune::RunRecord::append` enforces `O_NOFOLLOW | O_NONBLOCK` and FD `is_file()`
//!    (AUGMEM-W37-04).
//! 5. `backup_safe::{fsync_dir, backup_store, verify_one}` enforces `O_DIRECTORY | O_NOFOLLOW`,
//!    `O_NOFOLLOW` create, and `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()` verification reads
//!    (AUGMEM-W37-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 450,677+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::backup::{backup_store, BackupOptions};
use augmem::node::{Class, Node};
use augmem::shadow::{parse_rec, Cfg, Tailer};
use augmem::store::Store;
use augmem::tune::{CorpusStats, RunRecord, Tunables};
use augmem::vault_export::{export, norm_tags, parse, ExportOpts, MANIFEST_DIR};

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
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw37-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn make_fifo(path: &std::path::Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
}

#[test]
fn hw37_01_augmemdb_header_and_open_refuse_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("db-sym");
        let real_db = dir.join("real.db");
        {
            let mut db = AugmemDb::open(&real_db).unwrap();
            db.put("meta", b"k", b"v").unwrap();
            db.commit().unwrap();
        }
        assert!(AugmemDb::check_operational_header(&real_db).is_ok());

        let sym_db = dir.join("sym.db");
        std::os::unix::fs::symlink(&real_db, &sym_db).unwrap();

        assert!(
            AugmemDb::check_operational_header(&sym_db).is_err(),
            "AUGMEM-W37-01: check_operational_header must refuse symlink"
        );
        assert!(
            AugmemDb::open_readonly(&sym_db).is_err(),
            "AUGMEM-W37-01: open_readonly must refuse symlink"
        );
        assert!(
            AugmemDb::open(&sym_db).is_err(),
            "AUGMEM-W37-01: open must refuse symlink"
        );

        let fifo_db = dir.join("fifo.db");
        make_fifo(&fifo_db);
        assert!(
            AugmemDb::check_operational_header(&fifo_db).is_err(),
            "AUGMEM-W37-01: check_operational_header must refuse FIFO without blocking"
        );
        assert!(
            AugmemDb::open_readonly(&fifo_db).is_err(),
            "AUGMEM-W37-01: open_readonly must refuse FIFO without blocking"
        );
        assert!(
            AugmemDb::open(&fifo_db).is_err(),
            "AUGMEM-W37-01: open must refuse FIFO without blocking"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw37_02_vault_export_refuses_symlink_mx_dir() {
    #[cfg(unix)]
    {
        let dir = scratch("ve-sym");
        let sdir = dir.join("store");
        let vdir = dir.join("vault");
        let outside = dir.join("outside");
        fs::create_dir_all(&vdir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n1 = Node::new(
            1,
            "Note One",
            "export safety check",
            "project/w37",
            Class::Memory,
            "agent:w37",
            1_800_000_000,
        );
        st.put_node(&n1).unwrap();
        st.commit().unwrap();

        std::os::unix::fs::symlink(&outside, vdir.join(MANIFEST_DIR)).unwrap();

        let res = export(&st, &vdir, &ExportOpts::default());
        assert!(
            res.is_err(),
            "AUGMEM-W37-02: vault_export::export must refuse symlink .mx dir"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W37-02: manifest must not escape into symlinked outside dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw37_03_shadow_tailer_save_refuses_symlink_state_parent() {
    #[cfg(unix)]
    {
        let dir = scratch("shd-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_state_dir = dir.join("symstate");
        std::os::unix::fs::symlink(&outside, &sym_state_dir).unwrap();

        let log_path = dir.join("srs_events.tsv");
        fs::write(
            &log_path,
            "@@REC\t2026-12-22T00:00:00Z\tr1\tsrc\tsess\t/cwd\n@@Q\ttest query\n@@ENDREC\n",
        )
        .unwrap();

        let state_path = sym_state_dir.join("shadow.state");
        let mut tailer = Tailer::open(&log_path, &state_path, false);
        let batch = tailer.next_batch(1024 * 1024);
        assert_eq!(batch.len(), 1);
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W37-03: Tailer::save must refuse symlink state parent dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw37_04_tune_run_record_append_refuses_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("tune-sym");
        let real_log = dir.join("real.jsonl");
        fs::write(&real_log, b"").unwrap();
        let sym_log = dir.join("sym.jsonl");
        std::os::unix::fs::symlink(&real_log, &sym_log).unwrap();

        let rec = RunRecord {
            ts: 1,
            label: "w37".into(),
            corpus_seed: 42,
            corpus_params: serde_json::json!({"k": 1}),
            stats: CorpusStats::default(),
            knobs: Tunables::default(),
            answer_bearing: 1.0,
            id_rank: 1.0,
            interpretable: true,
            query_us: 10,
        };

        assert!(
            rec.append(&sym_log).is_err(),
            "AUGMEM-W37-04: RunRecord::append must refuse symlink"
        );
        assert_eq!(
            fs::read(&real_log).unwrap().len(),
            0,
            "AUGMEM-W37-04: target behind symlink must remain untouched"
        );

        let fifo_log = dir.join("fifo.jsonl");
        make_fifo(&fifo_log);
        assert!(
            rec.append(&fifo_log).is_err(),
            "AUGMEM-W37-04: RunRecord::append must refuse FIFO without blocking"
        );

        assert!(rec.append(&real_log).is_ok());
        assert!(!fs::read(&real_log).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw37_05_backup_safe_refuses_after_copy_symlink_swap() {
    #[cfg(unix)]
    {
        let dir = scratch("bak-sym");
        let src = dir.join("src_store");
        let dst = dir.join("dst_snap");

        let mut st = Store::open_native(&src).unwrap();
        let n1 = Node::new(
            1,
            "Backup Test",
            "verify snapshot copy",
            "project/w37",
            Class::Memory,
            "agent:w37",
            1_800_000_000,
        );
        st.put_node(&n1).unwrap();
        st.commit().unwrap();
        drop(st);

        let mut opts = BackupOptions::new(&src, &dst);
        opts.min_free_headroom = 0;
        opts.holder_scan = false;
        opts.after_copy = Some(Box::new(|_src_file, out_file| {
            let swapped = out_file.with_file_name("swapped.mdbx");
            fs::rename(out_file, &swapped).unwrap();
            std::os::unix::fs::symlink(&swapped, out_file).unwrap();
        }));

        let res = backup_store(&opts);
        assert!(
            res.is_err(),
            "AUGMEM-W37-05: backup_store must refuse symlinked output copy during verify"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw37_06_propfuzz_augmemdb_crc32_and_header_validation() {
    let dir = scratch("pf-db");
    let mut rng = XorShift64(0x3701_a1b2_c3d4_e5f6);
    let mut buf = [0u8; 4096];
    let bad_hdr = dir.join("bad_hdr.db");
    let checks: usize = 5000;
    for i in 0..checks {
        let len = (rng.next_usize(256)) + 1;
        for b in &mut buf[..len] {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let c1 = augmem::augmemdb::crc32(&buf[..len]);
        let c2 = augmem::augmemdb::crc32(&buf[..len]);
        assert_eq!(c1, c2);
        if i < 200 {
            let flen = rng.next_usize(64);
            fs::write(&bad_hdr, &buf[..flen]).unwrap();
            assert!(AugmemDb::check_operational_header(&bad_hdr).is_err());
        }
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW37_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw37_07_propfuzz_vault_export_parse_and_norm_tags() {
    let mut rng = XorShift64(0x3702_f00d_cafe_beef);
    let checks: usize = 5000;
    for i in 0..checks {
        let a = format!("Tag{}", rng.next_u64() % 200);
        let b = format!("  {}  ", a.to_uppercase());
        let n1 = norm_tags(&[a.clone(), b.clone(), "".into()]);
        let n2 = norm_tags(&n1);
        assert_eq!(n1, n2);
        let raw = format!(
            "---\nmx_id: {}\nmx_tags: [\"{}\"]\n---\n# Title {}\n\nBody {}\n",
            i + 1,
            a,
            rng.next_u64() % 50,
            rng.next_u64()
        );
        let p = parse(&raw);
        assert_eq!(p.id, Some((i + 1) as u64));
        let rev1 = p.current_src_rev();
        let rev2 = parse(&raw).current_src_rev();
        assert_eq!(rev1, rev2);
    }
    println!("AUGMEM_HW37_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw37_08_propfuzz_shadow_parse_rec_and_cfg_load() {
    let mut rng = XorShift64(0x3703_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        let k = (rng.next_u64() % 20) + 1;
        let lines = vec![
            format!("@@REC\t2026-12-22T00:00:00Z\tr{i}\tsrc\tsess\t/cwd"),
            format!("@@CFG\t{k}\t3\t{}\t60\t0.25\t0\t1\t4", k * 3),
            format!("@@Q\tquery token {}", rng.next_u64()),
            "@@ENDREC".to_string(),
        ];
        let rec = parse_rec(&lines).expect("valid shadow record must parse");
        assert_eq!(rec.maxhits, k as u32);
        assert!(!rec.query.is_empty());
        let empty: Vec<String> = vec![format!("@@REC\t{}", rng.next_u64())];
        assert!(parse_rec(&empty).is_none());
    }
    let missing = PathBuf::from("/tmp/nonexistent-augmem-w37-cfg-0000.conf");
    let cfg = Cfg::load(&missing);
    assert!(!cfg.enabled);
    println!("AUGMEM_HW37_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw37_09_propfuzz_tune_tunables_and_backup_options() {
    let mut rng = XorShift64(0x3704_dead_beef_3737);
    let mut t = Tunables::default();
    let checks: usize = 5000;
    for _ in 0..checks {
        t.title_weight = 1.0 + (rng.next_u64() % 500) as f64 / 100.0;
        t.emit_width = (rng.next_usize(16)) + 1;
        t.pool_mult = (rng.next_usize(8)) + 1;
        let knobs = t.enumerate();
        assert!(!knobs.is_empty());
        for k in &knobs {
            assert!(!k.name.is_empty());
            assert!(k.value.is_finite());
        }
        let opts = BackupOptions::new(
            std::path::Path::new("/tmp/w37_src"),
            std::path::Path::new("/tmp/w37_dst"),
        );
        assert_eq!(opts.source, std::path::Path::new("/tmp/w37_src"));
    }
    println!("AUGMEM_HW37_PROPFUZZ_CHECKS={checks}");
}
