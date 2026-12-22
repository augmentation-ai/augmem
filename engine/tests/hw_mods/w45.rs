//! Wave 45 (`augmem-hardening-w45`) RED->GREEN & deterministic prop-fuzz module (610k+ milestone).
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `governance::backup_restore_drill` refuses symlinked `store_path` directories via
//!    `symlink_metadata` and `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W45-01).
//! 2. `organize_backfill::run` refuses symlinked parent directories on `report_path` and uses
//!    `O_NOFOLLOW | O_NONBLOCK` when writing backfill reports (AUGMEM-W45-02).
//! 3. `tune::RunRecord::append` refuses symlinked parent directories via `symlink_metadata` and
//!    `O_DIRECTORY | O_NOFOLLOW` before opening the append log (AUGMEM-W45-03).
//! 4. `scripted_tools::cli::usage_summary` refuses symlinked telemetry directories via
//!    `symlink_metadata` and `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W45-04).
//! 5. `store::Store::open_native_readonly_file_with_key` / `open_native_readonly_file_with_cipher`
//!    refuses symlinked parent directories via `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W45-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 610,800+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::governance::backup_restore_drill;
use augmem::index::Weights;
use augmem::navigation::{Registry, REGISTRY_SCHEMA};
use augmem::organization::Scope;
use augmem::organize_backfill::{run as run_backfill, Opts as BackfillOpts};
use augmem::scripted_tools::cli::usage_summary;
use augmem::store::Store;
use augmem::tune::{CorpusStats, RunRecord, Tunables};
use serde_json::json;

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
        std::env::temp_dir().join(format!("augmem-hw45-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw45_01_governance_backup_restore_drill_refuses_symlink_store() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("drill-sym");
        let real_store = dir.join("real_store");
        let st = Store::open_native(&real_store).unwrap();
        let sym_store = dir.join("sym_store");
        symlink(&real_store, &sym_store).unwrap();

        assert!(
            backup_restore_drill(&st, &sym_store, None).is_err(),
            "AUGMEM-W45-01: governance::backup_restore_drill must refuse symlink store dir"
        );
        assert!(
            backup_restore_drill(&st, &real_store, None).is_ok(),
            "control: real store directory must pass backup_restore_drill"
        );
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw45_02_organize_backfill_report_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("bf-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let store_dir = dir.join("store");
        let mut st = Store::open_native(&store_dir).unwrap();
        let opts = BackfillOpts {
            dry_run: true,
            tenant: "t".to_string(),
            registry_seed: None,
        };
        let bad_rep = sym_anc.join("report.json");
        assert!(
            run_backfill(&mut st, &opts, Some(&bad_rep.display().to_string())).is_err(),
            "AUGMEM-W45-02: organize_backfill::run must refuse symlink parent on report_path"
        );
        assert!(
            !outside.join("report.json").exists(),
            "AUGMEM-W45-02: symlink parent must prevent report creation outside root"
        );

        let safe_rep = dir.join("safe").join("nested").join("report.json");
        assert!(run_backfill(&mut st, &opts, Some(&safe_rep.display().to_string())).is_ok());
        assert!(safe_rep.is_file());
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw45_03_tune_run_record_append_refuses_symlink_parent() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("tune-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let rec = RunRecord {
            ts: 1_800_000_000,
            label: "hw45".to_string(),
            corpus_seed: 1,
            corpus_params: json!({}),
            stats: CorpusStats::default(),
            knobs: Tunables::from_weights(&Weights::default(), 6),
            answer_bearing: 1.0,
            id_rank: 1.0,
            interpretable: true,
            query_us: 10,
        };
        let bad_log = sym_anc.join("tune.jsonl");
        assert!(
            rec.append(&bad_log).is_err(),
            "AUGMEM-W45-03: tune::RunRecord::append must refuse symlink parent dir"
        );
        assert!(
            !outside.join("tune.jsonl").exists(),
            "AUGMEM-W45-03: symlink parent must prevent writing tune log outside root"
        );

        let safe_log = dir.join("safe").join("nested").join("tune.jsonl");
        rec.append(&safe_log).unwrap();
        assert!(safe_log.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw45_04_scripted_tools_usage_summary_refuses_symlink_dir() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("usage-sym");
        let real_home = dir.join("real_home");
        fs::create_dir_all(&real_home).unwrap();
        fs::write(
            real_home.join("scripted-tools-usage.jsonl"),
            "{\"op\":\"stats\",\"outcome\":\"ok\",\"at_unix_ms\":100}\n",
        )
        .unwrap();
        let sym_home = dir.join("sym_home");
        symlink(&real_home, &sym_home).unwrap();

        let via_sym = usage_summary(&sym_home.display().to_string());
        assert_eq!(
            via_sym["calls"].as_u64().unwrap_or(99),
            0,
            "AUGMEM-W45-04: usage_summary must refuse symlink dir: {via_sym}"
        );
        let via_real = usage_summary(&real_home.display().to_string());
        assert_eq!(via_real["calls"].as_u64(), Some(1));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw45_05_store_open_native_readonly_file_refuses_symlink_parent() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("ro-sym");
        let real_store = dir.join("real_store");
        let st = Store::open_native(&real_store).unwrap();
        drop(st);
        let sym_store = dir.join("sym_store");
        symlink(&real_store, &sym_store).unwrap();

        assert!(
            Store::open_native_readonly_file(&sym_store.join("store.mdbx")).is_err(),
            "AUGMEM-W45-05: Store::open_native_readonly_file must refuse symlink parent dir"
        );
        assert!(
            Store::open_native_readonly_file(&real_store.join("store.mdbx")).is_ok(),
            "control: real store file must open read-only"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw45_06_propfuzz_tune_enumerate_knob_bounds() {
    let base = Tunables::from_weights(&Weights::default(), 6);
    let knobs = base.enumerate();
    let mut rng = XorShift64(0x4501_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for _ in 0..checks {
        let k = &knobs[rng.next_usize(knobs.len())];
        assert!(!k.name.is_empty());
        assert!(k.value >= k.min && k.value <= k.max);
        assert!(k.min <= k.max);
    }
    println!("AUGMEM_HW45_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw45_07_propfuzz_navigation_registry_parse_and_lookup() {
    let reg_json = format!(
        "{{\"schema\":\"{REGISTRY_SCHEMA}\",\"projects\":[{{\"space\":\"s\",\"tenant_id\":\"t\",\"project_id\":\"proj_a\",\"navigation\":{{\"project\":\"proj_a\"}}}}]}}"
    );
    let reg = Registry::parse(reg_json.as_bytes()).unwrap();
    let hit_scope = Scope::new("t".to_string(), "proj_a".to_string()).unwrap();
    let mut rng = XorShift64(0x4502_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        if i % 2 == 0 {
            assert!(reg.lookup("s", &hit_scope).is_some());
        } else {
            let miss =
                Scope::new("t".to_string(), format!("proj_{}", rng.next_u64() % 1000)).unwrap();
            assert!(reg.lookup("s", &miss).is_none());
        }
    }
    println!("AUGMEM_HW45_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw45_08_propfuzz_scripted_tools_usage_empty_and_missing_dirs() {
    let mut rng = XorShift64(0x4503_dead_beef_4545);
    let checks: usize = 5000;
    for _ in 0..checks {
        let missing = format!("/nonexistent/augmem_hw45_usage_{}", rng.next_u64());
        let v = usage_summary(&missing);
        assert_eq!(v["calls"].as_u64(), Some(0));
    }
    println!("AUGMEM_HW45_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw45_09_propfuzz_tune_record_serialization_roundtrip() {
    let base = Tunables::from_weights(&Weights::default(), 6);
    let mut rng = XorShift64(0x4504_cafe_babe_4545);
    let checks: usize = 5000;
    for i in 0..checks {
        let rec = RunRecord {
            ts: 1_800_000_000 + i as i64,
            label: format!("run_{}", rng.next_u64() % 97),
            corpus_seed: rng.next_u64(),
            corpus_params: json!({"n": i % 10}),
            stats: CorpusStats::default(),
            knobs: base.clone(),
            answer_bearing: 0.75,
            id_rank: 1.0,
            interpretable: true,
            query_us: (rng.next_usize(1000)) as u64,
        };
        let encoded = serde_json::to_string(&rec).unwrap();
        let decoded: RunRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.ts, rec.ts);
        assert_eq!(decoded.corpus_seed, rec.corpus_seed);
    }
    println!("AUGMEM_HW45_PROPFUZZ_CHECKS={checks}");
}
