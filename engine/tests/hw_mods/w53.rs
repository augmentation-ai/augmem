//! Wave 53 (`augmem-hardening-w53`) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `governance::backup_restore_drill` refuses symlinked ancestor directories on `store_path`
//!    and copies without traversing symlinked source ancestors (AUGMEM-W53-01).
//! 2. `scripted_tools::st_usage::append_event` (via `cli::main_with --usage-dir`) refuses
//!    symlinked ancestor directories before creating or appending usage telemetry (AUGMEM-W53-02).
//! 3. `augvault::db::read_regular_0600_nofollow` refuses symlinked ancestor directories before
//!    reading 0600 vault files (AUGMEM-W53-03).
//! 4. `scripted_tools::tools::jail::open_read` refuses symlinked ancestor directories before
//!    opening jailed/unjailed files (AUGMEM-W53-04).
//! 5. `v3::evaluation_io::run` (`read_limited`) refuses symlinked ancestor directories before
//!    reading manifests, observations, or source catalogs (AUGMEM-W53-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 771,100+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::evidence::validate_budget;
use augmem::governance::backup_restore_drill;
use augmem::organization::Scope;
use augmem::scripted_tools::cli::main_with as tools_main;
use augmem::scripted_tools::tools::jail::open_read;
use augmem::skills::{
    clean_trigger_entry, parse_prompt_name, parse_prompt_slug, parse_triggers,
    prompt_name_for_slug, sanitize_slug,
};
use augmem::store::Store;
use augmem::v3::evaluation_io;
use augvault::db::read_regular_0600_nofollow;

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
        std::env::temp_dir().join(format!("augmem-hw53-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw53_01_governance_backup_restore_drill_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("drill-sym-anc");
        let outside = dir.join("outside").join("store_dir");
        fs::create_dir_all(&outside).unwrap();
        let store = Store::open(&outside, 1).unwrap();
        let real_db = outside.join("store.mdbx");

        let ctrl = backup_restore_drill(&store, &real_db, None).unwrap();
        assert_eq!(ctrl.live_nodes, 0);

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_db = link_dir.join("store.mdbx");
        assert!(
            backup_restore_drill(&store, &sym_db, None).is_err(),
            "backup_restore_drill must refuse symlinked ancestor directory"
        );
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw53_02_st_usage_append_event_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("usage-sym-anc");
        let args_file = dir.join("args.json");
        fs::write(&args_file, r#"{"xs":[1.0,2.0]}"#).unwrap();

        let ctrl_dir = dir.join("ctrl_u");
        fs::create_dir_all(&ctrl_dir).unwrap();
        let rc = tools_main(&[
            "tools".into(),
            "run".into(),
            "stats".into(),
            "args.json".into(),
            "--root".into(),
            dir.display().to_string(),
            "--usage-dir".into(),
            ctrl_dir.display().to_string(),
        ]);
        assert!(rc == 0 || rc == 2);
        assert!(
            ctrl_dir.join("scripted-tools-usage.jsonl").exists(),
            "control real --usage-dir must record scripted-tools-usage.jsonl"
        );

        let outside = dir.join("outside").join("u_dir");
        fs::create_dir_all(&outside).unwrap();
        let link_dir = dir.join("link_dir");
        symlink(dir.join("outside"), &link_dir).unwrap();
        let sym_usage_dir = link_dir.join("u_dir");

        let _ = tools_main(&[
            "tools".into(),
            "run".into(),
            "stats".into(),
            "args.json".into(),
            "--root".into(),
            dir.display().to_string(),
            "--usage-dir".into(),
            sym_usage_dir.display().to_string(),
        ]);
        assert!(
            !outside.join("scripted-tools-usage.jsonl").exists(),
            "st_usage::append_event must refuse symlinked ancestor directory on --usage-dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw53_03_augvault_read_regular_0600_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = scratch("vault0600-sym-anc");
        let outside = dir.join("outside").join("v_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_file = outside.join("secret.dat");
        fs::write(&real_file, b"sealed-0600-bytes").unwrap();
        fs::set_permissions(&real_file, fs::Permissions::from_mode(0o600)).unwrap();

        let ctrl = read_regular_0600_nofollow(&real_file).unwrap();
        assert_eq!(ctrl, b"sealed-0600-bytes");

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_file = link_dir.join("secret.dat");
        assert!(
            read_regular_0600_nofollow(&sym_file).is_err(),
            "augvault::db::read_regular_0600_nofollow must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw53_04_jail_open_read_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("jail-sym-anc");
        let real_sub = dir.join("real_sub");
        fs::create_dir_all(&real_sub).unwrap();
        let real_file = real_sub.join("note.txt");
        fs::write(&real_file, b"hello").unwrap();

        let (_f, len) = open_read(&real_file, &dir, true).unwrap();
        assert_eq!(len, 5);

        let link_sub = dir.join("link_sub");
        symlink(&real_sub, &link_sub).unwrap();
        let sym_file = link_sub.join("note.txt");
        assert!(
            open_read(&sym_file, &dir, true).is_err(),
            "jail::open_read must refuse symlinked ancestor directory"
        );
        assert!(
            open_read(&sym_file, &dir, false).is_err(),
            "jail::open_read(jail=false) must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw53_05_v3_evaluation_read_limited_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("eval-sym-anc");
        let outside = dir.join("outside").join("eval_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_manifest = outside.join("manifest.json");
        let raw = br#"{"unexpected":"shape"}"#;
        fs::write(&real_manifest, raw).unwrap();
        let pin = blake3::hash(raw).to_hex().to_string();

        let ctrl_err = evaluation_io::run(&[
            "compare".to_string(),
            "--baseline-manifest".to_string(),
            real_manifest.display().to_string(),
            "--baseline-manifest-blake3".to_string(),
            pin.clone(),
            "--baseline-observations".to_string(),
            "unused".to_string(),
            "--candidate-manifest".to_string(),
            "unused".to_string(),
            "--candidate-manifest-blake3".to_string(),
            pin.clone(),
            "--candidate-observations".to_string(),
            "unused".to_string(),
            "--sources".to_string(),
            "unused".to_string(),
        ])
        .unwrap_err();
        assert!(
            ctrl_err.contains("manifest:"),
            "control read should pass file open/pin and fail at JSON schema: {ctrl_err}"
        );

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_manifest = link_dir.join("manifest.json");
        let sym_err = evaluation_io::run(&[
            "compare".to_string(),
            "--baseline-manifest".to_string(),
            sym_manifest.display().to_string(),
            "--baseline-manifest-blake3".to_string(),
            pin.clone(),
            "--baseline-observations".to_string(),
            "unused".to_string(),
            "--candidate-manifest".to_string(),
            "unused".to_string(),
            "--candidate-manifest-blake3".to_string(),
            pin,
            "--candidate-observations".to_string(),
            "unused".to_string(),
            "--sources".to_string(),
            "unused".to_string(),
        ])
        .unwrap_err();
        assert!(
            sym_err.contains("symlink"),
            "v3::evaluation_io::run must refuse symlinked ancestor directory before reading: {sym_err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw53_06_prop_skills_slug_and_triggers_fuzz_5000() {
    let mut rng = XorShift64(0x5306_2026_CAFE_1111);
    const ALPHA: &[u8] = b"abcXYZ012_- /\t\"'`[](),.";
    let mut buf = String::new();
    for _ in 0..5000 {
        buf.clear();
        let len = rng.next_usize(36);
        for _ in 0..len {
            buf.push(ALPHA[rng.next_usize(ALPHA.len())] as char);
        }
        if let Some(slug) = sanitize_slug(&buf) {
            assert!(!slug.is_empty());
            let pname = prompt_name_for_slug(&slug);
            assert_eq!(parse_prompt_slug(&pname).as_deref(), Some(slug.as_str()));
        }
        let _ = parse_triggers(&buf);
    }
    println!("AUGMEM_HW53_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw53_07_prop_evidence_validate_budget_fuzz_5000() {
    let mut rng = XorShift64(0x5307_2026_CAFE_2222);
    for i in 0..5000usize {
        let b = match i % 5 {
            0 => 0,
            1 => 511,
            2 => 512 + (rng.next_u64() as usize % (1_048_576 - 511)),
            3 => 1_048_577 + (rng.next_u64() as usize % 100_000),
            _ => rng.next_u64() as usize,
        };
        let ok = (512..=1_048_576).contains(&b);
        assert_eq!(validate_budget(b).is_ok(), ok);
    }
    println!("AUGMEM_HW53_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw53_08_prop_organization_scope_new_fuzz_5000() {
    let mut rng = XorShift64(0x5308_2026_CAFE_3333);
    const ALPHA: &[u8] = b"abc012_-. /\0..";
    let mut t = String::new();
    let mut p = String::new();
    for _ in 0..5000 {
        t.clear();
        p.clear();
        for _ in 0..rng.next_usize(24) {
            t.push(ALPHA[rng.next_usize(ALPHA.len())] as char);
        }
        for _ in 0..rng.next_usize(24) {
            p.push(ALPHA[rng.next_usize(ALPHA.len())] as char);
        }
        if let Ok(sc) = Scope::new(&t, &p) {
            assert!(!sc.tenant_id().is_empty());
            assert!(!sc.project_id().is_empty());
        }
    }
    println!("AUGMEM_HW53_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw53_09_prop_skills_prompt_name_fuzz_5000() {
    let mut rng = XorShift64(0x5309_2026_CAFE_4444);
    const ALPHA: &[u8] = b"skill_abc123-@proj_ \t\"";
    let mut s = String::new();
    for _ in 0..5000 {
        s.clear();
        for _ in 0..rng.next_usize(32) {
            s.push(ALPHA[rng.next_usize(ALPHA.len())] as char);
        }
        if let Some((slug, proj)) = parse_prompt_name(&s) {
            assert!(!slug.is_empty());
            if let Some(pid) = proj {
                assert!(!pid.is_empty());
            }
        }
        let _ = clean_trigger_entry(&s);
    }
    println!("AUGMEM_HW53_PROPFUZZ_CHECKS=5000");
}
