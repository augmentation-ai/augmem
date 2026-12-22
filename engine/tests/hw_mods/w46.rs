//! Wave 46 (`augmem-hardening-w46`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `lab::wipe` refuses symlinks and symlinked ancestors before deleting paths inside lab roots
//!    (AUGMEM-W46-01).
//! 2. `lab_v1::wipe` shares the non-symlink path validator and refuses symlinked ancestors before
//!    calling `remove_dir_all` (AUGMEM-W46-02).
//! 3. `twinlink::run` refuses symlinked parent directories and symlinked ancestors when opening
//!    `map_out` (AUGMEM-W46-03).
//! 4. `lane_clause::global_sidecar` / loader uses `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, and a
//!    32 MiB cap so symlinked clause sidecars are refused (AUGMEM-W46-04).
//! 5. `index::Index::attach_datenorm_table` refuses symlinked parent directories via
//!    `symlink_metadata` and `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W46-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 630,800+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::index::{tokenize, Index};
use augmem::lab::wipe as lab_wipe;
use augmem::lab_v1::wipe as lab_v1_wipe;
use augmem::lane_clause::{global_sidecar, Sidecar};
use augmem::store::Store;
use augmem::twinlink::run as run_twinlink;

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
        std::env::temp_dir().join(format!("augmem-hw46-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct EnvRestore(Vec<(&'static str, Option<String>)>);
impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (k, prev) in self.0.drain(..) {
            if let Some(v) = prev {
                std::env::set_var(k, v);
            } else {
                std::env::remove_var(k);
            }
        }
    }
}

#[test]
fn hw46_01_lab_wipe_refuses_symlink_and_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("lab-wipe");
        let outside = dir.join("outside-target");
        let target_sub = outside.join("victim");
        fs::create_dir_all(&target_sub).unwrap();
        fs::write(target_sub.join("keep.txt"), b"must-stay").unwrap();

        let sym_anc = dir.join("lab-sym");
        symlink(&outside, &sym_anc).unwrap();
        let sym_target = sym_anc.join("victim");

        assert!(
            lab_wipe(&sym_target).is_err(),
            "AUGMEM-W46-01: lab::wipe must refuse deleting via a symlinked ancestor"
        );
        assert!(
            target_sub.join("keep.txt").is_file(),
            "AUGMEM-W46-01: target outside lab must remain intact"
        );

        let real_lab_sub = dir.join("lab-real-victim");
        fs::create_dir_all(&real_lab_sub).unwrap();
        assert!(lab_wipe(&real_lab_sub).is_ok());
        assert!(!real_lab_sub.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw46_02_lab_v1_wipe_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("labv1-wipe");
        let outside = dir.join("outside-target");
        let target_sub = outside.join("victim");
        fs::create_dir_all(&target_sub).unwrap();
        fs::write(target_sub.join("keep.txt"), b"must-stay").unwrap();

        let sym_anc = dir.join("lab-sym");
        symlink(&outside, &sym_anc).unwrap();
        let sym_target = sym_anc.join("victim");

        assert!(
            lab_v1_wipe(&sym_target).is_err(),
            "AUGMEM-W46-02: lab_v1::wipe must refuse deleting via a symlinked ancestor"
        );
        assert!(
            target_sub.join("keep.txt").is_file(),
            "AUGMEM-W46-02: target outside lab must remain intact"
        );

        let real_lab_sub = dir.join("lab-real-victim");
        fs::create_dir_all(&real_lab_sub).unwrap();
        assert!(lab_v1_wipe(&real_lab_sub).is_ok());
        assert!(!real_lab_sub.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw46_03_twinlink_run_map_out_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("twinlink-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let store_dir = dir.join("store");
        let st = Store::open_native(&store_dir).unwrap();
        drop(st);

        let bad_map = sym_anc.join("twins.jsonl");
        assert!(
            run_twinlink(&store_dir, false, Some(&bad_map)).is_err(),
            "AUGMEM-W46-03: twinlink::run must refuse symlink parent on map_out"
        );
        assert!(
            !outside.join("twins.jsonl").exists(),
            "AUGMEM-W46-03: symlink parent must prevent creating map_out outside root"
        );

        let safe_map = dir.join("safe").join("nested").join("twins.jsonl");
        assert!(run_twinlink(&store_dir, false, Some(&safe_map)).is_ok());
        assert!(safe_map.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw46_04_lane_clause_sidecar_refuses_symlink() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("clause-sym");
        let real_sc = dir.join("real.jsonl");
        let header = "{\"rm2_clause_sidecar\":2,\"era\":\"e1\",\"store\":\"s1\",\"plan\":\"p1\",\"dim\":2}\n";
        let row = format!(
            "{{\"id\":1,\"ix\":0,\"s\":0,\"e\":4,\"ns\":\"n\",\"ch\":\"{}\",\"v\":[1.0,0.0]}}\n",
            "0".repeat(64)
        );
        fs::write(&real_sc, format!("{header}{row}")).unwrap();
        let sym_sc = dir.join("sym.jsonl");
        symlink(&real_sc, &sym_sc).unwrap();

        let _restore = EnvRestore(vec![
            (
                "AUGMEM_CLAUSE_SIDECAR",
                std::env::var("AUGMEM_CLAUSE_SIDECAR").ok(),
            ),
            (
                "SUBSTRATE_CLAUSE_SIDECAR",
                std::env::var("SUBSTRATE_CLAUSE_SIDECAR").ok(),
            ),
        ]);
        std::env::set_var("AUGMEM_CLAUSE_SIDECAR", &sym_sc);

        assert!(
            global_sidecar().is_none(),
            "AUGMEM-W46-04: lane_clause::global_sidecar must refuse symlink sidecar path"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw46_05_index_datenorm_table_refuses_symlink_parent() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("datenorm-sym");
        let real_dir = dir.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let real_tsv = real_dir.join("dates.tsv");
        fs::write(&real_tsv, "proj/a\t2026-12-22\n").unwrap();
        let sym_dir = dir.join("sym_dir");
        symlink(&real_dir, &sym_dir).unwrap();

        let store_dir = dir.join("store");
        let st = Store::open_native(&store_dir).unwrap();
        let mut idx = Index::build(&st).unwrap();

        assert!(
            idx.attach_datenorm_table(&sym_dir.join("dates.tsv"), false)
                .is_err(),
            "AUGMEM-W46-05: Index::attach_datenorm_table must refuse symlink parent dir"
        );
        assert!(
            idx.attach_datenorm_table(&real_tsv, false).is_ok(),
            "control: real parent dir must allow attaching datenorm table"
        );
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw46_06_propfuzz_lane_clause_sidecar_validation() {
    let valid_hdr =
        "{\"rm2_clause_sidecar\":2,\"era\":\"e\",\"store\":\"s\",\"plan\":\"p\",\"dim\":2}";
    let mut rng = XorShift64(0x4601_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for i in 0..checks {
        if i % 2 == 0 {
            let line = format!(
                "{valid_hdr}\n{{\"id\":{},\"ix\":0,\"s\":0,\"e\":3,\"ns\":\"p\",\"ch\":\"{}\",\"v\":[1.0,0.0]}}",
                1 + (rng.next_u64() % 1000),
                "a".repeat(64)
            );
            assert!(Sidecar::from_jsonl(&line).is_ok());
        } else {
            let bad =
                "{\"rm2_clause_sidecar\":1,\"era\":\"e\",\"store\":\"s\",\"plan\":\"p\",\"dim\":2}";
            assert!(Sidecar::from_jsonl(bad).is_err());
        }
    }
    println!("AUGMEM_HW46_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw46_07_propfuzz_tokenize_determinism_and_lowercase() {
    let mut rng = XorShift64(0x4602_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        let s = format!("Alpha{i} Beta_{} GAMMA-99", rng.next_u64() % 500);
        let t1 = tokenize(&s);
        let t2 = tokenize(&s);
        assert_eq!(t1, t2);
        assert!(t1
            .iter()
            .all(|tok| tok.chars().all(|c| !c.is_ascii_uppercase())));
    }
    println!("AUGMEM_HW46_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw46_08_propfuzz_lab_wipe_live_store_fence() {
    let mut rng = XorShift64(0x4603_dead_beef_4646);
    let checks: usize = 5000;
    let shapes = [
        "/tmp/live-data/store",
        "/tmp/prod-container/store",
        "/tmp/uos-data/store",
        "/tmp/augmem-hookroot/store",
        "/nonexistent_without_fence_keyword/store",
    ];
    for i in 0..checks {
        let base = shapes[rng.next_usize(shapes.len())];
        let p = PathBuf::from(format!("{base}_{i}"));
        assert!(lab_wipe(&p).is_err());
        assert!(lab_v1_wipe(&p).is_err());
    }
    println!("AUGMEM_HW46_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw46_09_propfuzz_lane_clause_sidecar_bad_hex_refusal() {
    let hdr = "{\"rm2_clause_sidecar\":2,\"era\":\"e\",\"store\":\"s\",\"plan\":\"p\",\"dim\":2}";
    let mut rng = XorShift64(0x4604_cafe_babe_4646);
    let checks: usize = 5000;
    for i in 0..checks {
        let ch = if i % 2 == 0 {
            "A".repeat(64)
        } else {
            "b".repeat(1 + rng.next_usize(63))
        };
        let s = format!("{hdr}\n{{\"id\":1,\"ix\":0,\"s\":0,\"e\":2,\"ns\":\"n\",\"ch\":\"{ch}\",\"v\":[1.0,0.0]}}");
        assert!(Sidecar::from_jsonl(&s).is_err());
    }
    println!("AUGMEM_HW46_PROPFUZZ_CHECKS={checks}");
}
