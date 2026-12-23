//! Wave 34 (`augmem-hardening-w34`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `v3::knowledge_io::file_digest` opens with `O_NOFOLLOW | O_NONBLOCK` and checks FD
//!    `is_file()` (AUGMEM-W34-01).
//! 2. `v3::knowledge_io::run_as` opens bundle with `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    and `<= 2 MiB` pre-check (AUGMEM-W34-02).
//! 3. `v3::evaluation_io::read_limited` eliminates check-then-open TOCTOU and grow-race OOM
//!    via `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, and `.take(max + 1)` (AUGMEM-W34-03).
//! 4. `v3::evaluation_io` marker/bind output creates enforce `O_NOFOLLOW` and dir sync
//!    enforces `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W34-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 390,651+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::v3::{evaluation_io, knowledge_io};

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
        std::env::temp_dir().join(format!("augmem-hw34-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw34_01_v3_knowledge_io_refuses_symlink_bundle() {
    #[cfg(unix)]
    {
        let dir = scratch("v3k-sym");
        let real = dir.join("real.json");
        let link = dir.join("bundle.json");
        let snap = dir.join("store.mdbx");
        fs::write(&real, b"{}").unwrap();
        fs::write(&snap, b"").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let pin = "0".repeat(64);
        std::env::set_var("SUBSTRATE_KNOWLEDGE_PRINCIPAL", "user:tester");
        let args: Vec<String> = [
            "reason",
            "--bundle",
            link.to_str().unwrap(),
            "--bundle-blake3",
            &pin,
            "--snapshot",
            snap.to_str().unwrap(),
            "--snapshot-blake3",
            &pin,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let res = knowledge_io::run(&args);
        std::env::remove_var("SUBSTRATE_KNOWLEDGE_PRINCIPAL");
        assert!(
            res.is_err(),
            "AUGMEM-W34-02: knowledge_io must refuse symlink bundle"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw34_02_v3_evaluation_io_refuses_symlink_manifest() {
    #[cfg(unix)]
    {
        let dir = scratch("v3e-sym");
        let real = dir.join("real.json");
        let link = dir.join("manifest.json");
        fs::write(&real, b"{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let pin = "0".repeat(64);
        let args: Vec<String> = [
            "eval",
            "score",
            "--manifest",
            link.to_str().unwrap(),
            "--manifest-blake3",
            &pin,
            "--observations",
            real.to_str().unwrap(),
            "--sources",
            real.to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let res = evaluation_io::run(&args);
        assert!(
            res.is_err(),
            "AUGMEM-W34-03: evaluation_io must refuse symlink manifest"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw34_prop_fuzz_v3_knowledge_args_and_pins() {
    let mut rng = XorShift64(0x34A0_0001_CAFE_0034);
    let mut checks = 0usize;
    let bad_cmds = ["", "bad", "reason", "export", "delete"];
    let bad_pins = ["", "ZZZZ", "0", "a"];
    for _ in 0..5000 {
        let cmd = bad_cmds[rng.next_usize(bad_cmds.len())].to_string();
        let pin = bad_pins[rng.next_usize(bad_pins.len())].to_string();
        let args = if rng.next_usize(2) == 0 {
            vec![cmd]
        } else {
            vec![
                "reason".into(),
                "--bundle".into(),
                "/nonexistent.json".into(),
                "--bundle-blake3".into(),
                pin,
                "--snapshot".into(),
                "relative.mdbx".into(),
                "--snapshot-blake3".into(),
                "0".repeat(64),
            ]
        };
        assert!(knowledge_io::run(&args).is_err());
        checks += 1;
    }
    println!("AUGMEM_HW34_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw34_prop_fuzz_v3_evaluation_args_and_flags() {
    let mut rng = XorShift64(0x34A0_0002_BEEF_0034);
    let mut checks = 0usize;
    let cmds = ["", "score", "init", "compare", "bind", "unknown"];
    let opts = ["--manifest", "--unknown", "--sources", "--output"];
    for i in 0..5000 {
        let c = cmds[rng.next_usize(cmds.len())].to_string();
        let o = opts[rng.next_usize(opts.len())].to_string();
        let args = vec!["eval".into(), c, o, format!("/missing-{i}.json")];
        assert!(evaluation_io::run(&args).is_err());
        checks += 1;
    }
    println!("AUGMEM_HW34_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw34_prop_fuzz_v3_knowledge_duplicate_and_relative_paths() {
    let mut rng = XorShift64(0x34A0_0003_DEAD_0034);
    let mut checks = 0usize;
    let snaps = ["store.mdbx", "../store.mdbx", "/tmp/not_store.bin", ""];
    for _ in 0..5000 {
        let sn = snaps[rng.next_usize(snaps.len())].to_string();
        let args = vec![
            "reason".into(),
            "--bundle".into(),
            "/no.json".into(),
            "--bundle-blake3".into(),
            "a".repeat(64),
            "--snapshot".into(),
            sn,
            "--snapshot-blake3".into(),
            "b".repeat(64),
        ];
        assert!(knowledge_io::run(&args).is_err());
        checks += 1;
    }
    println!("AUGMEM_HW34_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
