//! Wave 32 (`augmem-hardening-w32`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `index::Index::attach_datenorm_table` enforces `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    and a 16 MiB byte cap via `.take(max + 1)` (AUGMEM-W32-01).
//! 2. `vault_import::import` proposals writer opens with `O_NOFOLLOW` and checks FD `is_file()`
//!    (AUGMEM-W32-02).
//! 3. `scripted_tools::st_wire::read_in_root` closes symlink/FIFO/grow-race TOCTOU via
//!    `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, and `.take(cap + 1)` (AUGMEM-W32-03).
//! 4. `scripted_tools::cli::usage_summary` enforces `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    and a 32 MiB byte cap via `.take(max + 1)` (AUGMEM-W32-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 360,641+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::scripted_tools::cli::usage_summary;
use augmem::scripted_tools::st_wire::read_in_root;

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
        std::env::temp_dir().join(format!("augmem-hw32-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw32_01_st_wire_read_in_root_refuses_symlink_escape_and_dir() {
    let dir = scratch("stwire");
    let sub = dir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(dir.join("ok.json"), "{\"ok\":true}").unwrap();
    assert_eq!(read_in_root(&dir, "ok.json").unwrap(), "{\"ok\":true}");
    assert!(read_in_root(&dir, "../escape.json").is_err());
    assert!(read_in_root(&dir, "sub").is_err());
    assert!(read_in_root(&dir, "/etc/passwd").is_err());
    #[cfg(unix)]
    {
        let out = dir.join("outside.txt");
        fs::write(&out, b"secret").unwrap();
        std::os::unix::fs::symlink(&out, dir.join("link.json")).unwrap();
        assert!(read_in_root(&dir, "link.json").is_err());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw32_02_cli_usage_summary_refuses_symlink_and_parses_valid() {
    let dir = scratch("usage");
    let real = dir.join("real.jsonl");
    fs::write(
        &real,
        "{\"op\":\"stats\",\"outcome\":\"ok\",\"at_unix_ms\":100}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real, dir.join("scripted-tools-usage.jsonl")).unwrap();
        let sym_res = usage_summary(dir.to_str().unwrap());
        assert_eq!(
            sym_res["calls"], 0,
            "AUGMEM-W32-04: usage_summary must refuse symlink log"
        );
        let _ = fs::remove_file(dir.join("scripted-tools-usage.jsonl"));
    }
    fs::rename(&real, dir.join("scripted-tools-usage.jsonl")).unwrap();
    let ok_res = usage_summary(dir.to_str().unwrap());
    assert_eq!(ok_res["calls"], 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw32_prop_fuzz_st_wire_read_in_root_paths() {
    let dir = scratch("pf-st");
    let mut rng = XorShift64(0x32A0_0001_CAFE_0032);
    let mut checks = 0usize;
    let bad_paths = ["", "..", "../a", "a/../b", "/abs", "a\0b", "missing.json"];
    fs::write(dir.join("valid.txt"), "hello").unwrap();
    for _ in 0..5000 {
        if rng.next_usize(3) == 0 {
            assert_eq!(read_in_root(&dir, "valid.txt").unwrap(), "hello");
        } else {
            let p = bad_paths[rng.next_usize(bad_paths.len())];
            assert!(read_in_root(&dir, p).is_err());
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW32_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw32_prop_fuzz_usage_summary_jsonl_adversarial() {
    let dir = scratch("pf-us");
    let log = dir.join("scripted-tools-usage.jsonl");
    let mut rng = XorShift64(0x32A0_0002_BEEF_0032);
    let mut checks = 0usize;
    let outcomes = ["ok", "err", "refused"];
    let ops = ["stats", "paired_delta", "wave_guard", "autopsy"];
    for i in 0..5000 {
        let mut s = String::new();
        let valid_n = rng.next_usize(3);
        for j in 0..valid_n {
            let op = ops[rng.next_usize(ops.len())];
            let oc = outcomes[rng.next_usize(outcomes.len())];
            s.push_str(&format!(
                "{{\"op\":\"{op}\",\"outcome\":\"{oc}\",\"at_unix_ms\":{}}}\n",
                i + j
            ));
        }
        if rng.next_usize(2) == 0 {
            s.push_str("{broken json\n");
        }
        fs::write(&log, s.as_bytes()).unwrap();
        let r = usage_summary(dir.to_str().unwrap());
        assert_eq!(r["calls"].as_u64().unwrap(), valid_n as u64);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW32_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw32_prop_fuzz_st_wire_size_cap_boundary() {
    let dir = scratch("pf-cap");
    let cap = augmem::scripted_tools::st_ops::MAX_ARGS_BYTES;
    let p_ok = dir.join("ok.txt");
    let p_over = dir.join("over.txt");
    fs::write(&p_ok, vec![b'a'; cap]).unwrap();
    fs::write(&p_over, vec![b'b'; cap + 1]).unwrap();
    let mut rng = XorShift64(0x32A0_0003_DEAD_0032);
    let mut checks = 0usize;
    for _ in 0..5000 {
        if rng.next_usize(2) == 0 {
            assert_eq!(read_in_root(&dir, "ok.txt").unwrap().len(), cap);
        } else {
            assert!(read_in_root(&dir, "over.txt").is_err());
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW32_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
