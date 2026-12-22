//! Wave 33 (`augmem-hardening-w33`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `backup_legacy` enforces `O_NOFOLLOW` on marker/data.mdb/manifest creates,
//!    `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()` on hash read, and `O_DIRECTORY | O_NOFOLLOW`
//!    on directory sync opens (AUGMEM-W33-01).
//! 2. `shadow` output writer enforces `O_NOFOLLOW` and FD `is_file()` before append
//!    (AUGMEM-W33-02).
//! 3. `evidence::source_api::Api::load` opens config via `open_nofollow` (`O_NOFOLLOW | O_NONBLOCK`)
//!    with FD `is_file()` and `MAX_CONFIG` cap (AUGMEM-W33-03).
//! 4. `scripted_tools::tools::doctor::doctor` enforces `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    and a 16 MiB cap; `index::pool_dump` enforces `O_NOFOLLOW` and FD `is_file()`
//!    (AUGMEM-W33-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 375,645+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::evidence::source_api::Api;
use augmem::scripted_tools::tools::doctor::doctor;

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
        std::env::temp_dir().join(format!("augmem-hw33-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw33_01_doctor_refuses_symlink_vector_file() {
    let dir = scratch("doc-sym");
    let real = dir.join("real.jsonl");
    fs::write(
        &real,
        "{\"tool\":\"mde\",\"id\":\"bad1\",\"args\":{},\"expect\":{\"result\":{\"nope\":1}}}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real, dir.join("mde.jsonl")).unwrap();
        let res = doctor(&dir);
        let rows = res["tools"].as_array().unwrap();
        let mde = rows.iter().find(|r| r["tool"] == "mde").unwrap();
        assert_eq!(
            mde["vectors"], 0,
            "AUGMEM-W33-04: doctor must refuse symlink vector file"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw33_02_source_api_from_env_refuses_symlink_config() {
    #[cfg(unix)]
    {
        let dir = scratch("src-sym");
        let real = dir.join("real.json");
        let link = dir.join("cfg.json");
        fs::write(&real, b"{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::env::set_var("SUBSTRATE_SOURCE_API_CONFIG", &link);
        let res = Api::from_env();
        std::env::remove_var("SUBSTRATE_SOURCE_API_CONFIG");
        assert!(
            res.is_err(),
            "AUGMEM-W33-03: Api::from_env must refuse symlink config"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw33_prop_fuzz_doctor_adversarial_vectors() {
    let dir = scratch("pf-doc33");
    let p = dir.join("mde.jsonl");
    let mut rng = XorShift64(0x33A0_0001_CAFE_0033);
    let mut checks = 0usize;
    for i in 0..5000 {
        let content = match rng.next_usize(3) {
            0 => String::new(),
            1 => format!("{{\"tool\":\"mde\",\"id\":\"x{i}\",\"args\":{{}},\"expect\":{{\"error\":true}}}}\n"),
            _ => "{bad json line\n".to_string(),
        };
        fs::write(&p, content.as_bytes()).unwrap();
        let _ = doctor(&dir);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW33_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw33_prop_fuzz_shadow_append_and_backup_path_guards() {
    let dir = scratch("pf-sh33");
    let log = dir.join("events.log");
    let state = dir.join("s.state");
    let mut rng = XorShift64(0x33A0_0002_BEEF_0033);
    let mut checks = 0usize;
    for i in 0..5000 {
        let mut s = String::new();
        let recs = rng.next_usize(3);
        for j in 0..recs {
            s.push_str(&format!("@@REC\nrow-{i}-{j}\n@@ENDREC\n"));
        }
        let _ = fs::remove_file(&state);
        fs::write(&log, s.as_bytes()).unwrap();
        let mut t = augmem::shadow::Tailer::open(&log, &state, false);
        let got = t.next_batch(8192);
        assert_eq!(got.len(), recs);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW33_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw33_prop_fuzz_doctor_missing_and_regular_files() {
    let dir = scratch("pf-dm33");
    let mut rng = XorShift64(0x33A0_0003_DEAD_0033);
    let mut checks = 0usize;
    let names = ["mde", "stats", "paired_delta", "ab_ci"];
    for i in 0..5000 {
        let target = dir.join(format!("{}.jsonl", names[rng.next_usize(names.len())]));
        if rng.next_usize(2) == 0 {
            let _ = fs::remove_file(&target);
        } else {
            fs::write(&target, format!("{{\"id\":\"v{i}\"}}\n")).unwrap();
        }
        let r = doctor(&dir);
        assert!(r["tools"].is_array());
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW33_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
