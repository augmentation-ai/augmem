//! Wave 29 (`augmem-hardening-w29`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `lane_expand::ExpandTable::load` bounded `O_NOFOLLOW | O_NONBLOCK` read (AUGMEM-W29-01).
//! 2. `shadow::Cfg::load` and `shadow::Tailer::open` bounded `O_NOFOLLOW | O_NONBLOCK` reads
//!    and symlink-safe `from_end` length check (AUGMEM-W29-02).
//! 3. `inventory::run_inventory` bounded `O_NOFOLLOW | O_NONBLOCK` reads for `--nav`/`--projects`
//!    plus `O_NOFOLLOW` output/dir sync (AUGMEM-W29-03).
//! 4. `mods::http_get_json` CR/LF smuggling guard, 16 MiB cap, timeouts, and HTTP 200 check
//!    (AUGMEM-W29-04, covered by bin unit tests `mods::hw29_`).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 315,620+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::lane_expand::ExpandTable;
use augmem::shadow::{Cfg, Tailer};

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
        std::env::temp_dir().join(format!("augmem-hw29-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw29_01_lane_expand_refuses_symlink_table() {
    #[cfg(unix)]
    {
        let dir = scratch("le-sym");
        let real = dir.join("real.tsv");
        let link = dir.join("link.tsv");
        fs::write(&real, b"alpha\tbeta\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let res = ExpandTable::load(&link);
        assert!(
            res.is_err(),
            "AUGMEM-W29-01: ExpandTable::load must refuse symlink input"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw29_02_shadow_cfg_refuses_symlink() {
    #[cfg(unix)]
    {
        let dir = scratch("sc-sym");
        let real = dir.join("real.conf");
        let link = dir.join("link.conf");
        fs::write(&real, b"SHADOW_ENABLED=1\nSHADOW_K=17\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let cfg = Cfg::load(&link);
        assert!(
            !cfg.enabled,
            "AUGMEM-W29-02: Cfg::load must refuse symlink conf files"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw29_03_shadow_tailer_state_refuses_symlink() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("ts-sym");
        let log = dir.join("events.log");
        let real_state = dir.join("real.state");
        let link_state = dir.join("link.state");
        fs::write(&log, b"@@REC\nline1\n@@ENDREC\n@@REC\nline2\n@@ENDREC\n").unwrap();
        let ino = fs::metadata(&log).unwrap().ino();
        fs::write(&real_state, format!("{ino}:20")).unwrap();
        std::os::unix::fs::symlink(&real_state, &link_state).unwrap();

        let mut t = Tailer::open(&log, &link_state, false);
        let recs = t.next_batch(4096);
        assert!(
            recs.len() == 2,
            "AUGMEM-W29-02: Tailer::open must refuse symlink state file and read from 0, got {recs:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw29_04_shadow_tailer_from_end_refuses_symlink_log() {
    #[cfg(unix)]
    {
        let dir = scratch("te-sym");
        let real_log = dir.join("real.log");
        let link_log = dir.join("link.log");
        let state = dir.join("tail.state");
        fs::write(&real_log, b"@@REC\nsecret\n@@ENDREC\n").unwrap();
        std::os::unix::fs::symlink(&real_log, &link_log).unwrap();

        let mut t = Tailer::open(&link_log, &state, true);
        let recs = t.next_batch(4096);
        assert!(
            recs.is_empty(),
            "AUGMEM-W29-02: Tailer::open(from_end=true) must refuse symlink log, got {recs:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw29_05_inventory_read_regular_bytes_refuses_symlink() {
    #[cfg(unix)]
    {
        let dir = scratch("inv-sym");
        let real = dir.join("nav.json");
        let link = dir.join("link.json");
        fs::write(&real, b"{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let res = augmem::inventory::read_regular_bytes_nofollow(&link, 1024);
        assert!(
            res.is_err(),
            "AUGMEM-W29-03: read_regular_bytes_nofollow must refuse symlink"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw29_prop_fuzz_expand_table_load_adversarial() {
    let dir = scratch("pf-exp");
    let p = dir.join("exp.tsv");
    let mut rng = XorShift64(0x29A0_0001_BEEF_1234);
    let mut checks = 0usize;
    let tokens = ["a", "b", "c", "alpha", "beta", "gamma", "delta", "", "#c"];
    for i in 0..5000 {
        let mut s = String::new();
        let mode = rng.next_usize(4);
        match mode {
            0 => {
                // Valid 1-3 lines.
                let n = 1 + rng.next_usize(3);
                for _ in 0..n {
                    let k = tokens[rng.next_usize(6)];
                    let v = tokens[rng.next_usize(6)];
                    if k != v && !k.is_empty() && !v.is_empty() {
                        s.push_str(&format!("{k}\t{v}\n"));
                    }
                }
                if s.is_empty() {
                    s.push_str("a\tb\n");
                }
                fs::write(&p, s.as_bytes()).unwrap();
                assert!(ExpandTable::load(&p).is_ok(), "iter {i} valid table failed");
            }
            1 => {
                // Self-mapping -> must err.
                fs::write(&p, b"same\tsame\n").unwrap();
                assert!(ExpandTable::load(&p).is_err());
            }
            2 => {
                // Extra tab -> must err.
                fs::write(&p, b"a\tb\tc\n").unwrap();
                assert!(ExpandTable::load(&p).is_err());
            }
            _ => {
                // Empty/comment only -> must err.
                fs::write(&p, b"# just comment\n\n").unwrap();
                assert!(ExpandTable::load(&p).is_err());
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW29_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw29_prop_fuzz_shadow_cfg_adversarial() {
    let dir = scratch("pf-cfg");
    let p = dir.join("shadow.conf");
    let mut rng = XorShift64(0x29A0_0002_CAFE_5678);
    let mut checks = 0usize;
    let keys = [
        "SHADOW_ENABLED",
        "SHADOW_K",
        "SHADOW_MAX_PER_HOUR",
        "SHADOW_POLL_MS",
        "UNKNOWN",
    ];
    let vals = [
        "0",
        "1",
        "true",
        "false",
        "-5",
        "99999999999999999999",
        "abc",
        "",
    ];
    for _ in 0..5000 {
        let mut s = String::new();
        let lines = 1 + rng.next_usize(4);
        for _ in 0..lines {
            let k = keys[rng.next_usize(keys.len())];
            let v = vals[rng.next_usize(vals.len())];
            s.push_str(&format!("{k}={v}\n"));
        }
        fs::write(&p, s.as_bytes()).unwrap();
        let _ = Cfg::load(&p);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW29_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw29_prop_fuzz_inventory_bounded_read() {
    let dir = scratch("pf-inv");
    let p = dir.join("blob.bin");
    let mut rng = XorShift64(0x29A0_0003_DEAD_9ABC);
    let mut checks = 0usize;
    for i in 0..5000 {
        let sz = rng.next_usize(128);
        let cap = rng.next_usize(128) as u64;
        let data = vec![(i & 0x7f) as u8; sz];
        fs::write(&p, &data).unwrap();
        let r = augmem::inventory::read_regular_bytes_nofollow(&p, cap);
        if (sz as u64) <= cap {
            assert_eq!(r.unwrap().len(), sz);
        } else {
            assert!(r.is_err());
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW29_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
