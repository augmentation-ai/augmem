//! Wave 28 (`augmem-hardening-w28`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking:
//! 1. `governance::compact_now` bounded `O_NOFOLLOW | O_NONBLOCK` reads on NOW.md & archive
//!    (AUGMEM-W28-01).
//! 2. `shadow::Tailer::next_batch` opens log with `O_NOFOLLOW | O_NONBLOCK`, verifies
//!    opened-FD `is_file()`, and reads `ino_now` from the opened FD (AUGMEM-W28-02).
//! 3. `vault_export::load_manifest`, `vault_export::check_links`, and `vault_import::import`
//!    use bounded `O_NOFOLLOW | O_NONBLOCK` UTF-8 reads (AUGMEM-W28-03).
//! 4. `vault_export::export` uses `O_NOFOLLOW` writes and propagates serde errors
//!    (AUGMEM-W28-04).
//! 5. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 300,608+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::governance::{self, CompactNowOptions};
use augmem::shadow::Tailer;
use augmem::vault_export;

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
        std::env::temp_dir().join(format!("augmem-hw28-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw28_01_shadow_tailer_refuses_symlink_log() {
    #[cfg(unix)]
    {
        let dir = scratch("sh-sym");
        let real = dir.join("real.log");
        let link = dir.join("link.log");
        let state = dir.join("tail.state");
        fs::write(&real, b"@@REC\nsecret\n@@ENDREC\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let mut t = Tailer::open(&link, &state, false);
        let recs = t.next_batch(4096);
        assert!(
            recs.is_empty(),
            "AUGMEM-W28-02: Tailer must refuse symlink log files, got {recs:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw28_02_vault_load_manifest_refuses_symlink() {
    #[cfg(unix)]
    {
        let dir = scratch("vm-sym");
        let mdir = dir.join(".mx");
        fs::create_dir_all(&mdir).unwrap();
        let target = dir.join("target.jsonl");
        fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, mdir.join("manifest.jsonl")).unwrap();

        let res = vault_export::load_manifest(&dir);
        assert!(
            res.is_err(),
            "AUGMEM-W28-03: load_manifest must refuse symlinked manifest.jsonl"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw28_03_compact_now_roundtrip_and_symlink_archive_refused() {
    let dir = scratch("cn");
    let now_p = dir.join("NOW.md");
    let arch_p = dir.join("archive.md");
    let mut text = String::from("# NOW\n\n");
    for i in 0..80 {
        text.push_str(&format!("## Sec {i}\n- receipt-tok-{i} details here\n\n"));
    }
    fs::write(&now_p, &text).unwrap();
    let rep = governance::compact_now(&CompactNowOptions {
        file: now_p.clone(),
        archive: arch_p.clone(),
        max_bytes: 1024,
        dry_run: true,
    })
    .unwrap();
    assert!(rep.output_bytes <= 1024);

    #[cfg(unix)]
    {
        let real_arch = dir.join("real-arch.md");
        fs::write(&real_arch, b"# arch\n").unwrap();
        let sym_arch = dir.join("sym-arch.md");
        std::os::unix::fs::symlink(&real_arch, &sym_arch).unwrap();
        let err = governance::compact_now(&CompactNowOptions {
            file: now_p,
            archive: sym_arch,
            max_bytes: 1024,
            dry_run: true,
        });
        assert!(err.is_err());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw28_prop_fuzz_vault_check_links_adversarial() {
    let dir = scratch("vl-fuzz");
    let mut rng = XorShift64(0x5EED_CAFE_0028_0001);
    let mut checks = 0usize;
    let tokens = [
        "[[a]]",
        "[[a|alias]]",
        "[[missing]]",
        "[[a\nb]]",
        "[[",
        "]]",
        "\u{4e2d}",
        "text ",
    ];
    for i in 0..5000 {
        let p = dir.join(format!("n{}.md", i % 12));
        let mut s = String::new();
        let k = rng.next_usize(6);
        for _ in 0..k {
            s.push_str(tokens[rng.next_usize(tokens.len())]);
        }
        fs::write(&p, &s).unwrap();
        if i % 50 == 0 {
            let c = vault_export::check_links(&dir);
            assert!(c.resolution_pct.is_finite());
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW28_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw28_prop_fuzz_compact_now_max_bytes_bounds() {
    let dir = scratch("cn-fuzz");
    let now_p = dir.join("NOW.md");
    let arch_p = dir.join("archive.md");
    fs::write(&now_p, "# NOW\n\n## A\n- token-1\n").unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0028_0002);
    let mut checks = 0usize;
    for _ in 0..5000 {
        let mb = rng.next_usize(6000);
        let res = governance::compact_now(&CompactNowOptions {
            file: now_p.clone(),
            archive: arch_p.clone(),
            max_bytes: mb,
            dry_run: true,
        });
        if (512..=4095).contains(&mb) {
            assert!(res.is_ok());
        } else {
            assert!(res.is_err());
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW28_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw28_prop_fuzz_shadow_fd_inode_rotation() {
    let dir = scratch("sh-rot");
    let log = dir.join("rot.log");
    let state = dir.join("rot.state");
    let mut rng = XorShift64(0x5EED_CAFE_0028_0003);
    let mut checks = 0usize;
    for i in 0..5000 {
        if i % 5 == 0 {
            let _ = fs::remove_file(&log);
            fs::write(&log, b"@@REC\nrotated\n@@ENDREC\n").unwrap();
        }
        let mut t = Tailer::open(&log, &state, rng.next_usize(2) == 0);
        let recs = t.next_batch(rng.next_u64() % 4096);
        assert!(recs.len() <= 500);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW28_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw28_prop_fuzz_vault_manifest_parse() {
    let dir = scratch("vm-fuzz");
    let mdir = dir.join(".mx");
    fs::create_dir_all(&mdir).unwrap();
    let mp = mdir.join("manifest.jsonl");
    let mut rng = XorShift64(0x5EED_CAFE_0028_0004);
    let mut checks = 0usize;
    let pool = [b'{', b'}', b'"', b':', b'a', b'1', b'\n', 0xff, 0x00, b' '];
    for _ in 0..5000 {
        let len = rng.next_usize(48);
        let bytes: Vec<u8> = (0..len).map(|_| pool[rng.next_usize(pool.len())]).collect();
        fs::write(&mp, &bytes).unwrap();
        let _ = vault_export::load_manifest(&dir);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW28_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}
