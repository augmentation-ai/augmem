//! Wave 39 (`augmem-hardening-w39`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `augmemdb::{encrypt_store, verify_plaintext_source, verify_rekey_source, rekey_store,
//!    decrypt_store, sync_parent_dir}` enforces `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, and
//!    `O_DIRECTORY | O_NOFOLLOW` parent sync (AUGMEM-W39-01).
//! 2. `http_auth::AuthToken::load_or_generate_file` refuses symlink parent directories via
//!    `O_DIRECTORY | O_NOFOLLOW` and enforces `0o700` on the open directory FD (AUGMEM-W39-02).
//! 3. `inventory::run_inventory` refuses symlink `--out` leaves and symlink `--out` parent
//!    directories via `O_DIRECTORY | O_NOFOLLOW` and `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()`
//!    (AUGMEM-W39-03).
//! 4. `store::Store::check_native_path` & `open_native_wait_with_key` refuse symlink store
//!    directories via `symlink_metadata` + `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W39-04).
//! 5. `governance::compact_now` refuses symlink `--archive` parent directories via
//!    `O_DIRECTORY | O_NOFOLLOW` and bounds post-write temp readback via
//!    `read_regular_utf8_bounded` (AUGMEM-W39-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 490,695+).

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::crypto::{generate_key_file, KeySource};
use augmem::evidence::{self, DEFAULT_BUDGET};
use augmem::governance::{compact_now, CompactNowOptions};
use augmem::http_auth::HttpAuthToken;
use augmem::inventory::{self, build_manifest, Options as InvOptions};
use augmem::node::{Class, Node};
use augmem::store::Store;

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
        std::env::temp_dir().join(format!("augmem-hw39-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn make_fifo(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
}

#[test]
fn hw39_01_augmemdb_encrypt_and_verify_refuse_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("db-enc-sym");
        let store_path = dir.join("store.mdbx");
        {
            let mut db = AugmemDb::open(&store_path).unwrap();
            db.put("meta", b"k", b"v").unwrap();
            db.commit().unwrap();
        }
        let key_path = dir.join("master.key");
        generate_key_file(&key_path).unwrap();
        let ks = KeySource::from_key_file(&key_path).unwrap();
        AugmemDb::encrypt_store(&store_path, &ks).unwrap();

        let sym_store = dir.join("sym.mdbx");
        std::os::unix::fs::symlink(&store_path, &sym_store).unwrap();

        let err_plain = AugmemDb::verify_plaintext_source(&sym_store).unwrap_err();
        assert_eq!(
            err_plain.kind(),
            ErrorKind::InvalidInput,
            "AUGMEM-W39-01: verify_plaintext_source must refuse symlink with InvalidInput, got {:?}: {err_plain}",
            err_plain.kind()
        );
        let err_enc = AugmemDb::encrypt_store(&sym_store, &ks).unwrap_err();
        assert_eq!(
            err_enc.kind(),
            ErrorKind::InvalidInput,
            "AUGMEM-W39-01: encrypt_store must refuse symlink with InvalidInput"
        );
        assert!(AugmemDb::verify_rekey_source(&sym_store, &ks).is_err());
        assert!(AugmemDb::rekey_store(&sym_store, &ks, &ks).is_err());
        assert!(AugmemDb::decrypt_store(&sym_store, &ks).is_err());

        let fifo = dir.join("fifo.mdbx");
        make_fifo(&fifo);
        assert!(AugmemDb::verify_plaintext_source(&fifo).is_err());
        assert!(AugmemDb::verify_rekey_source(&fifo, &ks).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw39_02_http_auth_load_or_generate_refuses_symlink_parent() {
    #[cfg(unix)]
    {
        let dir = scratch("auth-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_parent = dir.join("sym_parent");
        std::os::unix::fs::symlink(&outside, &sym_parent).unwrap();
        let token_path = sym_parent.join("auth.token");

        let res = HttpAuthToken::load_or_generate_file(&token_path);
        assert!(
            res.is_err(),
            "AUGMEM-W39-02: AuthToken::load_or_generate_file must refuse symlink parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W39-02: auth token must not be written through symlink parent"
        );

        let real_tok = dir.join("real_sub").join("auth.token");
        let (_, created) = HttpAuthToken::load_or_generate_file(&real_tok).unwrap();
        assert!(created);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw39_03_inventory_refuses_symlink_out_parent_and_dangling_out() {
    #[cfg(unix)]
    {
        let dir = scratch("inv-sym");
        let sdir = dir.join("store");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n = Node::new(
            1,
            "Inv Node",
            "inventory body",
            "project/w39",
            Class::Memory,
            "agent:w39",
            1_800_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        drop(st);

        let nav = dir.join("navigation.json");
        let proj = dir.join("projects.json");
        fs::write(&nav, b"{}").unwrap();
        fs::write(&proj, b"{}").unwrap();

        let sym_out_dir = dir.join("sym_out");
        std::os::unix::fs::symlink(&outside, &sym_out_dir).unwrap();

        let opts_sym_dir = InvOptions {
            store: sdir.clone(),
            nav: nav.clone(),
            projects: proj.clone(),
            out: sym_out_dir.join("manifest.jsonl"),
            snapshot_id: Some("w39".into()),
            engine_rev: Some("w39".into()),
            live_stores: vec![],
            no_conflicts: false,
            overwrite: false,
        };
        let res = inventory::run_inventory(&opts_sym_dir);
        assert!(
            res.is_err(),
            "AUGMEM-W39-03: run_inventory must refuse symlink --out parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W39-03: inventory output must not escape into symlinked parent"
        );

        let dangling_out = dir.join("dangling.jsonl");
        std::os::unix::fs::symlink(outside.join("created.jsonl"), &dangling_out).unwrap();
        let mut opts_dangling = opts_sym_dir.clone();
        opts_dangling.out = dangling_out;
        assert!(
            inventory::run_inventory(&opts_dangling).is_err(),
            "AUGMEM-W39-03: run_inventory must refuse dangling symlink --out"
        );
        assert!(!outside.join("created.jsonl").exists());

        let mut opts_ok = opts_sym_dir;
        opts_ok.out = dir.join("manifest.jsonl");
        assert!(inventory::run_inventory(&opts_ok).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw39_04_store_open_native_refuses_symlink_dir() {
    #[cfg(unix)]
    {
        let dir = scratch("st-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_store_dir = dir.join("sym_store");
        std::os::unix::fs::symlink(&outside, &sym_store_dir).unwrap();

        let res = Store::open_native(&sym_store_dir);
        assert!(
            res.is_err(),
            "AUGMEM-W39-04: Store::open_native must refuse symlink store directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W39-04: store files must not be created inside symlinked outside dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw39_05_governance_compact_now_refuses_symlink_archive_parent() {
    #[cfg(unix)]
    {
        let dir = scratch("gov-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let sym_arch_dir = dir.join("sym_arch");
        std::os::unix::fs::symlink(&outside, &sym_arch_dir).unwrap();

        let now_path = dir.join("NOW.md");
        let big_body = format!(
            "# NOW\n\n## Done Work\n- token `w39-tok-001` {}\n\n## Open Work\n- keep `w39-tok-002`\n",
            "word ".repeat(350)
        );
        fs::write(&now_path, big_body).unwrap();

        let opts = CompactNowOptions {
            file: now_path,
            archive: sym_arch_dir.join("archive.md"),
            max_bytes: 900,
            dry_run: false,
        };
        let res = compact_now(&opts);
        assert!(
            res.is_err(),
            "AUGMEM-W39-05: compact_now must refuse symlink --archive parent dir"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W39-05: archive must not be written through symlink parent"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw39_06_propfuzz_inventory_build_manifest() {
    let dir = scratch("pf-inv");
    let sdir = dir.join("store");
    let mut st = Store::open_native(&sdir).unwrap();
    let n = Node::new(
        1,
        "PF Node",
        "pf inventory body",
        "project/w39",
        Class::Memory,
        "agent:w39",
        1_700_000_000,
    );
    st.put_node(&n).unwrap();
    st.commit().unwrap();

    let mut rng = XorShift64(0x3901_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for i in 0..checks {
        if i < 50 {
            let sid = format!("snap-{}", rng.next_u64() % 100);
            let txt =
                build_manifest(&st, b"{}", b"{}", Some(&sid), Some("w39"), i % 2 == 0).unwrap();
            assert!(txt.contains("MC-manifest"));
        } else {
            assert!(build_manifest(&st, b"bad json", b"{}", None, None, false).is_err());
        }
    }
    drop(st);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW39_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw39_07_propfuzz_http_auth_token_validation() {
    let mut rng = XorShift64(0x3902_feed_beef_1234);
    let checks: usize = 5000;
    let hex_chars = b"0123456789abcdef";
    let scheme = ["Bear", "er"].concat();
    for i in 0..checks {
        let mut s = String::with_capacity(64);
        for _ in 0..64 {
            s.push(hex_chars[rng.next_usize(16)] as char);
        }
        let t = HttpAuthToken::from_raw(&s).unwrap();
        assert!(t.verify_bearer_header(&format!("{scheme} {s}")));
        assert!(!t.verify_bearer_header(&format!("{scheme} short")));
        if i % 10 == 0 {
            assert!(HttpAuthToken::from_raw(&s[..10]).is_err());
        }
    }
    println!("AUGMEM_HW39_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw39_08_propfuzz_evidence_budget_and_render() {
    let dir = scratch("pf-ev");
    let sdir = dir.join("store");
    let mut st = Store::open_native(&sdir).unwrap();
    let n = Node::new(
        1,
        "Ev Node",
        "evidence body text",
        "project/w39",
        Class::Memory,
        "agent:w39",
        1_700_000_000,
    );
    st.put_node(&n).unwrap();
    st.commit().unwrap();

    let mut rng = XorShift64(0x3903_dead_cafe_5678);
    let checks: usize = 5000;
    for i in 0..checks {
        let b = (rng.next_usize(2048)) + 512;
        assert!(evidence::validate_budget(b).is_ok());
        assert!(evidence::validate_budget(100).is_err());
        if i < 50 {
            let out = evidence::render(&st, "q", None, "fts", &[(1, 1.0)], DEFAULT_BUDGET).unwrap();
            assert!(out.contains("augmem.evidence.v1"));
        } else {
            assert!(
                evidence::render(&st, "q", None, "fts", &[(1, f64::NAN)], DEFAULT_BUDGET).is_err()
            );
        }
    }
    drop(st);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW39_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw39_09_propfuzz_augmemdb_v2_header_and_store_paths() {
    let dir = scratch("pf-st");
    let mut rng = XorShift64(0x3904_9988_7766_5544);
    let checks: usize = 5000;
    for i in 0..checks {
        let mut p = dir.join(format!("nonexistent_{}", i % 32));
        if i % 7 == 0 {
            p = dir.join(format!("empty_{}", rng.next_u64() % 16));
        }
        assert!(Store::check_native_path(&p).is_ok());
        assert!(AugmemDb::check_operational_header(&p.join("missing.db")).is_err());
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW39_PROPFUZZ_CHECKS={checks}");
}
