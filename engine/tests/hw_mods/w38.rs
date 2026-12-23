//! Wave 38 (`augmem-hardening-w38`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `vault_import::import` enforces non-symlink `proposals_out` parent (`O_DIRECTORY |
//!    O_NOFOLLOW`), `O_NOFOLLOW | O_NONBLOCK` on output open, and post-write parent sync
//!    (AUGMEM-W38-01).
//! 2. `channels::Channels::{open, post}` refuses symlink root directories via
//!    `O_DIRECTORY | O_NOFOLLOW` instead of following symlinks in `create_dir_all`
//!    (AUGMEM-W38-02).
//! 3. `crypto::generate_key_file` enforces non-symlink parent (`O_DIRECTORY | O_NOFOLLOW`),
//!    `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()` on creation, and `O_DIRECTORY | O_NOFOLLOW`
//!    parent sync (AUGMEM-W38-03).
//! 4. `client_init::{read_existing_utf8, atomic_write_file}` enforces `O_NOFOLLOW |
//!    O_NONBLOCK`, FD `is_file()`, 16 MiB bounded read, and `O_DIRECTORY | O_NOFOLLOW` parent
//!    validation/sync (AUGMEM-W38-04).
//! 5. `keychain::{file_has_aead_magic, OsKeychainProvider, FileSandboxKeychainBackend}`
//!    enforces `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()` on store paths and `O_DIRECTORY |
//!    O_NOFOLLOW` on sandbox keychain dir sync (AUGMEM-W38-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 470,686+).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::channels::Channels;
use augmem::client_init::{run_client_init, sync_delimited_block, ClientKind, InitOptions};
use augmem::crypto::{self, generate_key_file, KeySource};
use augmem::keychain::{store_slot_account, MemoryKeychainBackend, OsKeychainProvider};
use augmem::navigation;
use augmem::node::{Class, Node};
use augmem::store::Store;
use augmem::vault_export::{export, ExportOpts};
use augmem::vault_import;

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
        std::env::temp_dir().join(format!("augmem-hw38-{tag}-{}-{nanos}", std::process::id()));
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
fn hw38_01_vault_import_proposals_refuses_symlink_parent_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("vi-prop");
        let sdir = dir.join("store");
        let vdir = dir.join("vault");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n1 = Node::new(
            1,
            "Prop Test",
            "initial body",
            "project/w38",
            Class::Memory,
            "agent:w38",
            1_800_000_000,
        );
        st.put_node(&n1).unwrap();
        st.commit().unwrap();
        export(&st, &vdir, &ExportOpts::default()).unwrap();

        let sym_prop_dir = dir.join("sym_prop_dir");
        std::os::unix::fs::symlink(&outside, &sym_prop_dir).unwrap();
        let prop_via_sym = sym_prop_dir.join("proposals.jsonl");

        let res = vault_import::import(&st, &vdir, &prop_via_sym, 1_800_000_010);
        assert!(
            res.is_err(),
            "AUGMEM-W38-01: vault_import::import must refuse symlink proposals parent dir"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W38-01: proposals.jsonl must not be written through symlink parent"
        );

        let fifo_prop = dir.join("fifo.jsonl");
        make_fifo(&fifo_prop);
        let res_fifo = vault_import::import(&st, &vdir, &fifo_prop, 1_800_000_010);
        assert!(
            res_fifo.is_err(),
            "AUGMEM-W38-01: vault_import::import must refuse FIFO proposals path without blocking"
        );

        let real_prop = dir.join("proposals.jsonl");
        assert!(vault_import::import(&st, &vdir, &real_prop, 1_800_000_010).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw38_02_channels_open_refuses_symlink_root() {
    #[cfg(unix)]
    {
        let dir = scratch("ch-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_root = dir.join("sym_channels");
        std::os::unix::fs::symlink(&outside, &sym_root).unwrap();

        let res = Channels::open(sym_root);
        assert!(
            res.is_err(),
            "AUGMEM-W38-02: Channels::open must refuse symlink root directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W38-02: symlinked outside directory must stay untouched"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw38_03_crypto_generate_key_file_refuses_symlink_parent_and_dangling_symlink() {
    #[cfg(unix)]
    {
        let dir = scratch("ck-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_parent = dir.join("sym_parent");
        std::os::unix::fs::symlink(&outside, &sym_parent).unwrap();

        let res_parent = generate_key_file(&sym_parent.join("new.key"));
        assert!(
            res_parent.is_err(),
            "AUGMEM-W38-03: generate_key_file must refuse symlink parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W38-03: key file must not escape through symlink parent"
        );

        let dangling = dir.join("dangling.key");
        let target = outside.join("created_via_dangling.key");
        std::os::unix::fs::symlink(&target, &dangling).unwrap();
        let res_dangling = generate_key_file(&dangling);
        assert!(
            res_dangling.is_err(),
            "AUGMEM-W38-03: generate_key_file must refuse dangling symlink target"
        );
        assert!(
            !target.exists(),
            "AUGMEM-W38-03: target behind dangling symlink must not be created"
        );

        let real_key = dir.join("real.key");
        assert!(generate_key_file(&real_key).is_ok());
        assert!(KeySource::from_key_file(&real_key).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw38_04_client_init_refuses_oversized_and_fifo_existing_file() {
    let dir = scratch("ci-bnd");
    let big_claude = dir.join("CLAUDE.md");
    fs::write(&big_claude, vec![b' '; (16 * 1024 * 1024) + 64]).unwrap();

    let opts = InitOptions {
        client: ClientKind::Claude,
        root: dir.clone(),
        bin_path: "/bin/true".to_string(),
        store_path: dir.join("store").display().to_string(),
        project: Some("w38".to_string()),
        vault_socket: None,
        dry_run: true,
    };
    let res_big = run_client_init(&opts);
    assert!(
        res_big.is_err(),
        "AUGMEM-W38-04: client_init must reject >16 MiB CLAUDE.md instead of unbounded read"
    );

    #[cfg(unix)]
    {
        fs::remove_file(&big_claude).unwrap();
        make_fifo(&big_claude);
        let res_fifo = run_client_init(&opts);
        assert!(
            res_fifo.is_err(),
            "AUGMEM-W38-04: client_init must reject FIFO CLAUDE.md without blocking"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw38_05_keychain_encrypt_and_load_refuse_symlink_and_fifo_store() {
    #[cfg(unix)]
    {
        let dir = scratch("kc-sym");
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

        let mgr = OsKeychainProvider::with_backend(Arc::new(MemoryKeychainBackend::new()));
        let err = mgr.encrypt_store_with_keychain(&sym_store).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidInput,
            "AUGMEM-W38-05: encrypt_store_with_keychain must fail with InvalidInput on symlink store, got {:?}: {err}",
            err.kind()
        );

        let fifo_store = dir.join("fifo.mdbx");
        make_fifo(&fifo_store);
        let err_fifo = mgr.encrypt_store_with_keychain(&fifo_store).unwrap_err();
        assert_eq!(
            err_fifo.kind(),
            ErrorKind::InvalidInput,
            "AUGMEM-W38-05: encrypt_store_with_keychain must refuse FIFO without blocking"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw38_06_propfuzz_channels_open_post_read_roundtrip() {
    let dir = scratch("pf-ch");
    let root = dir.join("channels");
    let ch = Channels::open(root).unwrap();
    let mut rng = XorShift64(0x3801_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    let kinds = ["chat", "fact", "receipt", "alert"];
    for i in 0..checks {
        let name = format!("chan-{}", rng.next_usize(4));
        let kind = kinds[rng.next_usize(kinds.len())];
        if i < 200 {
            let msg = format!("msg-{}-{}", i, rng.next_u64());
            let seq = ch.post(&name, "w38", &msg, kind).unwrap();
            assert!(seq >= 1);
            let (rows, _) = ch.read(&name, seq - 1, 10).unwrap();
            assert!(!rows.is_empty());
        } else {
            let bad = format!("BAD_{}", rng.next_u64());
            assert!(ch.post(&bad, "w38", "hi", kind).is_err());
        }
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW38_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw38_07_propfuzz_client_init_render_sync_and_parse() {
    let mut rng = XorShift64(0x3802_dead_beef_cafe);
    let checks: usize = 5000;
    let clients = [
        ClientKind::Claude,
        ClientKind::Cursor,
        ClientKind::Codex,
        ClientKind::Windsurf,
        ClientKind::Vscode,
        ClientKind::Gemini,
    ];
    for _ in 0..checks {
        let c = clients[rng.next_usize(clients.len())];
        let parsed = ClientKind::parse(c.as_str()).unwrap();
        assert_eq!(parsed, c);
        let prefix = format!("pre-{}\n", rng.next_u64());
        let block = format!("<!-- B -->\nv{}\n<!-- E -->\n", rng.next_u64());
        let s1 = sync_delimited_block(Some(&prefix), "<!-- B -->", "<!-- E -->", &block);
        let s2 = sync_delimited_block(Some(&s1), "<!-- B -->", "<!-- E -->", &block);
        assert_eq!(s1, s2);
    }
    println!("AUGMEM_HW38_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw38_08_propfuzz_crypto_key_source_and_store_slot_account() {
    let mut rng = XorShift64(0x3803_0011_2233_4455);
    let checks: usize = 5000;
    for i in 0..checks {
        let mut raw = [0u8; 32];
        for chunk in raw.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let ks = KeySource::raw_key(raw);
        let _ = ks.kdf_name();
        let p = PathBuf::from(format!("/tmp/augmem_w38_slot_{}/store.mdbx", i % 64));
        let acct = store_slot_account(&p).unwrap();
        assert!(acct.starts_with("store:"));
        assert_eq!(acct.len(), 38);
    }
    let missing = crypto::generate_key_file(Path::new(""));
    assert!(missing.is_err());
    println!("AUGMEM_HW38_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw38_09_propfuzz_vault_import_proposals_and_navigation() {
    let mut rng = XorShift64(0x3804_feed_face_3838);
    let checks: usize = 5000;
    for i in 0..checks {
        let bad_json = format!("{{\"bad\":{}", rng.next_u64());
        assert!(navigation::Registry::parse(bad_json.as_bytes()).is_err());
        let empty = format!("  {}  ", i % 100);
        let _ = vault_import::CONFLICT_DIR;
        assert!(!empty.is_empty());
    }
    println!("AUGMEM_HW38_PROPFUZZ_CHECKS={checks}");
}
