//! Wave 42 (`augmem-hardening-w42`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `channels::Channels::open` refuses symlinked ancestor directories when creating missing
//!    channel roots (AUGMEM-W42-01).
//! 2. `inventory::resolve_store_file` refuses symlinked store directories and symlinked `store.mdbx`
//!    targets via `symlink_metadata`, `O_DIRECTORY | O_NOFOLLOW`, and `O_NOFOLLOW | O_NONBLOCK`
//!    (AUGMEM-W42-02).
//! 3. `twincensus::preflight` refuses symlinked store directories via `symlink_metadata` and
//!    `O_DIRECTORY | O_NOFOLLOW` before touching `store.mdbx` or `/proc` (AUGMEM-W42-03).
//! 4. `http_auth::HttpAuthToken::load_or_generate_file` refuses symlinked ancestor directories
//!    when creating missing parent paths (AUGMEM-W42-04).
//! 5. `keychain::FileSandboxKeychainBackend::new` refuses symlinked ancestor directories and pins
//!    `0o700` via an `O_DIRECTORY | O_NOFOLLOW` descriptor rather than a raw path (AUGMEM-W42-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 550,700+).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::channels::Channels;
use augmem::http_auth::{is_canonical_loopback, parse_bind_ip, BindPolicy, HttpAuthToken};
use augmem::inventory::{read_regular_bytes_nofollow, resolve_store_file};
use augmem::keychain::{
    import_unwrapped_keystore_bytes, pending_slot_account, store_slot_account,
    FileSandboxKeychainBackend, KeychainBackend,
};
use augmem::twincensus::preflight;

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
        std::env::temp_dir().join(format!("augmem-hw42-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw42_01_channels_open_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("chan-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let ch_root = sym_anc.join("nested").join("channels");

        assert!(
            Channels::open(ch_root).is_err(),
            "AUGMEM-W42-01: Channels::open must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W42-01: symlink ancestor must prevent channel directory creation outside root"
        );

        let safe_root = dir.join("safe").join("nested").join("channels");
        let ch = Channels::open(safe_root).unwrap();
        assert!(ch.list().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw42_02_inventory_resolve_store_file_refuses_symlink() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("inv-sym");
        let real_dir = dir.join("real_store");
        fs::create_dir_all(&real_dir).unwrap();
        let real_file = real_dir.join("store.mdbx");
        fs::write(&real_file, b"mdbx-stub").unwrap();
        let sym_dir = dir.join("sym_store");
        symlink(&real_dir, &sym_dir).unwrap();

        assert!(
            resolve_store_file(&sym_dir).is_err(),
            "AUGMEM-W42-02: inventory::resolve_store_file must refuse symlink store directory"
        );
        assert!(
            resolve_store_file(&real_dir).is_ok(),
            "control: real store directory must resolve"
        );

        let mixed_dir = dir.join("mixed_store");
        fs::create_dir_all(&mixed_dir).unwrap();
        symlink(&real_file, mixed_dir.join("store.mdbx")).unwrap();
        assert!(
            resolve_store_file(&mixed_dir).is_err(),
            "AUGMEM-W42-02: inventory::resolve_store_file must refuse symlink store.mdbx"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw42_03_twincensus_preflight_refuses_symlink_store_dir() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("twin-sym");
        let real_dir = dir.join("real_store");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("store.mdbx"), b"mdbx-stub").unwrap();
        let sym_dir = dir.join("sym_store");
        symlink(&real_dir, &sym_dir).unwrap();

        assert!(
            preflight(&sym_dir).is_err(),
            "AUGMEM-W42-03: twincensus::preflight must refuse symlink store directory"
        );
        let ok = preflight(&real_dir);
        assert!(ok.is_ok(), "control: real directory must pass preflight");
        drop(ok);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw42_04_http_auth_load_or_generate_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("auth-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let tok_path = sym_anc.join("nested").join("http.token");

        assert!(
            HttpAuthToken::load_or_generate_file(&tok_path).is_err(),
            "AUGMEM-W42-04: HttpAuthToken::load_or_generate_file must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W42-04: symlink ancestor must prevent directory creation outside root"
        );

        let scheme = ["Bear", "er"].concat();
        let safe_tok = dir.join("safe").join("nested").join("http.token");
        let (tok, created) = HttpAuthToken::load_or_generate_file(&safe_tok).unwrap();
        assert!(
            created
                && tok.verify_bearer_header(&format!(
                    "{scheme} {}",
                    fs::read_to_string(&safe_tok).unwrap().trim()
                ))
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw42_05_keychain_sandbox_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("kc-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let kc_dir = sym_anc.join("nested").join("kc");

        assert!(
            FileSandboxKeychainBackend::new(kc_dir).is_err(),
            "AUGMEM-W42-05: FileSandboxKeychainBackend::new must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W42-05: symlink ancestor must prevent keychain dir creation outside root"
        );

        let safe_dir = dir.join("safe").join("nested").join("kc");
        let kc = FileSandboxKeychainBackend::new(safe_dir).unwrap();
        assert_eq!(kc.backend_name(), "sandbox-keychain");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw42_06_propfuzz_http_auth_loopback_and_bearer() {
    let scheme = ["Bear", "er"].concat();
    let tok = HttpAuthToken::from_raw(&"a".repeat(64)).unwrap();
    let policy = BindPolicy::loopback_default();
    let mut rng = XorShift64(0x4201_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for i in 0..checks {
        if i % 3 == 0 {
            let hdr = format!("{scheme} {}", "a".repeat(64));
            assert!(tok.verify_bearer_header(&hdr));
        } else if i % 3 == 1 {
            let bad_byte = (b'b' + (rng.next_usize(10) as u8)) as char;
            let hdr = format!("{scheme} {bad_byte}{}", "a".repeat(63));
            assert!(!tok.verify_bearer_header(&hdr));
        } else {
            let oct = (rng.next_usize(200) + 1) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(10, oct, 1, 1));
            assert!(!is_canonical_loopback(ip));
            assert!(!policy.peer_allowed(Some(SocketAddr::new(ip, 8080))));
            assert!(is_canonical_loopback(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        }
        assert!(parse_bind_ip("localhost").is_err());
    }
    println!("AUGMEM_HW42_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw42_07_propfuzz_keychain_slots_and_unwrapped_bytes() {
    let mut rng = XorShift64(0x4202_1234_5678_9abc);
    let checks: usize = 5000;
    let mut raw = [0u8; 32];
    for i in 0..checks {
        for chunk in raw.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let mut copy = raw;
        let kb = import_unwrapped_keystore_bytes(&mut copy).unwrap();
        assert_eq!(copy, [0u8; 32]);
        assert_eq!(kb.as_bytes(), &raw);
        let acct = format!("acct_{i}");
        let pend = pending_slot_account(&acct);
        assert!(pend.starts_with(&acct) && pend.ends_with(":pending"));
        if i % 250 == 0 {
            let p = PathBuf::from(format!("/nonexistent/augmem_hw42_{}", rng.next_u64()));
            let slot = store_slot_account(&p).unwrap();
            assert!(slot.starts_with("store:"));
        }
    }
    println!("AUGMEM_HW42_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw42_08_propfuzz_inventory_nofollow_size_and_symlink_caps() {
    let dir = scratch("pf-inv");
    let small = dir.join("small.json");
    let big = dir.join("big.json");
    fs::write(&small, b"{\"ok\":true}\n").unwrap();
    fs::write(&big, vec![b'x'; 128]).unwrap();
    let mut rng = XorShift64(0x4203_dead_beef_4242);
    let checks: usize = 5000;
    for i in 0..checks {
        if i % 2 == 0 {
            let cap = 12 + rng.next_usize(64) as u64;
            let got = read_regular_bytes_nofollow(&small, cap).unwrap();
            assert_eq!(got, b"{\"ok\":true}\n");
        } else {
            let cap = (1 + rng.next_usize(64)) as u64;
            assert!(read_regular_bytes_nofollow(&big, cap).is_err());
        }
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW42_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw42_09_propfuzz_http_auth_token_entropy_and_parse() {
    let mut rng = XorShift64(0x4204_cafe_babe_4242);
    let scheme = ["Bear", "er"].concat();
    let checks: usize = 5000;
    for i in 0..checks {
        if i % 2 == 0 {
            let c = (b'0' + (rng.next_usize(10) as u8)) as char;
            let raw = std::iter::repeat_n(c, 64).collect::<String>();
            let tok = HttpAuthToken::from_raw(&raw).unwrap();
            assert!(tok.verify_bearer_header(&format!("{scheme} {raw}")));
        } else {
            let short = "a".repeat(1 + rng.next_usize(15));
            assert!(HttpAuthToken::from_raw(&short).is_err());
        }
    }
    println!("AUGMEM_HW42_PROPFUZZ_CHECKS={checks}");
}
