//! Wave 47 (`augmem-hardening-w47`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `augvault::db::verify_dir_0700` / `ensure_parent_dir_0700` / `VaultDb::open_readonly_envelope`
//!    refuse symlinked ancestor directories (AUGMEM-W47-01).
//! 2. `store::Store::check_native_path` and `open_native_readonly_file` refuse symlinked ancestor
//!    directories on existing store paths (AUGMEM-W47-02).
//! 3. `wiki_sync::sync_repo` refuses symlinked ancestor directories on local repository source
//!    paths before canonicalizing or indexing (AUGMEM-W47-03).
//! 4. `scripted_tools::tools::doctor::doctor` refuses symlinked `vdir` directories and symlinked
//!    ancestors before loading vector `.jsonl` fixtures (AUGMEM-W47-04).
//! 5. `mcp` directory confinement (`verify_non_symlink_mcp_dir` / `resolve_within_mcp_roots`)
//!    refuses paths traversing external symlinked ancestors via `O_DIRECTORY | O_NOFOLLOW` +
//!    prefix symlink checks (AUGMEM-W47-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 650,800+).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::mcp::{read_mcp_frame, McpFrame};
use augmem::scripted_tools::tools::doctor::{close as doctor_close, doctor};
use augmem::store::Store;
use augmem::wiki_sync::{slugify, sync_repo, validate_remote_https_url, SyncRepoOptions};
use augvault::broker::{scrub_secrets, validate_https_pinned_url};
use augvault::db::{verify_dir_0700, Argon2Cost, VaultDb};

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
        std::env::temp_dir().join(format!("augmem-hw47-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw47_01_augvault_verify_dir_and_open_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = scratch("augvault-sym-anc");
        let outside = dir.join("outside");
        let vault_dir = outside.join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let real_dbf = vault_dir.join("augvault.dbf");
        let _ = VaultDb::create(
            &real_dbf,
            b"w47-test-passphrase",
            Argon2Cost::fast_for_tests(),
        )
        .unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_vault_dir = sym_anc.join("vault");
        let sym_dbf = sym_vault_dir.join("augvault.dbf");

        assert!(
            verify_dir_0700(&sym_vault_dir).is_err(),
            "AUGMEM-W47-01: verify_dir_0700 must refuse symlinked ancestor dir"
        );
        assert!(
            VaultDb::open_readonly_envelope(&sym_dbf).is_err(),
            "AUGMEM-W47-01: VaultDb::open_readonly_envelope must refuse symlinked ancestor dir"
        );
        assert!(
            VaultDb::open_readonly_envelope(&real_dbf).is_ok(),
            "control: real non-symlink vault dir must open"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw47_02_store_check_native_and_readonly_refuse_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("store-sym-anc");
        let outside = dir.join("outside");
        let real_store = outside.join("real_store");
        fs::create_dir_all(&outside).unwrap();

        let st = Store::open_native(&real_store).unwrap();
        drop(st);

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_store = sym_anc.join("real_store");

        assert!(
            Store::check_native_path(&sym_store).is_err(),
            "AUGMEM-W47-02: Store::check_native_path must refuse symlinked ancestor"
        );
        assert!(
            Store::open_native(&sym_store).is_err(),
            "AUGMEM-W47-02: Store::open_native must refuse symlinked ancestor"
        );
        assert!(
            Store::open_native_readonly_file(&sym_store.join("store.mdbx")).is_err(),
            "AUGMEM-W47-02: Store::open_native_readonly_file must refuse symlinked ancestor"
        );
        assert!(
            Store::open_native_readonly_file(&real_store.join("store.mdbx")).is_ok(),
            "control: real non-symlink store must open read-only"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw47_03_wiki_sync_local_source_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("wikisync-sym-anc");
        let outside = dir.join("outside");
        let repo = outside.join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("README.md"), "# Test\nBody\n").unwrap();

        assert!(Command::new("git")
            .arg("init")
            .arg("-q")
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["add", "README.md"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_repo = sym_anc.join("repo");

        let sdir = dir.join("store");
        let mut st = Store::open_native(&sdir).unwrap();
        let mut opts = SyncRepoOptions::default();
        opts.source = sym_repo.to_string_lossy().into_owned();
        opts.dry_run = true;

        assert!(
            sync_repo(&mut st, &opts).is_err(),
            "AUGMEM-W47-03: wiki_sync::sync_repo must refuse symlinked ancestor on local source"
        );

        opts.source = repo.to_string_lossy().into_owned();
        let ok = sync_repo(&mut st, &opts).unwrap();
        assert!(
            ok.files_scanned >= 1,
            "control: real repo path must scan README.md"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw47_04_scripted_tools_doctor_refuses_symlink_vdir() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("doctor-sym-vdir");
        let real_vdir = dir.join("real_vdir");
        fs::create_dir_all(&real_vdir).unwrap();
        let line = "{\"tool\":\"mde\",\"id\":\"v1\",\"args\":{},\"expect\":{\"error\":true}}\n";
        fs::write(real_vdir.join("mde.jsonl"), line).unwrap();

        let sym_vdir = dir.join("sym_vdir");
        symlink(&real_vdir, &sym_vdir).unwrap();

        let report_sym = doctor(&sym_vdir);
        let mde_sym = report_sym["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tool"] == "mde")
            .unwrap();
        assert_eq!(
            mde_sym["vectors"].as_u64().unwrap(),
            0,
            "AUGMEM-W47-04: doctor(vdir) must refuse symlinked vdir, got: {mde_sym}"
        );

        let report_real = doctor(&real_vdir);
        let mde_real = report_real["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tool"] == "mde")
            .unwrap();
        assert_eq!(
            mde_real["vectors"].as_u64().unwrap(),
            1,
            "control: real vdir must load vector file"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw47_05_mcp_root_resolution_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("mcp-sym-anc");
        let sdir = dir.join("store");
        let st = Store::open_native(&sdir).unwrap();
        drop(st);

        let allowed_root = dir.join("allowed_root");
        let sub = allowed_root.join("sub");
        fs::create_dir_all(&sub).unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&allowed_root, &sym_anc).unwrap();
        let sym_sub = sym_anc.join("sub");

        let mut child = Command::new(env!("CARGO_BIN_EXE_augmem"))
            .args(["--mcp", "--store", sdir.to_str().unwrap()])
            .env("AUGMEM_MCP_ROOT", &allowed_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let bad_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "scripted_tools_run",
                "arguments": {
                    "op": "nonexistent_w47_op",
                    "root": sym_sub.to_str().unwrap()
                }
            }
        });
        let ok_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scripted_tools_run",
                "arguments": {
                    "op": "nonexistent_w47_op",
                    "root": sub.to_str().unwrap()
                }
            }
        });
        writeln!(stdin, "{bad_req}").unwrap();
        writeln!(stdin, "{ok_req}").unwrap();
        stdin.flush().unwrap();
        drop(stdin);

        let mut resp1 = String::new();
        let mut resp2 = String::new();
        stdout.read_line(&mut resp1).unwrap();
        stdout.read_line(&mut resp2).unwrap();
        let _ = child.wait();

        assert!(
            resp1.contains("must be a real non-symlink directory") || resp1.contains("symlink"),
            "AUGMEM-W47-05: MCP root resolution must refuse symlinked ancestor, got: {resp1}"
        );
        assert!(
            resp2.contains("unknown") || resp2.contains("nonexistent_w47_op"),
            "control: real non-symlink subpath under AUGMEM_MCP_ROOT should reach op dispatch, got: {resp2}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw47_06_propfuzz_augvault_validate_url_and_domain_pin() {
    let mut rng = XorShift64(0x4701_1234_5678_9abc);
    let checks: usize = 5000;
    let hosts = [
        "api.example.com",
        "sub.api.example.com",
        "evil.org",
        "example.com",
    ];
    let schemes = ["https://", "http://", "file://", "ftp://"];
    for i in 0..checks {
        let host = hosts[rng.next_usize(hosts.len())];
        let scheme = schemes[rng.next_usize(schemes.len())];
        let url = if i % 5 == 0 {
            format!("{scheme}user@{host}/v1")
        } else {
            format!("{scheme}{host}/v1/item?k={i}")
        };
        let pins = vec!["*.example.com".to_string()];
        let res = validate_https_pinned_url(&url, "cred1", &pins);
        let should_pass = scheme == "https://"
            && i % 5 != 0
            && (host == "api.example.com" || host == "sub.api.example.com");
        assert_eq!(res.is_ok(), should_pass, "url={url}");
        let (scrubbed, n) = scrub_secrets(&format!("tok={host}"), &[host]);
        assert!(!scrubbed.contains(host));
        assert_eq!(n, 1);
    }
    println!("AUGMEM_HW47_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw47_07_propfuzz_wiki_sync_slugify_and_url_validation() {
    let mut rng = XorShift64(0x4702_aaaa_bbbb_cccc);
    let checks: usize = 5000;
    let alphabet = b"abcXYZ012-_/.: ";
    for i in 0..checks {
        let len = 1 + rng.next_usize(24);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            s.push(alphabet[rng.next_usize(alphabet.len())] as char);
        }
        let slug = slugify(&s);
        assert!(!slug.is_empty());
        assert!(slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        if i % 3 == 0 {
            let user = "user";
            let pass = "pass";
            let url = format!("https://{user}:{pass}@github.com/org/repo-{i}");
            assert!(validate_remote_https_url(&url).is_err());
        } else if i % 3 == 1 {
            let url = format!("http://github.com/org/repo-{i}");
            assert!(validate_remote_https_url(&url).is_err());
        } else {
            let url = format!("https://github.com/org/repo-{i}");
            assert!(validate_remote_https_url(&url).is_ok());
        }
    }
    println!("AUGMEM_HW47_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw47_08_propfuzz_doctor_close_symmetry_and_tolerance() {
    let mut rng = XorShift64(0x4703_9999_8888_7777);
    let checks: usize = 5000;
    for i in 0..checks {
        let v = ((rng.next_u64() % 100_000) as f64) / 100.0;
        let eps = if i % 2 == 0 { 1e-12 } else { 1e-3 };
        let a = serde_json::json!(v);
        let b = serde_json::json!(v + eps);
        let eq = doctor_close(&a, &b);
        if i % 2 == 0 {
            assert!(eq, "v={v} eps={eps}");
        } else {
            assert!(!eq, "v={v} eps={eps}");
        }
    }
    println!("AUGMEM_HW47_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw47_09_propfuzz_mcp_read_frame_bounds_and_utf8() {
    let mut rng = XorShift64(0x4704_cafe_babe_1234);
    let checks: usize = 5000;
    for i in 0..checks {
        let cap = 32;
        if i % 3 == 0 {
            let payload_len = 1 + rng.next_usize(cap - 1);
            let mut raw = vec![b'a'; payload_len];
            raw.push(b'\n');
            let mut r = std::io::Cursor::new(raw);
            assert!(matches!(read_mcp_frame(&mut r, cap), McpFrame::Line(_)));
        } else if i % 3 == 1 {
            let payload_len = cap + 1 + rng.next_usize(32);
            let mut raw = vec![b'b'; payload_len];
            raw.push(b'\n');
            let mut r = std::io::Cursor::new(raw);
            assert_eq!(read_mcp_frame(&mut r, cap), McpFrame::Oversized);
        } else {
            let mut raw = vec![0xff, 0xfe, b'x'];
            raw.push(b'\n');
            let mut r = std::io::Cursor::new(raw);
            assert_eq!(read_mcp_frame(&mut r, cap), McpFrame::InvalidUtf8);
        }
    }
    println!("AUGMEM_HW47_PROPFUZZ_CHECKS={checks}");
}
