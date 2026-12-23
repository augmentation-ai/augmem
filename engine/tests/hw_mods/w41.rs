//! Wave 41 (`augmem-hardening-w41`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `augvault::db::{ensure_parent_dir_0700, verify_dir_0700, atomic_write_0600}` refuses
//!    symlinked ancestor directories during directory creation and enforces `O_DIRECTORY |
//!    O_NOFOLLOW` on directory checks and parent fsyncs (AUGMEM-W41-01).
//! 2. `scripted_tools::tools::jail::resolve_in` refuses symlinked read roots when `jail == true`
//!    via `symlink_metadata` + `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W41-02).
//! 3. `main.rs` CLI paths (`twincensus --out`, `board --out`, `resolve --batch`, `stats
//!    --probe-compact`) enforce `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, bounded reads, and
//!    `O_DIRECTORY | O_NOFOLLOW` parent checks (AUGMEM-W41-03).
//! 4. `scripted_tools::st_wire::read_in_root` enforces non-symlink root directory (`O_DIRECTORY |
//!    O_NOFOLLOW`) and non-symlink intermediate components before reading (AUGMEM-W41-04).
//! 5. `wire.rs` (`project_alias_canon`, `select_policy`, `class_table`) enforces `O_NOFOLLOW |
//!    O_NONBLOCK`, FD `is_file()`, and a 16 MiB cap when loading runtime config files
//!    (AUGMEM-W41-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 530,746+).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use augmem::node::{Class, Node};
use augmem::scripted_tools::st_wire::read_in_root;
use augmem::scripted_tools::tools::Ctx;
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
        std::env::temp_dir().join(format!("augmem-hw41-{tag}-{}-{nanos}", std::process::id()));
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

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_augmem")
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn hw41_01_augvault_ensure_parent_dir_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("av-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();

        let sym_root = dir.join("sym_vault_root");
        std::os::unix::fs::symlink(&outside, &sym_root).unwrap();
        let nested_vault = sym_root.join("new_sub").join("augvault.db");

        let res = augvault::db::ensure_parent_dir_0700(&nested_vault);
        assert!(
            res.is_err(),
            "AUGMEM-W41-01: augvault ensure_parent_dir_0700 must refuse symlink ancestor directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W41-01: ensure_parent_dir_0700 must not create subdirs inside symlink target"
        );

        let good_vault = dir.join("real_sub").join("augvault.db");
        assert!(augvault::db::ensure_parent_dir_0700(&good_vault).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw41_02_scripted_tools_ctx_read_text_refuses_symlink_root() {
    #[cfg(unix)]
    {
        let dir = scratch("jail-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.tsv"), b"k\tv\n1\t2\n").unwrap();

        let sym_root = dir.join("sym_root");
        std::os::unix::fs::symlink(&outside, &sym_root).unwrap();

        let ctx = Ctx::new(std::slice::from_ref(&sym_root));
        let res = ctx.read_text("secret.tsv");
        assert!(
            res.is_err(),
            "AUGMEM-W41-02: Ctx::read_text must refuse symlinked root directory"
        );

        let ctx_ok = Ctx::new(std::slice::from_ref(&outside));
        assert!(ctx_ok.read_text("secret.tsv").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw41_03_cli_board_twincensus_resolve_refuse_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("cli41-sym");
        let sdir = dir.join("store");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n = Node::new(
            1,
            "W41 Node",
            "w41 cli safety check",
            "project/w41",
            Class::Memory,
            "agent:w41",
            1_700_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        drop(st);

        let sym_out_dir = dir.join("sym_out");
        std::os::unix::fs::symlink(&outside, &sym_out_dir).unwrap();

        let board_res = Command::new(bin())
            .args([
                "board",
                "--store",
                sdir.to_str().unwrap(),
                "--out",
                sym_out_dir.join("board.md").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !board_res.status.success(),
            "AUGMEM-W41-03: `augmem board --out` must refuse symlink parent directory"
        );

        let census_res = Command::new(bin())
            .args([
                "twincensus",
                "--store",
                sdir.to_str().unwrap(),
                "--out",
                sym_out_dir.join("census.json").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !census_res.status.success(),
            "AUGMEM-W41-03: `augmem twincensus --out` must refuse symlink parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W41-03: no CLI output may escape through symlinked parent dir"
        );

        let fifo_batch = dir.join("fifo_batch.json");
        make_fifo(&fifo_batch);
        let resolve_res = Command::new(bin())
            .args([
                "resolve",
                "--store",
                sdir.to_str().unwrap(),
                "--batch",
                fifo_batch.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !resolve_res.status.success(),
            "AUGMEM-W41-03: `augmem resolve --batch` must refuse FIFO without blocking"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw41_04_scripted_tools_read_in_root_refuses_symlink_root() {
    #[cfg(unix)]
    {
        let dir = scratch("stwire-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("fixture.json"), b"{\"ok\":true}").unwrap();

        let sym_root = dir.join("sym_root");
        std::os::unix::fs::symlink(&outside, &sym_root).unwrap();

        let res = read_in_root(&sym_root, "fixture.json");
        assert!(
            res.is_err(),
            "AUGMEM-W41-04: st_wire::read_in_root must refuse symlink root directory"
        );
        assert!(read_in_root(&outside, "fixture.json").is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw41_05_wire_ingest_class_table_refuses_symlink_conf() {
    #[cfg(unix)]
    {
        let dir = scratch("wire-conf");
        let sdir = dir.join("store");
        let st = Store::open_native(&sdir).unwrap();
        drop(st);

        let real_conf = dir.join("real_classes.conf");
        fs::write(&real_conf, b"project/\tambient\n").unwrap();
        let sym_conf = dir.join("sym_classes.conf");
        std::os::unix::fs::symlink(&real_conf, &sym_conf).unwrap();

        let port_file = dir.join("augmem.port");
        let child = Command::new(bin())
            .args([
                "start",
                "--store",
                sdir.to_str().unwrap(),
                "--port",
                "0",
                "--port-file",
                port_file.to_str().unwrap(),
            ])
            .env("SUBSTRATE_INGEST_CONF", &sym_conf)
            .env("SUBSTRATE_INGEST_SELECT", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _guard = ChildGuard(child);

        let deadline = Instant::now() + Duration::from_secs(10);
        let port: u16 = loop {
            if let Ok(raw) = fs::read_to_string(&port_file) {
                if let Ok(p) = raw.trim().parse::<u16>() {
                    if p > 0 {
                        break p;
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for augmem start port file"
            );
            std::thread::sleep(Duration::from_millis(20));
        };

        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let body = b"{}";
        let req = format!(
            "POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();

        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 500 ") && resp.contains("class table:"),
            "AUGMEM-W41-05: POST /ingest class_table must fail closed on symlink SUBSTRATE_INGEST_CONF, got: {resp}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw41_06_propfuzz_augvault_hex_codec_and_symlink_refusal() {
    let mut rng = XorShift64(0x4101_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    let mut buf = [0u8; 32];
    for _ in 0..checks {
        for chunk in buf.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let hex = augvault::db::hex_encode(&buf);
        let dec = augvault::db::hex_decode(&hex).unwrap();
        assert_eq!(dec, buf);
        assert!(augvault::db::hex_decode("0").is_err());
    }
    println!("AUGMEM_HW41_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw41_07_propfuzz_st_wire_read_in_root_path_fences() {
    let dir = scratch("pf-stwire");
    let mut rng = XorShift64(0x4102_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        let rel = if i % 3 == 0 {
            format!("../escape_{}", rng.next_u64() % 100)
        } else if i % 3 == 1 {
            format!("/abs_{}", rng.next_u64() % 100)
        } else {
            "missing\0nul".to_string()
        };
        assert!(read_in_root(&dir, &rel).is_err());
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW41_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw41_08_propfuzz_scripted_tools_deny_patterns_and_jail() {
    use augmem::scripted_tools::tools::jail;
    let mut rng = XorShift64(0x4103_dead_beef_4141);
    let checks: usize = 5000;
    let deny = vec![
        ".env".to_string(),
        "*.pem".to_string(),
        "id_rsa*".to_string(),
    ];
    let root = Path::new("/tmp/w41_root");
    for i in 0..checks {
        let name = if i % 2 == 0 {
            format!("id_rsa_{}", rng.next_usize(1000))
        } else {
            format!("cert_{}.pem", rng.next_usize(1000))
        };
        assert!(jail::check_denied(&root.join(&name), root, &deny).is_err());
        assert!(jail::check_denied(&root.join("clean.tsv"), root, &deny).is_ok());
    }
    println!("AUGMEM_HW41_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw41_09_propfuzz_augvault_verify_dir_mode_checks() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("pf-vdir");
        let sub = dir.join("strict");
        fs::create_dir_all(&sub).unwrap();
        let mut rng = XorShift64(0x4104_cafe_babe_4141);
        let checks: usize = 5000;
        for i in 0..checks {
            if i % 50 == 0 {
                let bad = if rng.next_usize(2) == 0 { 0o755 } else { 0o750 };
                fs::set_permissions(&sub, fs::Permissions::from_mode(bad)).unwrap();
                assert!(augvault::db::verify_dir_0700(&sub).is_err());
            } else if i % 50 == 1 {
                fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
                assert!(augvault::db::verify_dir_0700(&sub).is_ok());
            } else {
                assert!(augvault::db::refuse_if_symlink(&sub).is_ok());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
    println!("AUGMEM_HW41_PROPFUZZ_CHECKS=5000");
}
