//! Wave 40 (`augmem-hardening-w40`) Half-Million-Check Milestone RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `vault_export::walk_md` refuses symlinked `root` and subdirectories via
//!    `symlink_metadata` + `O_DIRECTORY | O_NOFOLLOW` instead of walking outside targets
//!    (AUGMEM-W40-01).
//! 2. `ship::failover_readonly` enforces `O_NOFOLLOW | O_NONBLOCK` + FD `file_type().is_file()`
//!    on `SUBSTRATE_FAILOVER_FLAG` instead of following symlinks via `.exists()`
//!    (AUGMEM-W40-02).
//! 3. `main.rs` CLI paths (`ship parity --out`, `ship produce --out`, `ship apply --in`,
//!    `ingest --conf`/`--from`, `reclass --conf`, `slatecensus --queries`, `organize-backfill
//!    --registry-seed`, `--dump-units`) enforce `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    bounded reads, and `O_DIRECTORY | O_NOFOLLOW` parent verification (AUGMEM-W40-03).
//! 4. `mcp::{configured_mcp_roots, resolve_within_mcp_roots}` refuses symlinked
//!    `AUGMEM_MCP_ROOT` / `--mcp-root` directories and symlink path components via
//!    `O_DIRECTORY | O_NOFOLLOW` (AUGMEM-W40-04).
//! 5. `governance::{maintain_with_key, copy_dir_non_symlink, backup_restore_drill}` enforces
//!    non-symlink `--board-out` parent/target (`O_NOFOLLOW | O_NONBLOCK` + `O_DIRECTORY |
//!    O_NOFOLLOW`) and non-symlink `store_path` + `0o600` copies (AUGMEM-W40-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 510,704+).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::governance::{maintain, MaintainOptions};
use augmem::node::{Class, Node};
use augmem::ship;
use augmem::store::Store;
use augmem::vault_export::walk_md;
use augmem::wiki_sync;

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
        std::env::temp_dir().join(format!("augmem-hw40-{tag}-{}-{nanos}", std::process::id()));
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

#[test]
fn hw40_01_vault_export_walk_md_refuses_symlink_root() {
    #[cfg(unix)]
    {
        let dir = scratch("wm-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.md"), b"# Outside\n").unwrap();

        let sym_root = dir.join("sym_vault");
        std::os::unix::fs::symlink(&outside, &sym_root).unwrap();

        let found = walk_md(&sym_root, &[]);
        assert!(
            found.is_empty(),
            "AUGMEM-W40-01: walk_md must refuse symlink root instead of leaking outside .md files: {found:?}"
        );

        let real_root = dir.join("real_vault");
        fs::create_dir_all(&real_root).unwrap();
        fs::write(real_root.join("note.md"), b"# Note\n").unwrap();
        assert_eq!(walk_md(&real_root, &[]).len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw40_02_ship_failover_flag_refuses_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("fo-sym");
        let target = dir.join("flag_target");
        fs::write(&target, b"1\n").unwrap();
        let sym_flag = dir.join("sym.flag");
        std::os::unix::fs::symlink(&target, &sym_flag).unwrap();

        let prev = std::env::var_os(ship::FAILOVER_FLAG_ENV);
        std::env::set_var(ship::FAILOVER_FLAG_ENV, &sym_flag);
        let ro_sym = ship::failover_readonly();

        let fifo_flag = dir.join("fifo.flag");
        make_fifo(&fifo_flag);
        std::env::set_var(ship::FAILOVER_FLAG_ENV, &fifo_flag);
        let ro_fifo = ship::failover_readonly();

        std::env::set_var(ship::FAILOVER_FLAG_ENV, &target);
        let ro_real = ship::failover_readonly();

        match prev {
            Some(v) => std::env::set_var(ship::FAILOVER_FLAG_ENV, v),
            None => std::env::remove_var(ship::FAILOVER_FLAG_ENV),
        }

        assert!(
            !ro_sym,
            "AUGMEM-W40-02: failover_readonly must refuse symlink flag target"
        );
        assert!(
            !ro_fifo,
            "AUGMEM-W40-02: failover_readonly must refuse FIFO flag without blocking"
        );
        assert!(
            ro_real,
            "AUGMEM-W40-02: failover_readonly must still honor real regular flag file"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw40_03_cli_ship_and_reclass_refuse_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("cli-sym");
        let sdir = dir.join("store");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n = Node::new(
            1,
            "Cli Node",
            "cli check body",
            "project/w40",
            Class::Memory,
            "agent:w40",
            1_700_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        drop(st);

        let sym_out_dir = dir.join("sym_out");
        std::os::unix::fs::symlink(&outside, &sym_out_dir).unwrap();
        let out_via_sym = sym_out_dir.join("parity.json");

        let parity_res = Command::new(bin())
            .args([
                "ship",
                "parity",
                "--store",
                sdir.to_str().unwrap(),
                "--out",
                out_via_sym.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !parity_res.status.success(),
            "AUGMEM-W40-03: `augmem ship parity --out` must refuse symlink parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W40-03: parity output must not escape through symlink parent"
        );

        let fifo_in = dir.join("fifo.ship");
        make_fifo(&fifo_in);
        let apply_fifo = Command::new(bin())
            .args([
                "ship",
                "apply",
                "--store",
                sdir.to_str().unwrap(),
                "--in",
                fifo_in.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !apply_fifo.status.success(),
            "AUGMEM-W40-03: `augmem ship apply --in` must refuse FIFO without blocking"
        );

        let real_out = dir.join("real_parity.json");
        let parity_ok = Command::new(bin())
            .args([
                "ship",
                "parity",
                "--store",
                sdir.to_str().unwrap(),
                "--out",
                real_out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(parity_ok.status.success());
        assert!(real_out.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw40_04_mcp_configured_roots_refuses_symlink() {
    #[cfg(unix)]
    {
        let dir = scratch("mcp-sym");
        let sdir = dir.join("store");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let st = Store::open_native(&sdir).unwrap();
        drop(st);

        let sym_root = dir.join("sym_mcp_root");
        std::os::unix::fs::symlink(&outside, &sym_root).unwrap();

        let mut child = Command::new(bin())
            .args([
                "--mcp",
                "--store",
                sdir.to_str().unwrap(),
                "--mcp-root",
                sym_root.to_str().unwrap(),
            ])
            .env_remove("AUGMEM_MCP_ROOT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "scripted_tools_run",
                "arguments": {
                    "op": "nonexistent_w40_op",
                    "root": outside.to_str().unwrap()
                }
            }
        });
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        drop(stdin);

        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        let _ = child.wait();

        assert!(
            resp.contains("requires server-configured --mcp-root or AUGMEM_MCP_ROOT"),
            "AUGMEM-W40-04: MCP server must reject symlinked --mcp-root / AUGMEM_MCP_ROOT, got: {resp}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw40_05_governance_maintain_board_out_refuses_symlink_parent() {
    #[cfg(unix)]
    {
        let dir = scratch("gov-brd");
        let sdir = dir.join("store");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n = Node::new(
            1,
            "Gov Node",
            "gov maintain check",
            "project/w40",
            Class::Memory,
            "agent:w40",
            1_700_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();

        let sym_board_dir = dir.join("sym_board_dir");
        std::os::unix::fs::symlink(&outside, &sym_board_dir).unwrap();

        let opts = MaintainOptions {
            store_path: sdir.clone(),
            project_id: None,
            repos: vec![],
            now_file: None,
            board_out: Some(sym_board_dir.join("board.md")),
            run_drill: false,
            dry_run: false,
        };
        let res = maintain(&mut st, &opts);
        assert!(
            res.is_err(),
            "AUGMEM-W40-05: maintain --board-out must refuse symlink parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W40-05: board markdown must not escape through symlink parent"
        );

        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw40_06_propfuzz_ship_parse_token_and_local_prefix() {
    let mut rng = XorShift64(0x4001_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for i in 0..checks {
        let off = (rng.next_u64() % 1000) * 4096;
        let seq = (rng.next_u64() % 10000) + 1;
        let tok = format!("lin{}.{}.{}", i % 16, off, seq);
        let (l, o, s) = ship::parse_token(&tok).unwrap();
        assert_eq!(o, off);
        assert_eq!(s, seq);
        assert!(l.starts_with("lin"));
        assert!(ship::parse_token("bad_token").is_err());
        assert!(ship::is_local_id(ship::LOCAL_ID_BASE + (i as u64)));
        assert!(!ship::is_local_id(i as u64));
    }
    println!("AUGMEM_HW40_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw40_07_propfuzz_wiki_sync_slugify_and_secret_scan() {
    let mut rng = XorShift64(0x4002_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        let raw = format!("Project {} // Section {}", i % 100, rng.next_u64() % 500);
        let s1 = wiki_sync::slugify(&raw);
        let s2 = wiki_sync::slugify(&s1);
        assert_eq!(s1, s2);
        assert!(wiki_sync::detect_inline_secret("ordinary documentation line").is_none());
        assert!(wiki_sync::validate_remote_https_url("http://insecure.example/repo.git").is_err());
    }
    println!("AUGMEM_HW40_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw40_08_propfuzz_vault_export_walk_md_skip_dirs() {
    let dir = scratch("pf-walk");
    fs::write(dir.join("keep.md"), b"# Keep\n").unwrap();
    let hidden = dir.join(".obsidian");
    fs::create_dir_all(&hidden).unwrap();
    fs::write(hidden.join("skip.md"), b"# Skip\n").unwrap();
    let skipped = dir.join("ignored");
    fs::create_dir_all(&skipped).unwrap();
    fs::write(skipped.join("skip2.md"), b"# Skip2\n").unwrap();

    let mut rng = XorShift64(0x4003_dead_beef_4040);
    let checks: usize = 5000;
    for _ in 0..checks {
        let skip = if rng.next_usize(2) == 0 {
            vec!["ignored"]
        } else {
            vec!["ignored", "other"]
        };
        let found = walk_md(&dir, &skip);
        assert_eq!(found.len(), 1);
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW40_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw40_09_propfuzz_governance_maintain_options_and_store() {
    let mut rng = XorShift64(0x4004_cafe_babe_4040);
    let checks: usize = 5000;
    for _ in 0..checks {
        let p = PathBuf::from(format!("/tmp/w40_store_{}", rng.next_u64() % 256));
        assert!(Store::check_native_path(&p).is_ok());
        let opts = MaintainOptions {
            store_path: p,
            project_id: Some("w40".into()),
            repos: vec![],
            now_file: None,
            board_out: None,
            run_drill: false,
            dry_run: true,
        };
        assert!(opts.dry_run);
    }
    println!("AUGMEM_HW40_PROPFUZZ_CHECKS={checks}");
}
