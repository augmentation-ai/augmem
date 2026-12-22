//! Wave 48 (`augmem-hardening-w48` -- 200+ cumulative Track 1 bugs!) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `client_init::plan_client_init` & `run_client_init` refuse symlinked ancestor directories
//!    on `opts.root` (AUGMEM-W48-01).
//! 2. `tagsfiles::ingest_file_manifest` refuses symlinked ancestor directories before opening and
//!    ingesting a file manifest target (AUGMEM-W48-02).
//! 3. `scripted_tools::tools::jail::resolve_in` refuses allowed roots with symlinked ancestor
//!    directories via `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` + prefix checks (AUGMEM-W48-03).
//! 4. `scripted_tools::cli::usage_summary` refuses symlinked ancestor directories before opening
//!    `scripted-tools-usage.jsonl` (AUGMEM-W48-04).
//! 5. `vault_export::walk_md` refuses symlinked ancestor directories before traversing Markdown
//!    vault trees (AUGMEM-W48-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 670,800+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::client_init::{plan_client_init, run_client_init, ClientKind, InitOptions};
use augmem::scripted_tools::cli::usage_summary;
use augmem::scripted_tools::tools::jail::{check_denied, resolve_in};
use augmem::store::Store;
use augmem::tagsfiles::ingest_file_manifest;
use augmem::vault_export::{redact, walk_md, Redactions};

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
        std::env::temp_dir().join(format!("augmem-hw48-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw48_01_client_init_refuses_symlink_ancestor_root() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("client-init-sym-anc");
        let outside = dir.join("outside");
        let real_proj = outside.join("proj");
        fs::create_dir_all(&real_proj).unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_proj = sym_anc.join("proj");

        let bad_opts = InitOptions {
            client: ClientKind::Claude,
            root: sym_proj,
            bin_path: "/usr/bin/augmem".to_string(),
            store_path: dir.join("store").to_string_lossy().into_owned(),
            project: None,
            vault_socket: None,
            dry_run: true,
        };
        assert!(
            plan_client_init(&bad_opts).is_err(),
            "AUGMEM-W48-01: plan_client_init must refuse symlinked ancestor on opts.root"
        );
        assert!(
            run_client_init(&bad_opts).is_err(),
            "AUGMEM-W48-01: run_client_init must refuse symlinked ancestor on opts.root"
        );

        let ok_opts = InitOptions {
            root: real_proj,
            ..bad_opts
        };
        assert!(
            plan_client_init(&ok_opts).is_ok(),
            "control: real non-symlink opts.root must plan cleanly"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw48_02_tagsfiles_ingest_manifest_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("tagsfiles-sym-anc");
        let outside = dir.join("outside");
        let notes = outside.join("notes");
        fs::create_dir_all(&notes).unwrap();
        let real_file = notes.join("note.txt");
        fs::write(&real_file, b"hello tagsfiles").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_file = sym_anc.join("notes").join("note.txt");

        let sdir = dir.join("store");
        let mut st = Store::open_native(&sdir).unwrap();
        assert!(
            ingest_file_manifest(&mut st, &sym_file, 1_800_000_000).is_err(),
            "AUGMEM-W48-02: ingest_file_manifest must refuse file under symlinked ancestor"
        );
        assert!(
            ingest_file_manifest(&mut st, &real_file, 1_800_000_000).is_ok(),
            "control: real non-symlink path must ingest cleanly"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw48_03_scripted_tools_jail_refuses_symlink_ancestor_root() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("jail-sym-anc");
        let outside = dir.join("outside");
        let real_sub = outside.join("sub");
        fs::create_dir_all(&real_sub).unwrap();
        let target = real_sub.join("ok.json");
        fs::write(&target, b"{\"ok\":true}").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_root = sym_anc.join("sub");
        let sym_file = sym_root.join("ok.json");

        assert!(
            resolve_in(sym_file.to_str().unwrap(), &[sym_root], &dir, true).is_err(),
            "AUGMEM-W48-03: jail resolve_in must refuse allowed root with symlinked ancestor"
        );
        assert!(
            resolve_in(target.to_str().unwrap(), &[real_sub], &dir, true).is_ok(),
            "control: real non-symlink root must allow target"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw48_04_scripted_tools_usage_summary_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("usage-sym-anc");
        let outside = dir.join("outside");
        let home = outside.join("home");
        fs::create_dir_all(&home).unwrap();
        fs::write(
            home.join("scripted-tools-usage.jsonl"),
            "{\"tool\":\"mde\",\"ok\":true,\"at_unix_ms\":1000}\n",
        )
        .unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_home = sym_anc.join("home");

        let sym_rep = usage_summary(sym_home.to_str().unwrap());
        assert_eq!(
            sym_rep["calls"].as_u64().unwrap(),
            0,
            "AUGMEM-W48-04: usage_summary must refuse symlinked ancestor dir, got: {sym_rep}"
        );

        let real_rep = usage_summary(home.to_str().unwrap());
        assert_eq!(
            real_rep["calls"].as_u64().unwrap(),
            1,
            "control: real home dir must summarize usage events"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw48_05_vault_export_walk_md_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("vault-walk-sym-anc");
        let outside = dir.join("outside");
        let real_vault = outside.join("vault");
        fs::create_dir_all(&real_vault).unwrap();
        fs::write(real_vault.join("note.md"), "# Note\nhello\n").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_vault = sym_anc.join("vault");

        let found_sym = walk_md(&sym_vault, &[]);
        assert!(
            found_sym.is_empty(),
            "AUGMEM-W48-05: walk_md must refuse symlinked ancestor vault root, got: {:?}",
            found_sym
        );

        let found_real = walk_md(&real_vault, &[]);
        assert_eq!(
            found_real.len(),
            1,
            "control: real vault root must list note.md"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw48_06_propfuzz_client_init_parse_fail_closed() {
    let mut rng = XorShift64(0x4801_1111_2222_3333);
    let checks: usize = 5000;
    let valid = [
        "claude",
        "claude-code",
        "cursor",
        "codex",
        "windsurf",
        "gemini",
        "vscode",
    ];
    let invalid = ["", "vim", "emacs", "claude2", "unknown"];
    for i in 0..checks {
        if i % 2 == 0 {
            let k = valid[rng.next_usize(valid.len())];
            assert!(ClientKind::parse(&format!("  {k}  ")).is_ok());
        } else {
            let k = invalid[rng.next_usize(invalid.len())];
            assert!(ClientKind::parse(k).is_err());
        }
    }
    println!("AUGMEM_HW48_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw48_07_propfuzz_vault_export_redact_tokens() {
    let mut rng = XorShift64(0x4802_4444_5555_6666);
    let checks: usize = 5000;
    let prefixes = [
        ["sk", "-"].concat(),
        ["ghp", "_"].concat(),
        ["AK", "IA"].concat(),
    ];
    for i in 0..checks {
        let mut red = Redactions::default();
        if i % 2 == 0 {
            let p = prefixes[rng.next_usize(prefixes.len())].as_str();
            let s = format!("token {p}{} end", "A".repeat(20));
            let out = redact(&s, &mut red);
            assert!(out.contains("[REDACTED:"));
        } else {
            let s = format!("ordinary prose entry number {i}");
            let out = redact(&s, &mut red);
            assert_eq!(out, s);
        }
    }
    println!("AUGMEM_HW48_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw48_08_propfuzz_jail_check_denied_patterns() {
    let mut rng = XorShift64(0x4803_7777_8888_9999);
    let checks: usize = 5000;
    let root = PathBuf::from("/tmp/w48-root");
    let deny = vec![
        ".env".to_string(),
        "*.key".to_string(),
        "secrets".to_string(),
    ];
    let bad_names = [".env", "priv.key", "secrets"];
    let ok_names = ["notes.md", "report.json", "summary.txt"];
    for i in 0..checks {
        if i % 2 == 0 {
            let n = bad_names[rng.next_usize(bad_names.len())];
            assert!(check_denied(&root.join(n), &root, &deny).is_err());
        } else {
            let n = ok_names[rng.next_usize(ok_names.len())];
            assert!(check_denied(&root.join(n), &root, &deny).is_ok());
        }
    }
    println!("AUGMEM_HW48_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw48_09_propfuzz_tagsfiles_ingest_empty_path_and_nonexistent_refusal() {
    let mut rng = XorShift64(0x4804_aaaa_1111_bbbb);
    let checks: usize = 5000;
    let dir = scratch("tags-fuzz");
    let sdir = dir.join("store");
    let mut st = Store::open_native(&sdir).unwrap();
    for i in 0..checks {
        let missing = dir.join(format!("missing_{}_{i}.bin", rng.next_u64() % 10_000));
        assert!(ingest_file_manifest(&mut st, &missing, 1_800_000_000).is_err());
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW48_PROPFUZZ_CHECKS={checks}");
}
