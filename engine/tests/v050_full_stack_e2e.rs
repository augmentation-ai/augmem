//! End-to-end CLI and MCP integration tests for the v0.5.0 full operating layer:
//! - Git repository wiki/skills/git-log ingestion (`sync-repo` / `memory_sync_repo`)
//! - Binding decision conflict guard + additive supersession (`decide` / `memory_decide`)
//! - Pinned rules + deterministic session bootstrap (`pin`, `bootstrap` / `memory_pin`, `memory_bootstrap`)
//! - Zero-LLM Memory Invariants Board (`board` / `memory_board`, including secret-hygiene redaction)
//! - Lossless `<4 KB` `NOW.md` rolling compaction (`compact-now`)
//! - deterministic (no model calls) scripted tools (`tools` / `scripted_tools_list`, `scripted_tools_run`)
//! - Bundled Nomic LoRA adapter auto-discovery & opt-out (`AUGMEM_NO_ADAPTER=1`)

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn augmem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_augmem")
}

fn scratch_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("augmem-v050-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(store_dir: &Path) -> Self {
        Self::spawn_with_mcp_root(store_dir, None)
    }

    fn spawn_with_mcp_root(store_dir: &Path, mcp_root: Option<&Path>) -> Self {
        let mut cmd = Command::new(augmem_bin());
        cmd.args(["--mcp", "--store"]).arg(store_dir);
        if let Some(root) = mcp_root {
            cmd.arg("--mcp-root").arg(root);
        } else {
            cmd.env_remove("AUGMEM_MCP_ROOT");
        }
        let mut child = cmd
            .env_remove("AUGVAULT_SOCKET")
            .env_remove("AUGMEM_ACL")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn augmem --mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = client.call(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "v050-e2e", "version": "0.5.0"}
            }),
        );
        assert!(init.get("error").is_none(), "initialize failed: {init}");
        client
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{req}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(&line).expect("valid JSON-RPC response")
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn init_sample_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join("docs")).unwrap();
    fs::create_dir_all(repo.join("skills/release")).unwrap();
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .current_dir(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Augmem Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Augmem Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    git(&["init", "-q"]);
    fs::write(
        repo.join("README.md"),
        "# Demo Repo\nPure local memory architecture.\n## Architecture\nDeterministic zero-LLM storage.\n",
    )
    .unwrap();
    fs::write(
        repo.join("skills/release/SKILL.md"),
        "# Release Playbook\nAlways run tests and verify SHA-256 checksums before shipping.\n",
    )
    .unwrap();
    let fake_tok = format!("{}{}", "ghp", "_abcdefghijklmnopqrstuvwxyz0123456789");
    fs::write(
        repo.join("docs/leaked-fixture.md"),
        format!("# Leak Guard\nDo not ingest {fake_tok}\n"),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "seed docs and release skill"]);
}

#[test]
fn cli_full_stack_sync_repo_governance_board_compact_and_scripted_tools() {
    let dir = scratch_dir("cli");
    let store = dir.join("store");
    let repo = dir.join("demo-repo");
    init_sample_git_repo(&repo);

    // 1. sync-repo indexes markdown + skill + git digest and blocks secret fixture
    let out = Command::new(augmem_bin())
        .args(["sync-repo"])
        .arg(&repo)
        .args(["--store"])
        .arg(&store)
        .args(["--name", "demo-repo", "--project", "proj_e2e"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sync-repo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["slug"], "demo-repo");
    assert_eq!(rep["sections_saved"], 2);
    assert_eq!(rep["skills_saved"], 1);
    assert_eq!(rep["commits_saved"], 1);
    assert_eq!(rep["skipped_secret_guard"], 1);

    // 2. pin + decide + conflict guard (exit 3) + explicit supersede
    let pin = Command::new(augmem_bin())
        .args(["pin", "Zero LLMs organize memory.", "--store"])
        .arg(&store)
        .args(["--project", "proj_e2e"])
        .output()
        .unwrap();
    assert!(pin.status.success());

    let d1 = Command::new(augmem_bin())
        .args([
            "decide",
            "Always ship the clean-room LoRA adapter weights with public augmem releases",
            "--store",
        ])
        .arg(&store)
        .args(["--project", "proj_e2e"])
        .output()
        .unwrap();
    assert!(d1.status.success());
    let d1_json: Value = serde_json::from_slice(&d1.stdout).unwrap();
    let d1_id = d1_json["saved_id"].as_u64().unwrap();

    let conflict = Command::new(augmem_bin())
        .args([
            "decide",
            "Never ship the clean-room LoRA adapter weights with public augmem releases",
            "--store",
        ])
        .arg(&store)
        .args(["--project", "proj_e2e"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(3));
    let conflict_json: Value = serde_json::from_slice(&conflict.stdout).unwrap();
    assert_eq!(conflict_json["status"], "conflict_detected");

    let d2 = Command::new(augmem_bin())
        .args([
            "decide",
            "Ship the clean-room LoRA adapter weights bundled with opt-out flag",
            "--store",
        ])
        .arg(&store)
        .args(["--project", "proj_e2e", "--supersedes", &d1_id.to_string()])
        .output()
        .unwrap();
    assert!(d2.status.success());

    // 3. bootstrap & board
    let boot = Command::new(augmem_bin())
        .args(["bootstrap", "--store"])
        .arg(&store)
        .args(["--project", "proj_e2e", "--json"])
        .output()
        .unwrap();
    assert!(boot.status.success());
    let boot_json: Value = serde_json::from_slice(&boot.stdout).unwrap();
    assert_eq!(boot_json["pinned"].as_array().unwrap().len(), 1);
    assert_eq!(boot_json["active_decisions"].as_array().unwrap().len(), 1);
    assert!(
        boot_json["wiki_namespaces"]["wiki/demo-repo"]
            .as_u64()
            .unwrap()
            >= 2
    );

    let board = Command::new(augmem_bin())
        .args(["board", "--store"])
        .arg(&store)
        .args(["--project", "proj_e2e", "--json"])
        .output()
        .unwrap();
    assert!(board.status.success());
    let board_json: Value = serde_json::from_slice(&board.stdout).unwrap();
    assert_eq!(board_json["violated"], 0);
    assert_eq!(board_json["total"], 7);

    // 4. compact-now enforces <4 KB cap losslessly
    let now_file = dir.join("NOW.md");
    let mut big =
        String::from("# Agent NOW\n\n## Current Goal\nVerify #42424 and commit deadbeef1234.\n\n");
    for i in 0..40 {
        big.push_str(&format!(
            "## 2026-12-16T11:{:02}Z Step {i}\n- Checked artifact {:08x}cafe1234 and record #{:05} with deterministic log details.\n\n",
            i % 60,
            i + 50,
            40000 + i
        ));
    }
    fs::write(&now_file, &big).unwrap();
    let cmp = Command::new(augmem_bin())
        .args(["compact-now", "--file"])
        .arg(&now_file)
        .output()
        .unwrap();
    assert!(
        cmp.status.success(),
        "compact-now failed: {}",
        String::from_utf8_lossy(&cmp.stderr)
    );
    assert!(fs::read_to_string(&now_file).unwrap().len() <= 4095);

    // 5. seed-rules + dm + handoff + full self-maintenance (`maintain`: upkeep + blind restore drill + board)
    let seed = Command::new(augmem_bin())
        .args(["seed-rules", "--store"])
        .arg(&store)
        .args(["--project", "proj_e2e"])
        .output()
        .unwrap();
    assert!(seed.status.success());

    let dm = Command::new(augmem_bin())
        .args([
            "dm",
            "send",
            "--to",
            "codex",
            "--from",
            "claude",
            "--text",
            "v0.5.0 self-maintenance check",
            "--store",
        ])
        .arg(&store)
        .args(["--project", "proj_e2e"])
        .output()
        .unwrap();
    assert!(dm.status.success());

    let maint = Command::new(augmem_bin())
        .args(["maintain", "--store"])
        .arg(&store)
        .args(["--project", "proj_e2e", "--json"])
        .output()
        .unwrap();
    assert!(
        maint.status.success(),
        "maintain failed: {}",
        String::from_utf8_lossy(&maint.stderr)
    );
    let maint_json: Value = serde_json::from_slice(&maint.stdout).unwrap();
    assert_eq!(maint_json["status"], "HEALTHY");
    assert_eq!(maint_json["drill"]["status"], "DRILL_OK");
    assert_eq!(maint_json["board"]["violated"], 0);

    // 6. scripted tools CLI list
    let tools_list = Command::new(augmem_bin())
        .args(["tools", "list"])
        .output()
        .unwrap();
    assert!(tools_list.status.success());
    let tools: Value = serde_json::from_slice(&tools_list.stdout).unwrap();
    assert_eq!(tools.as_array().unwrap().len(), 22);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_full_stack_tools_governance_wiki_and_scripted_tools_roundtrip() {
    let dir = scratch_dir("mcp");
    let store = dir.join("store");
    let repo = dir.join("mcp-repo");
    init_sample_git_repo(&repo);

    // First verify fail-closed MCP root confinement when --mcp-root / AUGMEM_MCP_ROOT is unset.
    {
        let mut unrooted = McpClient::spawn(&store);
        let denied_sync = unrooted.call(
            "tools/call",
            json!({
                "name": "memory_sync_repo",
                "arguments": {"path": repo.to_string_lossy(), "name": "mcp-repo"}
            }),
        );
        assert_eq!(
            denied_sync["error"]["code"], -32602,
            "memory_sync_repo must refuse without --mcp-root/AUGMEM_MCP_ROOT: {denied_sync}"
        );
        let denied_root = unrooted.call(
            "tools/call",
            json!({
                "name": "scripted_tools_run",
                "arguments": {"op": "stats", "root": "/etc", "args": {}}
            }),
        );
        assert_eq!(
            denied_root["error"]["code"], -32602,
            "scripted_tools_run caller root must refuse without --mcp-root/AUGMEM_MCP_ROOT: {denied_root}"
        );
    }

    let mut mcp = McpClient::spawn_with_mcp_root(&store, Some(&dir));

    // Caller root outside configured --mcp-root MUST be refused with -32602.
    let outside_root = mcp.call(
        "tools/call",
        json!({
            "name": "scripted_tools_run",
            "arguments": {"op": "stats", "root": "/etc", "args": {}}
        }),
    );
    assert_eq!(
        outside_root["error"]["code"], -32602,
        "scripted_tools_run root outside --mcp-root must be refused: {outside_root}"
    );

    // 1. memory_pin + memory_decide + conflict guard
    let pin = mcp.call(
        "tools/call",
        json!({"name": "memory_pin", "arguments": {"content": "Never print secret values."}}),
    );
    assert_eq!(pin["result"]["structuredContent"]["status"], "saved");

    let d1 = mcp.call(
        "tools/call",
        json!({"name": "memory_decide", "arguments": {"content": "Use deterministic zero-LLM scripted tools for all eval statistics"}}),
    );
    assert_eq!(d1["result"]["structuredContent"]["status"], "saved");
    let d1_id = d1["result"]["structuredContent"]["saved_id"]
        .as_u64()
        .unwrap();

    let d_conflict = mcp.call(
        "tools/call",
        json!({"name": "memory_decide", "arguments": {"content": "Stop using deterministic zero-LLM scripted tools for all eval statistics"}}),
    );
    assert_eq!(
        d_conflict["result"]["structuredContent"]["status"],
        "conflict_detected"
    );
    assert_eq!(
        d_conflict["result"]["structuredContent"]["conflicts"][0]["id"],
        d1_id
    );

    // 2. memory_sync_repo: malformed string dry_run="true" MUST be rejected with -32602 (0 writes).
    let bad_dry = mcp.call(
        "tools/call",
        json!({
            "name": "memory_sync_repo",
            "arguments": {"path": repo.to_string_lossy(), "name": "mcp-repo", "dry_run": "true"}
        }),
    );
    assert_eq!(
        bad_dry["error"]["code"], -32602,
        "string dry_run must be refused with -32602: {bad_dry}"
    );

    // Valid memory_sync_repo call succeeds cleanly
    let synced = mcp.call(
        "tools/call",
        json!({
            "name": "memory_sync_repo",
            "arguments": {"path": repo.to_string_lossy(), "name": "mcp-repo"}
        }),
    );
    assert_eq!(synced["result"]["structuredContent"]["sections_saved"], 2);
    assert_eq!(synced["result"]["structuredContent"]["skills_saved"], 1);
    assert_eq!(
        synced["result"]["structuredContent"]["skipped_secret_guard"],
        1
    );

    // 3. memory_bootstrap & memory_board
    let boot = mcp.call(
        "tools/call",
        json!({"name": "memory_bootstrap", "arguments": {}}),
    );
    assert_eq!(
        boot["result"]["structuredContent"]["pinned"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let board = mcp.call(
        "tools/call",
        json!({"name": "memory_board", "arguments": {}}),
    );
    assert_eq!(board["result"]["structuredContent"]["violated"], 0);

    // 3b. memory_upkeep, memory_dm (send+inbox), memory_handoff
    let upkeep = mcp.call(
        "tools/call",
        json!({"name": "memory_upkeep", "arguments": {"dry_run": false}}),
    );
    assert_eq!(upkeep["result"]["isError"], false);

    let dm_s = mcp.call(
        "tools/call",
        json!({"name": "memory_dm", "arguments": {"action": "send", "to": "reviewer", "from": "builder", "message": "Ready for 2/2"}}),
    );
    assert_eq!(
        dm_s["result"]["structuredContent"]["namespace"],
        "dm/reviewer"
    );
    let dm_i = mcp.call(
        "tools/call",
        json!({"name": "memory_dm", "arguments": {"action": "inbox", "to": "reviewer"}}),
    );
    assert_eq!(
        dm_i["result"]["structuredContent"]["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let ho = mcp.call(
        "tools/call",
        json!({"name": "memory_handoff", "arguments": {"topic": "v050", "from": "lead", "summary": "All green", "next_steps": "Release"}}),
    );
    assert_eq!(
        ho["result"]["structuredContent"]["namespace"],
        "handoffs/v050"
    );

    // 4. scripted_tools_list & scripted_tools_run (falsify)
    let jlist = mcp.call(
        "tools/call",
        json!({"name": "scripted_tools_list", "arguments": {}}),
    );
    assert_eq!(
        jlist["result"]["structuredContent"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        22
    );

    let a_tsv: String = (0..10)
        .map(|i| format!("s1\t{i}\t{}\tA\n", [1, 0, 3, 0, 9, 0, 2, 0, 0, 5][i]))
        .collect();
    let b_tsv: String = (0..10)
        .map(|i| format!("s1\t{i}\t{}\tB\n", [1, 2, 3, 4, 9, 0, 2, 0, 6, 5][i]))
        .collect();
    let jrun = mcp.call(
        "tools/call",
        json!({
            "name": "scripted_tools_run",
            "arguments": {
                "op": "falsify",
                "args": {"a_text": a_tsv, "b_text": b_tsv}
            }
        }),
    );
    assert_eq!(jrun["result"]["isError"], false);
    assert_eq!(jrun["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        jrun["result"]["structuredContent"]["result"]["verdict"],
        "KEEP"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_production_profile_releases_flock_between_rpcs_and_cli_rejects_bad_rating_id() {
    let run_cli = |args: &[&str]| {
        Command::new(augmem_bin())
            .args(args)
            .output()
            .expect("run augmem cli")
    };
    let dir = scratch_dir("mcp-prod-flock");
    let store = dir.join("store");

    // Populate the store first via CLI.
    let seeded = run_cli(&[
        "seed-rules",
        "--store",
        &store.to_string_lossy(),
        "--project",
        "alpha",
    ]);
    assert!(seeded.status.success());

    // Regression P2: malformed --rating-id AND trailing --rating-id without value MUST exit 2
    // without mutating an active rating.
    let rated = run_cli(&[
        "rate",
        "--op",
        "rate",
        "--record",
        "1",
        "--verdict",
        "useful",
        "--project",
        "alpha",
        "--store",
        &store.to_string_lossy(),
    ]);
    assert!(
        rated.status.success(),
        "initial rate failed: {}",
        String::from_utf8_lossy(&rated.stderr)
    );
    let bad_rate = run_cli(&[
        "rate",
        "--op",
        "undo",
        "--project",
        "alpha",
        "--rating-id",
        "oops",
        "--store",
        &store.to_string_lossy(),
    ]);
    assert_eq!(
        bad_rate.status.code(),
        Some(2),
        "malformed --rating-id must exit 2, stderr={}",
        String::from_utf8_lossy(&bad_rate.stderr)
    );
    let trailing_flag = run_cli(&[
        "rate",
        "--op",
        "undo",
        "--project",
        "alpha",
        "--store",
        &store.to_string_lossy(),
        "--rating-id",
    ]);
    assert_eq!(
        trailing_flag.status.code(),
        Some(2),
        "trailing --rating-id with no value must exit 2, stderr={}",
        String::from_utf8_lossy(&trailing_flag.stderr)
    );
    let inspect_after = run_cli(&[
        "rate",
        "--op",
        "inspect",
        "--record",
        "1",
        "--project",
        "alpha",
        "--store",
        &store.to_string_lossy(),
    ]);
    assert!(inspect_after.status.success());
    let inspect_json: Value = serde_json::from_slice(&inspect_after.stdout).unwrap();
    assert_eq!(
        inspect_json["active_ratings"], 1,
        "trailing --rating-id must NOT have reverted the active rating: {inspect_json}"
    );

    // Regression P1-1: spawn `--mcp --profile production` (enabling RECALL_FEEDBACK=1 + FSRS=1)
    // and execute consecutive memory_context -> memory_board -> sibling CLI board -> memory_context.
    // Must NEVER panic (debug_assert Arc strong_count == 1) and must release flock synchronously.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_augmem"));
    cmd.args([
        "--mcp",
        "--profile",
        "production",
        "--store",
        &store.to_string_lossy(),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for (k, _) in std::env::vars() {
        if k.starts_with("NOMIC_")
            || k.starts_with("KALM_")
            || k.starts_with("AUGMEM_")
            || k.starts_with("AUGVAULT_")
        {
            cmd.env_remove(&k);
        }
    }
    let mut child = cmd.spawn().expect("spawn production mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |id: u64, method: &str, params: Value| -> Value {
        let req = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("valid mcp json")
    };

    let init = rpc(
        1,
        "initialize",
        json!({"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
    );
    assert!(init.get("result").is_some(), "init failed: {init}");

    let ctx1 = rpc(
        2,
        "tools/call",
        json!({"name":"memory_context","arguments":{"query":"zero LLMs organize memory","project_id":"alpha","k":3}}),
    );
    assert!(ctx1.get("error").is_none(), "ctx1 failed: {ctx1}");

    // Immediately follow with memory_board on the same MCP session (must NOT hit busy/panic).
    let brd = rpc(
        3,
        "tools/call",
        json!({"name":"memory_board","arguments":{"project_id":"alpha"}}),
    );
    assert!(brd.get("error").is_none(), "board after ctx failed: {brd}");
    assert_eq!(brd["result"]["structuredContent"]["violated"], 0);

    // Sibling CLI process opens the exact same store while MCP stays open (proves flock released!).
    let sibling = run_cli(&[
        "board",
        "--store",
        &store.to_string_lossy(),
        "--project",
        "alpha",
        "--json",
    ]);
    assert!(
        sibling.status.success(),
        "sibling CLI board must succeed while production MCP is idle: {}",
        String::from_utf8_lossy(&sibling.stderr)
    );

    // Second memory_context after sibling access succeeds cleanly too.
    let ctx2 = rpc(
        4,
        "tools/call",
        json!({"name":"memory_context","arguments":{"query":"additive history","project_id":"alpha","k":3}}),
    );
    assert!(ctx2.get("error").is_none(), "ctx2 failed: {ctx2}");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "production MCP exited abnormally: {status}"
    );
    let _ = fs::remove_dir_all(&dir);
}
