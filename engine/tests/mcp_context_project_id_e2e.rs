use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct McpProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpProc {
    fn spawn(store_dir: &Path) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_augmem"));
        for k in [
            "AUGMEM_KEY_FILE",
            "AUGMEM_PASSPHRASE_FILE",
            "AUGMEM_PASSPHRASE",
            "AUGMEM_KEYCHAIN",
            "AUGMEM_MCP_PRINCIPAL",
            concat!("SUB", "STRATE_MCP_PRINCIPAL"),
            concat!("SUB", "STRATE_ACL"),
            concat!("SUB", "STRATE_PROJECT_BINDING"),
            concat!("SUB", "STRATE_PROJECT_ALIAS_FILE"),
        ] {
            cmd.env_remove(k);
        }
        cmd.arg("--mcp")
            .arg("--store")
            .arg(store_dir)
            .env("AUGMEM_MCP_LOCK_WAIT_MS", "5000")
            .env("AUGMEM_ENGINE_RERANK", "0")
            .env(concat!("SUB", "STRATE_LANES"), "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn augmem --mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let mut proc = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = proc.call(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "mcp-context-project-id-e2e", "version": "1.0" }
            }),
        );
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        proc.notify("notifications/initialized", json!({}));
        proc
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&req).unwrap();
        writeln!(self.stdin, "{line}").expect("write request");
        self.stdin.flush().expect("flush stdin");

        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .expect("read response");
        assert!(n > 0, "unexpected EOF waiting for {method}");
        let resp: Value = serde_json::from_str(resp_line.trim()).expect("valid json-rpc");
        assert_eq!(resp["id"], json!(id));
        resp
    }

    fn notify(&mut self, method: &str, params: Value) {
        let req = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&req).unwrap();
        writeln!(self.stdin, "{line}").expect("write notification");
        self.stdin.flush().expect("flush stdin");
    }
}

impl Drop for McpProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("augmem-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn call_memory_context(mcp: &mut McpProc, arguments: Value) -> Value {
    mcp.call(
        "tools/call",
        json!({
            "name": "memory_context",
            "arguments": arguments,
        }),
    )
}

#[test]
fn mcp_memory_context_forwards_project_id_and_enforces_project_scope_fence() {
    let tmp = TempDir::new("mcp-ctx-project-id-fence");
    let store_dir = tmp.path().join("store");
    let jsonl_path = tmp.path().join("seed.jsonl");
    let conf_path = tmp.path().join("classes.conf");
    std::fs::write(&conf_path, "reference/\tondemand\n").expect("write classes.conf");

    let rows = [
        json!({
            "id": 1,
            "namespace": "projects.alpha.ops",
            "content": "cobalt relay checklist for project alpha uses alpha-cobalt-marker-901",
            "importance": 0.9,
            "actor": "e2e",
            "source": "mcp_context_project_id_e2e",
            "organization": { "tenant_id": "personal", "project_id": "alpha" }
        }),
        json!({
            "id": 2,
            "namespace": "projects.beta.ops",
            "content": "cobalt relay checklist for project beta uses beta-crimson-marker-902",
            "importance": 0.9,
            "actor": "e2e",
            "source": "mcp_context_project_id_e2e",
            "organization": { "tenant_id": "personal", "project_id": "beta" }
        }),
        json!({
            "id": 3,
            "namespace": "personal/notes",
            "content": "cobalt relay checklist personal unfiled note shared-amber-marker-903",
            "importance": 0.8,
            "actor": "e2e",
            "source": "mcp_context_project_id_e2e"
        }),
    ];
    let seed = format!(
        "{}\n",
        rows.iter()
            .map(|row| serde_json::to_string(row).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
    std::fs::write(&jsonl_path, seed).expect("write seed jsonl");

    let ingest = Command::new(env!("CARGO_BIN_EXE_augmem"))
        .arg("ingest")
        .arg("--from")
        .arg(&jsonl_path)
        .arg("--conf")
        .arg(&conf_path)
        .arg("--store")
        .arg(&store_dir)
        .output()
        .expect("run augmem ingest");
    assert!(
        ingest.status.success(),
        "ingest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ingest.stdout),
        String::from_utf8_lossy(&ingest.stderr)
    );

    let mut mcp = McpProc::spawn(&store_dir);

    // 1. Bare slug project_id="alpha" succeeds and enforces leak fence against project "beta".
    let alpha_resp = call_memory_context(
        &mut mcp,
        json!({
            "query": "cobalt relay checklist",
            "project_id": "alpha",
            "k": 6,
            "render": "v3"
        }),
    );
    assert_eq!(
        alpha_resp["result"]["isError"],
        json!(false),
        "memory_context with project_id must succeed: {alpha_resp}"
    );
    let alpha_blob = serde_json::to_string(&alpha_resp["result"]).unwrap();
    assert!(
        alpha_blob.contains("alpha-cobalt-marker-901"),
        "expected bound alpha record in context: {alpha_resp}"
    );
    assert!(
        !alpha_blob.contains("beta-crimson-marker-902"),
        "other project record must be fenced out: {alpha_resp}"
    );

    // 2. Typed-record prefix form project_id="project:beta" normalizes cleanly to "beta".
    let beta_resp = call_memory_context(
        &mut mcp,
        json!({
            "query": "cobalt relay checklist",
            "project_id": "project:beta",
            "k": 6,
            "render": "v3"
        }),
    );
    assert_eq!(
        beta_resp["result"]["isError"],
        json!(false),
        "memory_context with project:beta must succeed: {beta_resp}"
    );
    let beta_blob = serde_json::to_string(&beta_resp["result"]).unwrap();
    assert!(
        beta_blob.contains("beta-crimson-marker-902"),
        "expected bound beta record in context: {beta_resp}"
    );
    assert!(
        !beta_blob.contains("alpha-cobalt-marker-901"),
        "alpha record must be fenced out under project:beta: {beta_resp}"
    );

    // 3. Case-insensitive prefix + whitespace trimming: "  PROJECT: alpha  " -> "alpha".
    let ci_resp = call_memory_context(
        &mut mcp,
        json!({
            "query": "cobalt relay checklist",
            "project_id": "  PROJECT: alpha  ",
            "k": 6,
            "render": "v3"
        }),
    );
    assert_eq!(
        ci_resp["result"]["isError"],
        json!(false),
        "case-insensitive project: prefix must succeed: {ci_resp}"
    );
    let ci_blob = serde_json::to_string(&ci_resp["result"]).unwrap();
    assert!(
        ci_blob.contains("alpha-cobalt-marker-901"),
        "expected alpha record: {ci_resp}"
    );
    assert!(
        !ci_blob.contains("beta-crimson-marker-902"),
        "beta record must be fenced out: {ci_resp}"
    );

    // 4. Empty, whitespace, bare "project:", "global", and multi-byte UTF-8 inputs do not error or panic.
    let utf8_project = format!("{}alpha", "\u{65e5}\u{672c}\u{8a9e}");
    for edge in [
        "",
        "   ",
        "project:",
        "global",
        "GLOBAL",
        utf8_project.as_str(),
    ] {
        let resp = call_memory_context(
            &mut mcp,
            json!({
                "query": "cobalt relay checklist",
                "project_id": edge,
                "k": 6,
                "render": "v3"
            }),
        );
        assert_eq!(
            resp["result"]["isError"],
            json!(false),
            "edge project_id={edge:?} must not error: {resp}"
        );
    }

    // 5. Global/empty project_id does not accidentally filter out project records.
    let global_resp = call_memory_context(
        &mut mcp,
        json!({
            "query": "cobalt relay checklist",
            "project_id": "global",
            "k": 6,
            "render": "v3"
        }),
    );
    let global_blob = serde_json::to_string(&global_resp["result"]).unwrap();
    assert!(
        global_blob.contains("alpha-cobalt-marker-901")
            && global_blob.contains("beta-crimson-marker-902"),
        "global project_id must keep all projects reachable: {global_resp}"
    );
}

#[test]
fn mcp_memory_context_project_id_surfaces_project_scoped_skills_and_rejects_bad_types() {
    let tmp = TempDir::new("mcp-ctx-project-id-skills");
    let mut mcp = McpProc::spawn(tmp.path());

    let save_skill = mcp.call(
        "tools/call",
        json!({
            "name": "memory_save",
            "arguments": {
                "namespace": "skills/vpqn-mesh",
                "content": "---\nname: VPQN Mesh Ops\ndescription: Troubleshoot headscale and derper relays\ntriggers: [headscale relay, wireguard peer]\nproject_id: vpqn\n---\nInspect derper admission logs and verify ML-KEM-768 handshake."
            }
        }),
    );
    assert_eq!(
        save_skill["result"]["isError"],
        json!(false),
        "save skill failed: {save_skill}"
    );

    // Matching project_id surfaces project-scoped skill via memory_context.
    let matched = call_memory_context(
        &mut mcp,
        json!({
            "query": "headscale relay troubleshooting",
            "project_id": "vpqn",
            "k": 4
        }),
    );
    assert_eq!(
        matched["result"]["isError"],
        json!(false),
        "memory_context with project_id=vpqn must succeed: {matched}"
    );
    let hints = matched["result"]["structuredContent"]["skill_hints"]
        .as_array()
        .expect("skill_hints array must be attached on memory_context");
    assert!(
        hints
            .iter()
            .any(|h| h.as_str().is_some_and(|s| s.contains("skill_vpqn-mesh"))),
        "expected skill_vpqn-mesh hint on memory_context: {matched}"
    );

    // Different project_id succeeds without leaking the vpqn-scoped skill.
    let other = call_memory_context(
        &mut mcp,
        json!({
            "query": "headscale relay troubleshooting",
            "project_id": "unrelated",
            "k": 4
        }),
    );
    assert_eq!(
        other["result"]["isError"],
        json!(false),
        "memory_context with project_id=unrelated must succeed: {other}"
    );
    assert!(
        other["result"]["structuredContent"]
            .get("skill_hints")
            .is_none(),
        "unrelated project_id must not surface vpqn skill: {other}"
    );

    // Non-string project_id and unknown arguments still fail closed.
    let bad_type = call_memory_context(
        &mut mcp,
        json!({
            "query": "headscale relay troubleshooting",
            "project_id": 12345
        }),
    );
    assert_eq!(
        bad_type["error"]["code"],
        json!(-32602),
        "non-string project_id must fail closed: {bad_type}"
    );

    let unknown_arg = call_memory_context(
        &mut mcp,
        json!({
            "query": "headscale relay troubleshooting",
            "bogus_param": "x"
        }),
    );
    assert_eq!(
        unknown_arg["error"]["code"],
        json!(-32602),
        "unknown argument must fail closed: {unknown_arg}"
    );
}
