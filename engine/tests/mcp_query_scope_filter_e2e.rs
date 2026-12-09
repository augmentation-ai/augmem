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
        ] {
            cmd.env_remove(k);
        }
        cmd.arg("--mcp")
            .arg("--store")
            .arg(store_dir)
            .env("AUGMEM_MCP_LOCK_WAIT_MS", "5000")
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
                "clientInfo": { "name": "mcp-query-scope-filter-e2e", "version": "1.0" }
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

fn call_memory_query(mcp: &mut McpProc, arguments: Value) -> Value {
    mcp.call(
        "tools/call",
        json!({
            "name": "memory_query",
            "arguments": arguments,
        }),
    )
}

fn result_contents(resp: &Value) -> Vec<String> {
    assert_eq!(
        resp["result"]["isError"],
        json!(false),
        "memory_query failed: {resp}"
    );
    resp["result"]["structuredContent"]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .filter_map(|row| row["content"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn mcp_memory_query_enforces_ns_prefix_and_project_id_leak_fence() {
    let tmp = TempDir::new("mcp-query-scope-fence");
    let store_dir = tmp.path().join("store");
    let jsonl_path = tmp.path().join("seed.jsonl");
    let conf_path = tmp.path().join("classes.conf");
    std::fs::write(&conf_path, "reference/\tondemand\n").expect("write classes.conf");

    let rows = [
        json!({
            "id": 1,
            "namespace": "team/alpha/ops",
            "content": "quartz vault rollout checklist alpha-ops-marker-101",
            "importance": 0.9,
            "actor": "e2e",
            "source": "mcp_query_scope_filter_e2e",
            "organization": { "tenant_id": "personal", "project_id": "alpha" }
        }),
        json!({
            "id": 2,
            "namespace": "team/alpha2/ops",
            "content": "quartz vault rollout checklist alpha2-prefix-trap-102",
            "importance": 0.9,
            "actor": "e2e",
            "source": "mcp_query_scope_filter_e2e",
            "organization": { "tenant_id": "personal", "project_id": "alpha2" }
        }),
        json!({
            "id": 3,
            "namespace": "team/beta/ops",
            "content": "quartz vault rollout checklist beta-ops-marker-103",
            "importance": 0.9,
            "actor": "e2e",
            "source": "mcp_query_scope_filter_e2e",
            "organization": { "tenant_id": "personal", "project_id": "beta" }
        }),
        json!({
            "id": 4,
            "namespace": "personal/notes",
            "content": "quartz vault rollout checklist personal-unfiled-marker-104",
            "importance": 0.8,
            "actor": "e2e",
            "source": "mcp_query_scope_filter_e2e"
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

    // 1. ns="team/alpha" enforces path-boundary prefix: includes team/alpha/ops, excludes team/alpha2/ops & team/beta/ops & personal/notes.
    let ns_hits = result_contents(&call_memory_query(
        &mut mcp,
        json!({
            "query": "quartz vault rollout checklist",
            "ns": "team/alpha",
            "limit": 10
        }),
    ));
    assert_eq!(ns_hits.len(), 1, "expected exactly 1 ns hit: {ns_hits:?}");
    assert!(ns_hits[0].contains("alpha-ops-marker-101"));

    // Trailing slash ns="team/alpha/" matches identically.
    let ns_slash_hits = result_contents(&call_memory_query(
        &mut mcp,
        json!({
            "query": "quartz vault rollout checklist",
            "ns": "team/alpha/",
            "limit": 10
        }),
    ));
    assert_eq!(ns_slash_hits, ns_hits);

    // 2. project_id="alpha" enforces F6 record-membership fence: keeps alpha + unfiled, excludes alpha2 & beta.
    let alpha_hits = result_contents(&call_memory_query(
        &mut mcp,
        json!({
            "query": "quartz vault rollout checklist",
            "project_id": "alpha",
            "limit": 10
        }),
    ));
    let alpha_joined = alpha_hits.join(" | ");
    assert!(
        alpha_joined.contains("alpha-ops-marker-101"),
        "missing alpha hit: {alpha_hits:?}"
    );
    assert!(
        alpha_joined.contains("personal-unfiled-marker-104"),
        "missing unfiled personal hit: {alpha_hits:?}"
    );
    assert!(
        !alpha_joined.contains("beta-ops-marker-103")
            && !alpha_joined.contains("alpha2-prefix-trap-102"),
        "other project leaked into project_id=alpha: {alpha_hits:?}"
    );

    // 3. Case-insensitive project: prefix normalization + combined ns+project_id filter + limit applied AFTER filtering.
    let beta_hits = result_contents(&call_memory_query(
        &mut mcp,
        json!({
            "query": "quartz vault rollout checklist",
            "project_id": "  PROJECT: beta  ",
            "limit": 1
        }),
    ));
    assert_eq!(
        beta_hits.len(),
        1,
        "expected 1 hit after filter+truncate: {beta_hits:?}"
    );
    assert!(
        !beta_hits[0].contains("alpha-ops-marker-101")
            && !beta_hits[0].contains("alpha2-prefix-trap-102"),
        "non-beta hit leaked: {beta_hits:?}"
    );

    let combined_hits = result_contents(&call_memory_query(
        &mut mcp,
        json!({
            "query": "quartz vault rollout checklist",
            "ns": "team/beta",
            "project_id": "project:beta",
            "limit": 1
        }),
    ));
    assert_eq!(
        combined_hits.len(),
        1,
        "expected exact combined hit: {combined_hits:?}"
    );
    assert!(combined_hits[0].contains("beta-ops-marker-103"));

    // 4. Blank, "project:", "global", and multi-byte UTF-8 inputs do not panic or filter out everything unexpectedly.
    let utf8_proj = format!("{}beta", "\u{65e5}\u{672c}\u{8a9e}");
    for edge in [
        "",
        "   ",
        "project:",
        "global",
        "GLOBAL",
        utf8_proj.as_str(),
    ] {
        let resp = call_memory_query(
            &mut mcp,
            json!({
                "query": "quartz vault rollout checklist",
                "project_id": edge,
                "limit": 10
            }),
        );
        assert_eq!(
            resp["result"]["isError"],
            json!(false),
            "edge project_id={edge:?} must succeed: {resp}"
        );
    }

    let global_hits = result_contents(&call_memory_query(
        &mut mcp,
        json!({
            "query": "quartz vault rollout checklist",
            "project_id": "global",
            "limit": 10
        }),
    ));
    assert_eq!(
        global_hits.len(),
        4,
        "global project_id must keep all 4 rows reachable: {global_hits:?}"
    );
}
