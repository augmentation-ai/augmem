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
            "SUBSTRATE_MCP_PRINCIPAL",
            "SUBSTRATE_ACL",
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
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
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

struct TempStoreDir(std::path::PathBuf);

impl TempStoreDir {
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

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn mcp_native_skills_prompts_list_get_and_deterministic_triggers() {
    let tmp = TempStoreDir::new("mcp-skills-prompts");
    let mut mcp = McpProc::spawn(tmp.path());

    // 1. initialize advertises prompts capability
    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "skills-test", "version": "1.0" }
        }),
    );
    assert_eq!(
        init["result"]["capabilities"]["prompts"]["listChanged"],
        json!(false),
        "initialize must advertise prompts capability: {init}"
    );
    assert_eq!(
        init["result"]["capabilities"]["tools"]["listChanged"],
        json!(false)
    );
    mcp.notify("notifications/initialized", json!({}));

    // 2. Fresh store has empty prompts/list
    let empty_list = mcp.call("prompts/list", json!({}));
    assert_eq!(empty_list["result"]["prompts"], json!([]));

    // 3. Save two native skills via memory_save (one unscoped w/ stopword, one project-scoped)
    let save1 = mcp.call(
        "tools/call",
        json!({
            "name": "memory_save",
            "arguments": {
                "namespace": "skills/release-check",
                "content": "---\nname: Release Check\ndescription: Pre-tag release verification steps\ntriggers: [deploy, release checklist, tag v0.2]\n---\n1. Run scripts/check.sh\n2. Verify SHA256SUMS"
            }
        }),
    );
    let id1 = save1["result"]["structuredContent"]["id"]
        .as_u64()
        .expect("saved skill 1 id");

    let save2 = mcp.call(
        "tools/call",
        json!({
            "name": "memory_save",
            "arguments": {
                "namespace": "skills/vpqn-mesh",
                "content": "---\nname: VPQN Mesh Ops\ndescription: Troubleshoot headscale and derper relays\ntriggers: [headscale relay, wireguard peer]\nproject_id: vpqn\n---\nInspect derper admission logs and verify ML-KEM-768 handshake."
            }
        }),
    );
    let id2 = save2["result"]["structuredContent"]["id"]
        .as_u64()
        .expect("saved skill 2 id");

    // 4. prompts/list returns both skill_<slug> prompts deterministically
    let listed = mcp.call("prompts/list", json!({}));
    let prompts = listed["result"]["prompts"]
        .as_array()
        .expect("prompts array");
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0]["name"], json!("skill_release-check"));
    assert_eq!(
        prompts[0]["description"],
        json!("Pre-tag release verification steps")
    );
    assert_eq!(prompts[1]["name"], json!("skill_vpqn-mesh"));

    // 5. prompts/get renders skill body + optional task context; unknown prompt fails closed
    let got = mcp.call(
        "prompts/get",
        json!({
            "name": "skill_release-check",
            "arguments": { "task": "Verify v0.3.0 candidate" }
        }),
    );
    let text = got["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("prompt message text");
    assert!(
        text.contains("Run scripts/check.sh"),
        "missing skill body: {text}"
    );
    assert!(
        text.contains("Verify v0.3.0 candidate"),
        "missing task context: {text}"
    );

    let missing = mcp.call("prompts/get", json!({ "name": "skill_nonexistent" }));
    assert_eq!(missing["error"]["code"], json!(-32602));

    // 6. Stopword-only query ("deploy") must NOT trigger release-check
    let stopword_q = mcp.call(
        "tools/call",
        json!({
            "name": "memory_query",
            "arguments": { "query": "deploy now please" }
        }),
    );
    assert!(
        stopword_q["result"]["structuredContent"]
            .get("skill_hints")
            .is_none(),
        "stopword query must not trigger skill: {stopword_q}"
    );
    assert_eq!(stopword_q["result"]["content"].as_array().unwrap().len(), 1);

    // 7. Specific phrase triggers unscoped skill with exact required hint text
    let want_hint1 = format!(
        "A skill applies: release-check (prompt skill_release-check, id {id1}): open it before working."
    );
    let phrase_q = mcp.call(
        "tools/call",
        json!({
            "name": "memory_query",
            "arguments": { "query": "please run the release checklist before shipping" }
        }),
    );
    assert_eq!(
        phrase_q["result"]["structuredContent"]["skill_notice"],
        json!(want_hint1)
    );
    assert_eq!(phrase_q["result"]["content"][1]["text"], json!(want_hint1));

    // 8. Project-scoped skill blocked without matching scope, fires with matching project_id
    let blocked_q = mcp.call(
        "tools/call",
        json!({
            "name": "memory_query",
            "arguments": { "query": "inspect headscale relay latency" }
        }),
    );
    assert!(
        blocked_q["result"]["structuredContent"]
            .get("skill_hints")
            .is_none(),
        "project-scoped skill leaked without scope: {blocked_q}"
    );

    let want_hint2 = format!(
        "A skill applies: vpqn-mesh (prompt skill_vpqn-mesh, id {id2}): open it before working."
    );
    let scoped_q = mcp.call(
        "tools/call",
        json!({
            "name": "memory_query",
            "arguments": {
                "query": "inspect headscale relay latency",
                "project_id": "vpqn"
            }
        }),
    );
    assert_eq!(
        scoped_q["result"]["structuredContent"]["skill_notice"],
        json!(want_hint2)
    );
    assert_eq!(scoped_q["result"]["content"][1]["text"], json!(want_hint2));

    // 9. Additive update: saving a newer version of skills/release-check updates prompts/get
    let save1_v2 = mcp.call(
        "tools/call",
        json!({
            "name": "memory_save",
            "arguments": {
                "namespace": "skills/release-check",
                "content": "---\nname: Release Check v2\ndescription: Updated pre-tag checklist\ntriggers: [release checklist]\n---\n1. Run scripts/check.sh\n2. Verify SHA256SUMS\n3. Confirm offline mirror"
            }
        }),
    );
    let id1_v2 = save1_v2["result"]["structuredContent"]["id"]
        .as_u64()
        .expect("saved skill 1 v2 id");
    assert!(id1_v2 > id1);

    let got_v2 = mcp.call("prompts/get", json!({ "name": "skill_release-check" }));
    let text_v2 = got_v2["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("v2 prompt text");
    assert!(text_v2.contains("Confirm offline mirror"));
    assert!(text_v2.contains(&format!("(id {id1_v2})")));

    // 10. memory_context also appends deterministic skill hints + respects project scope
    let want_hint1_v2 = format!(
        "A skill applies: release-check (prompt skill_release-check, id {id1_v2}): open it before working."
    );
    let ctx_q = mcp.call(
        "tools/call",
        json!({
            "name": "memory_context",
            "arguments": {
                "query": "run the release checklist now"
            }
        }),
    );
    assert_eq!(
        ctx_q["result"]["structuredContent"]["skill_notice"],
        json!(want_hint1_v2),
        "memory_context must attach skill_notice: {ctx_q}"
    );
    assert_eq!(ctx_q["result"]["content"][1]["text"], json!(want_hint1_v2));

    // 11. Reserved transport auth params rejected on prompts/list and prompts/get
    let bad_list = mcp.call("prompts/list", json!({ "principal": "spoof" }));
    assert_eq!(bad_list["error"]["code"], json!(-32602));
    let bad_get = mcp.call(
        "prompts/get",
        json!({ "name": "skill_release-check", "owner": "spoof" }),
    );
    assert_eq!(bad_get["error"]["code"], json!(-32602));
}
