use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Barrier};

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(store_dir: &Path, extra_args: &[&str]) -> Self {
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
            .args(extra_args)
            .env("AUGMEM_MCP_LOCK_WAIT_MS", "5000")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn augmem --mcp");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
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
        if let Err(e) = writeln!(self.stdin, "{line}") {
            let err = self.read_stderr();
            panic!("write mcp request ({method}): {e}\nchild stderr:\n{err}");
        }
        if let Err(e) = self.stdin.flush() {
            let err = self.read_stderr();
            panic!("flush mcp stdin ({method}): {e}\nchild stderr:\n{err}");
        }

        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .expect("read mcp response");
        if n == 0 {
            let err = self.read_stderr();
            panic!("unexpected EOF from augmem --mcp while awaiting response for {method}\nchild stderr:\n{err}");
        }
        let resp: Value = serde_json::from_str(resp_line.trim()).expect("valid json-rpc response");
        assert_eq!(resp["id"], json!(id), "response id mismatch: {resp}");
        resp
    }

    fn notify(&mut self, method: &str, params: Value) {
        let req = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&req).unwrap();
        writeln!(self.stdin, "{line}").expect("write mcp notification");
        self.stdin.flush().expect("flush mcp stdin");
    }

    fn initialize(&mut self) {
        let resp = self.call(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "concurrent-test", "version": "0.2.0" }
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "initialize must succeed cleanly: {resp}"
        );
        assert_eq!(resp["result"]["serverInfo"]["name"], json!("augmem"));
        self.notify("notifications/initialized", json!({}));

        let list = self.call("tools/list", json!({}));
        assert!(
            list.get("error").is_none(),
            "tools/list must succeed cleanly: {list}"
        );
        let tools = list["result"]["tools"].as_array().expect("tools array");
        assert!(
            tools.len() >= 3,
            "expected >=3 advertised tools, got {tools:?}"
        );
    }

    fn save(&mut self, namespace: &str, content: &str) -> u64 {
        let resp = self.call(
            "tools/call",
            json!({
                "name": "memory_save",
                "arguments": {
                    "namespace": namespace,
                    "content": content,
                    "type": "fact"
                }
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "memory_save returned JSON-RPC error: {resp}"
        );
        assert_ne!(
            resp["result"]["isError"],
            json!(true),
            "memory_save returned tool error: {resp}"
        );
        let payload = resp["result"]["structuredContent"]
            .as_object()
            .expect("structuredContent object");
        payload["id"].as_u64().expect("saved node id")
    }

    fn query_text(&mut self, query: &str) -> String {
        let resp = self.call(
            "tools/call",
            json!({
                "name": "memory_query",
                "arguments": { "query": query, "limit": 10 }
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "memory_query returned JSON-RPC error: {resp}"
        );
        assert_ne!(
            resp["result"]["isError"],
            json!(true),
            "memory_query returned tool error: {resp}"
        );
        resp.to_string()
    }

    fn context_text(&mut self, query: &str) -> String {
        let resp = self.call(
            "tools/call",
            json!({
                "name": "memory_context",
                "arguments": { "query": query, "k": 6, "render": "v3" }
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "memory_context returned JSON-RPC error: {resp}"
        );
        assert_ne!(
            resp["result"]["isError"],
            json!(true),
            "memory_context returned tool error: {resp}"
        );
        resp.to_string()
    }

    fn read_stderr(&mut self) -> String {
        let mut s = String::new();
        if let Some(mut se) = self.child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut se, &mut s);
        }
        s
    }

    fn close(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait augmem --mcp");
        assert!(status.success(), "augmem --mcp exited non-zero: {status:?}");
    }
}

fn run_dual_client_scenario(store_dir: &Path, extra_args: &[&str], tag: &str) {
    // 1. Spawn TWO independent `augmem --mcp --store <same>` processes simultaneously
    //    and keep BOTH open for the entire test.
    let mut client_a = McpClient::spawn(store_dir, extra_args);
    let mut client_b = McpClient::spawn(store_dir, extra_args);

    client_a.initialize();
    client_b.initialize();

    // 2. Client A writes -> Client B recalls immediately while Client A stays open.
    let token_a = format!("cobalt-falcon-alpha-{tag}");
    let id_a = client_a.save(
        "project/concurrent-mcp",
        &format!("Decision alpha: {token_a} is active for dual MCP sharing."),
    );
    assert!(id_a > 0);

    let b_query = client_b.query_text(&token_a);
    assert!(
        b_query.contains(&token_a),
        "Client B memory_query must immediately see Client A save: {b_query}"
    );
    let b_ctx = client_b.context_text(&token_a);
    assert!(
        b_ctx.contains(&token_a),
        "Client B memory_context must immediately see Client A save: {b_ctx}"
    );

    // 3. Client B writes -> Client A recalls immediately while Client B stays open.
    let token_b = format!("amber-osprey-beta-{tag}");
    let id_b = client_b.save(
        "project/concurrent-mcp",
        &format!("Decision beta: {token_b} confirmed from second open MCP client."),
    );
    assert!(
        id_b > id_a,
        "monotonic id across processes: {id_b} > {id_a}"
    );

    let a_query = client_a.query_text(&token_b);
    assert!(
        a_query.contains(&token_b),
        "Client A memory_query must immediately see Client B save: {a_query}"
    );
    let a_ctx = client_a.context_text(&token_b);
    assert!(
        a_ctx.contains(&token_b),
        "Client A memory_context must immediately see Client B save: {a_ctx}"
    );

    // 4. Simultaneous overlapping saves from BOTH open clients at the exact same instant.
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let tag1 = tag.to_owned();
    let tag2 = tag.to_owned();

    let t1 = std::thread::spawn(move || {
        b1.wait();
        let mut ids = Vec::new();
        for i in 0..8 {
            let id = client_a.save(
                "project/concurrent-mcp",
                &format!("Parallel client A record {i} marker overlapalpha{i}{tag1}"),
            );
            ids.push(id);
        }
        (client_a, ids)
    });

    let t2 = std::thread::spawn(move || {
        b2.wait();
        let mut ids = Vec::new();
        for i in 0..8 {
            let id = client_b.save(
                "project/concurrent-mcp",
                &format!("Parallel client B record {i} marker overlapbeta{i}{tag2}"),
            );
            ids.push(id);
        }
        (client_b, ids)
    });

    let (mut client_a, ids_a) = t1.join().expect("client A thread succeeded");
    let (mut client_b, ids_b) = t2.join().expect("client B thread succeeded");

    let mut all_ids = std::collections::HashSet::new();
    for id in ids_a.iter().chain(ids_b.iter()) {
        assert!(all_ids.insert(*id), "duplicate node id {id} under overlap");
    }
    assert_eq!(all_ids.len(), 16, "expected 16 unique overlapping saves");

    // 5. Cross-verify final overlapping records from each opposite client.
    let final_a_sees_b = client_a.query_text(&format!("overlapbeta7{tag}"));
    assert!(
        final_a_sees_b.contains(&format!("overlapbeta7{tag}")),
        "Client A must recall Client B's final overlapping save: {final_a_sees_b}"
    );
    let final_b_sees_a = client_b.query_text(&format!("overlapalpha7{tag}"));
    assert!(
        final_b_sees_a.contains(&format!("overlapalpha7{tag}")),
        "Client B must recall Client A's final overlapping save: {final_b_sees_a}"
    );

    client_a.close();
    client_b.close();
}

#[test]
fn two_concurrent_mcp_clients_share_plaintext_store() {
    let root = std::env::temp_dir().join(format!(
        "augmem-mcp-concurrent-plain-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store_dir = root.join("shared.store");

    run_dual_client_scenario(&store_dir, &[], "plain");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn two_concurrent_mcp_clients_share_v2_aead_encrypted_store() {
    let root = std::env::temp_dir().join(format!(
        "augmem-mcp-concurrent-aead-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store_dir = root.join("shared-enc.store");
    let key_file = root.join("store.key");

    // Write a 32-byte raw key file (0600 on Unix) so both MCP clients open the v2 AEAD store.
    std::fs::write(&key_file, [0x5Au8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let kf = key_file.to_str().unwrap();
    run_dual_client_scenario(&store_dir, &["--key-file", kf], "aead");

    // Verify the resulting on-disk store is genuinely v2 AEAD encrypted (plaintext never on disk).
    let raw_bytes = std::fs::read(store_dir.join("store.mdbx")).expect("read encrypted store.mdbx");
    assert!(
        !raw_bytes
            .windows("cobalt-falcon-alpha-aead".len())
            .any(|w| w == b"cobalt-falcon-alpha-aead"),
        "v2 AEAD store must not leak plaintext markers on disk"
    );

    let _ = std::fs::remove_dir_all(&root);
}
