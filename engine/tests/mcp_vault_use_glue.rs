use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;

use augvault::biometric::{
    BiometricGate, CredentialPolicy, MockBiometricMode, SignedMockBiometricVerifier,
};
use augvault::broker::{HttpTransport, OutboundHttpCall, RawHttpReply, VaultBroker};
use augvault::db::{Argon2Cost, CredentialKind, PutCredentialInput, SecretPayload, VaultDb};
use augvault::deadman::{DeadManConfig, DeadManLock};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer};
use augvault::{now_unix_ms, VaultError, VaultIpcClient};
use serde_json::{json, Value};

struct McpProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpProc {
    fn spawn(store_dir: &Path, vault_socket: Option<&Path>) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_augmem"));
        for k in [
            "AUGMEM_KEY_FILE",
            "AUGMEM_PASSPHRASE_FILE",
            "AUGMEM_PASSPHRASE",
            "AUGMEM_KEYCHAIN",
            "AUGMEM_MCP_PRINCIPAL",
            "SUBSTRATE_MCP_PRINCIPAL",
            "SUBSTRATE_ACL",
            "AUGVAULT_SOCKET",
        ] {
            cmd.env_remove(k);
        }
        if let Some(sock) = vault_socket {
            cmd.env("AUGVAULT_SOCKET", sock);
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
        let line = serde_json::to_string(&req).expect("serialize req");
        writeln!(self.stdin, "{line}").expect("write stdin");
        self.stdin.flush().expect("flush stdin");

        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).expect("read stdout");
        assert!(n > 0, "unexpected EOF waiting for {method}");
        let resp: Value = serde_json::from_str(resp_line.trim()).expect("valid json-rpc");
        assert_eq!(resp["id"], json!(id));
        resp
    }
}

impl Drop for McpProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "augmem-vault-glue-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ScrubbingEchoTransport;

impl HttpTransport for ScrubbingEchoTransport {
    fn execute(&self, call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        let auth = call
            .headers
            .get("Authorization")
            .cloned()
            .unwrap_or_default();
        let token = auth.strip_prefix("Bearer ").unwrap_or("");
        let mut headers = BTreeMap::new();
        headers.insert("x-host".to_string(), call.pinned_host.clone());
        headers.insert("Authorization".to_string(), auth.clone());
        Ok(RawHttpReply {
            status: 200,
            headers,
            body: format!("ok host={} echo={token}", call.pinned_host),
        })
    }
}

#[test]
fn mcp_vault_use_hidden_when_unset_and_bridges_live_augvaultd_when_configured() {
    let tmp = TempDir::new("e2e");
    let store_dir = tmp.path().join("store");
    let vault_dir = tmp.path().join("vault");
    let drop_dir = tmp.path().join("drops");
    fs::create_dir_all(&store_dir).expect("store dir");
    fs::create_dir_all(&vault_dir).expect("vault dir");
    fs::create_dir_all(&drop_dir).expect("drop dir");
    fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).expect("chmod store");
    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700)).expect("chmod vault");
    fs::set_permissions(&drop_dir, fs::Permissions::from_mode(0o700)).expect("chmod drops");

    // 1. AUGVAULT_SOCKET unset -> tools/list exposes only the standard memory tools, vault_use refused.
    {
        let mut mcp_off = McpProc::spawn(&store_dir, None);
        let list = mcp_off.call("tools/list", json!({}));
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "memory_open",
                "memory_context",
                "memory_query",
                "memory_save",
                "memory_bootstrap",
                "memory_decide",
                "memory_pin",
                "memory_board",
                "memory_upkeep",
                "memory_dm",
                "memory_handoff",
                "memory_rate",
                "memory_sync_repo",
                "scripted_tools_list",
                "scripted_tools_run"
            ]
        );

        let refused = mcp_off.call(
            "tools/call",
            json!({
                "name": "vault_use",
                "arguments": {
                    "cred_id": "api_demo",
                    "action": "http_request",
                    "method": "GET",
                    "url": "https://api.example.com/v1/ping"
                }
            }),
        );
        assert_eq!(refused["error"]["code"], json!(-32602));
    }

    // 2. Start live 0600 Unix-socket augvaultd server with encrypted 0600 augvault.dbf.
    let db_path = vault_dir.join("augvault.dbf");
    let sock_path = vault_dir.join("augvault.sock");
    let secret_fixture = "vault-glue-fixture-918273";
    let owner_token = "owner-s25-glue-seal-token";

    let (mut db, key) = VaultDb::create(&db_path, b"vault-glue-pass", Argon2Cost::fast_for_tests())
        .expect("create augvault.dbf");
    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "api_demo".to_string(),
            label: "Example API".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["api.example.com".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new(secret_fixture),
        },
    )
    .expect("put cred");

    let deadman = DeadManLock::new(
        DeadManConfig {
            heartbeat_timeout_ms: 30_000,
            domain_violation_burst_limit: 3,
            anomaly_limit: 3,
            ..DeadManConfig::default()
        }
        .with_remote_seal_token(owner_token, Argon2Cost::fast_for_tests())
        .expect("hash owner token"),
        now_unix_ms(),
    );
    let biometric = BiometricGate::new(
        Box::new(SignedMockBiometricVerifier::new(
            [0x33u8; 32],
            MockBiometricMode::Approve,
        )),
        10_000,
    );
    let broker =
        VaultBroker::new(Box::new(ScrubbingEchoTransport)).with_env_overrides(BTreeMap::new());
    let state = Arc::new(Mutex::new(VaultDaemonState::new(
        db_path.clone(),
        deadman,
        biometric,
        broker,
        current_effective_uid(),
    )));
    let server = VaultIpcServer::bind(&sock_path, state).expect("bind augvault.sock");
    let stop = server.stop_handle();
    let srv_thread = thread::spawn(move || server.serve_until_stopped());

    // 3. Spawn real augmem --mcp process with AUGVAULT_SOCKET set.
    let mut mcp = McpProc::spawn(&store_dir, Some(&sock_path));
    let list = mcp.call("tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "memory_open",
            "memory_context",
            "memory_query",
            "memory_save",
            "memory_bootstrap",
            "memory_decide",
            "memory_pin",
            "memory_board",
            "memory_upkeep",
            "memory_dm",
            "memory_handoff",
            "memory_rate",
            "memory_sync_repo",
            "scripted_tools_list",
            "scripted_tools_run",
            "vault_use"
        ]
    );

    // Reserved auth param rejected with -32602.
    let spoof = mcp.call(
        "tools/call",
        json!({
            "name": "vault_use",
            "arguments": {
                "cred_id": "api_demo",
                "action": "http_request",
                "method": "GET",
                "url": "https://api.example.com/v1/ping",
                "principal": "spoof"
            }
        }),
    );
    assert_eq!(spoof["error"]["code"], json!(-32602));

    // While sealed -> returns structured error (423 VAULT_SEALED), zero secrets.
    let sealed_resp = mcp.call(
        "tools/call",
        json!({
            "name": "vault_use",
            "arguments": {
                "cred_id": "api_demo",
                "action": "http_request",
                "method": "GET",
                "url": "https://api.example.com/v1/ping"
            }
        }),
    );
    assert_eq!(sealed_resp["result"]["isError"], json!(true));
    assert_eq!(
        sealed_resp["result"]["structuredContent"]["status"],
        json!(423)
    );

    // Unlock daemon over UID-verified 0600 socket -> pinned HTTPS call succeeds with zero secret bytes!
    let client = VaultIpcClient::new(&sock_path);
    client.unlock("vault-glue-pass").expect("unlock vault");

    let ok_resp = mcp.call(
        "tools/call",
        json!({
            "name": "vault_use",
            "arguments": {
                "cred_id": "api_demo",
                "action": "http_request",
                "method": "GET",
                "url": "https://api.example.com/v1/ping"
            }
        }),
    );
    let ok_wire = serde_json::to_string(&ok_resp).expect("serialize wire");
    assert!(
        !ok_wire.contains(secret_fixture),
        "ZERO secret bytes may cross process boundary into augmem MCP response"
    );
    assert_eq!(ok_resp["result"]["isError"], json!(false));
    assert_eq!(ok_resp["result"]["structuredContent"]["ok"], json!(true));
    assert_eq!(
        ok_resp["result"]["structuredContent"]["result"]["status"],
        json!(200)
    );

    // Domain-pin mismatch returns structured 403 error.
    let bad_dom = mcp.call(
        "tools/call",
        json!({
            "name": "vault_use",
            "arguments": {
                "cred_id": "api_demo",
                "action": "http_request",
                "method": "GET",
                "url": "https://evil.example.net/exfil"
            }
        }),
    );
    assert_eq!(bad_dom["result"]["isError"], json!(true));
    assert_eq!(bad_dom["result"]["structuredContent"]["status"], json!(403));
    assert_eq!(
        bad_dom["result"]["structuredContent"]["code"],
        json!("DOMAIN_PIN_MISMATCH")
    );

    // Ephemeral $file: 0600 drop over process boundary returns only $file:<path>, zero secret bytes.
    let drop_resp = mcp.call(
        "tools/call",
        json!({
            "name": "vault_use",
            "arguments": {
                "cred_id": "api_demo",
                "action": "ephemeral_file_drop",
                "target_dir": drop_dir.display().to_string(),
                "ttl_secs": 60
            }
        }),
    );
    let drop_wire = serde_json::to_string(&drop_resp).expect("serialize drop");
    assert!(!drop_wire.contains(secret_fixture));
    assert_eq!(drop_resp["result"]["isError"], json!(false));
    let file_path = PathBuf::from(
        drop_resp["result"]["structuredContent"]["result"]["path"]
            .as_str()
            .expect("drop path"),
    );
    assert_eq!(
        fs::metadata(&file_path).expect("stat").mode() & 0o777,
        0o600
    );

    // Remote seal shreds ephemeral file while preserving augvault.dbf intact.
    client
        .remote_seal(owner_token, "owner-s25")
        .expect("remote seal");
    assert!(!file_path.exists());
    assert!(db_path.is_file());

    drop(mcp);
    stop.store(true, Ordering::SeqCst);
    srv_thread
        .join()
        .expect("join augvaultd")
        .expect("clean exit");
}
