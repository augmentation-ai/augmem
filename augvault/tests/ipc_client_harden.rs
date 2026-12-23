#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;

    use augvault::ipc_client::VaultIpcClient;
    use augvault::VaultError;
    use serde_json::json;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let leaf = format!("av-c-{tag}-{}-{id}", std::process::id());
            let cand = std::env::temp_dir().join(&leaf);
            let path = if cand.join("augvault.sock").as_os_str().len() <= 102 {
                cand
            } else {
                PathBuf::from("/tmp").join(&leaf)
            };
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("mkdir temp dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn ipc_client_refuses_group_world_accessible_socket_and_regular_file() {
        let dir = TempDir::new("perms");
        let sock_path = dir.path().join("augvault.sock");
        let _listener = UnixListener::bind(&sock_path).expect("bind socket");
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660)).expect("chmod 0660");

        let client = VaultIpcClient::new(&sock_path).with_timeout(Duration::from_secs(2));
        let err = client
            .call_raw("status", json!({}))
            .expect_err("0660 socket must be refused");
        assert!(
            matches!(err, VaultError::PermissionDenied(_)),
            "expected PermissionDenied for 0660 socket, got {err:?}"
        );

        // Non-socket regular file at socket path must also be refused.
        let reg_path = dir.path().join("not-a-socket");
        fs::write(&reg_path, b"plain").expect("write regular file");
        fs::set_permissions(&reg_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let reg_client = VaultIpcClient::new(&reg_path);
        let reg_err = reg_client
            .call_raw("status", json!({}))
            .expect_err("regular file must be refused");
        assert!(
            matches!(reg_err, VaultError::PermissionDenied(_)),
            "expected PermissionDenied for regular file, got {reg_err:?}"
        );
    }

    #[test]
    fn ipc_client_rejects_mismatched_response_id() {
        let dir = TempDir::new("idmismatch");
        let sock_path = dir.path().join("augvault.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind socket");
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let bad_resp = r#"{"id":"wrong-id-999","ok":true,"result":{"ok":true}}"#;
            stream
                .write_all(format!("{bad_resp}\n").as_bytes())
                .expect("write bad resp");
            stream.flush().expect("flush");
        });

        let client = VaultIpcClient::new(&sock_path).with_timeout(Duration::from_secs(2));
        let err = client
            .call_raw("status", json!({}))
            .expect_err("mismatched response id must be rejected");
        assert!(
            matches!(err, VaultError::IpcProtocol(ref msg) if msg.contains("id mismatch")),
            "expected IpcProtocol id mismatch, got {err:?}"
        );
        handle.join().expect("join server");
    }

    #[test]
    fn ipc_client_clamps_zero_timeout_and_still_succeeds() {
        let dir = TempDir::new("zerotimeout");
        let sock_path = dir.path().join("augvault.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind socket");
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let req: serde_json::Value = serde_json::from_str(&req_line).expect("parse req");
            let id = req["id"].as_str().expect("id");
            let resp = json!({"id": id, "ok": true, "result": {"pong": true}});
            stream
                .write_all(format!("{resp}\n").as_bytes())
                .expect("write resp");
            stream.flush().expect("flush");
        });

        // Passing Duration::ZERO must not fail set_read_timeout(InvalidInput) or hang infinitely.
        let client = VaultIpcClient::new(&sock_path).with_timeout(Duration::ZERO);
        let res = client.call_raw("heartbeat", json!({}));
        // Either fast local response succeeds OR a clean 1ms timeout Io error occurs; never InvalidInput.
        if let Err(ref e) = res {
            let msg = format!("{e}");
            assert!(
                !msg.contains("set socket read timeout")
                    && !msg.contains("set socket write timeout"),
                "Duration::ZERO was not clamped: {msg}"
            );
        }
        let _ = handle.join();
    }
}
