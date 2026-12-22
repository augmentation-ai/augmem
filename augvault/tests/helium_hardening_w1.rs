//! Wave 1 (`augmem-hardening-w1`) RED->GREEN & deterministic prop-fuzz suite for `augvault` IPC.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use augvault::biometric::{BiometricGate, MockBiometricMode, SignedMockBiometricVerifier};
use augvault::broker::{HttpTransport, OutboundHttpCall, RawHttpReply, VaultBroker};
use augvault::deadman::{DeadManConfig, DeadManLock};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer, MAX_IPC_FRAME_BYTES};
use augvault::ipc_client::VaultIpcClient;
use augvault::{now_unix_ms, VaultError};

struct NoopTransport;
impl HttpTransport for NoopTransport {
    fn execute(&self, _call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        Err(VaultError::InvalidInput("noop".to_string()))
    }
}

fn make_state(db: PathBuf) -> Arc<Mutex<VaultDaemonState>> {
    Arc::new(Mutex::new(VaultDaemonState::new(
        db,
        DeadManLock::new(DeadManConfig::default(), now_unix_ms()),
        BiometricGate::new(
            Box::new(SignedMockBiometricVerifier::new(
                [0x11u8; 32],
                MockBiometricMode::Deny("hw1-deny".to_string()),
            )),
            5_000,
        ),
        VaultBroker::new(Box::new(NoopTransport)),
        current_effective_uid(),
    )))
}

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

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augvault-hw1-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn start_server(
    tag: &str,
) -> (
    PathBuf,
    PathBuf,
    Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<()>,
) {
    let dir = temp_dir(tag);
    let sock = dir.join("augvaultd.sock");
    let db = dir.join("augvault.dbf");
    let state = make_state(db);
    let server = VaultIpcServer::bind(&sock, state).unwrap();
    let stop = server.stop_handle();
    let handle = thread::spawn(move || {
        let _ = server.serve_until_stopped();
    });
    (dir, sock, stop, handle)
}

fn send_raw_frame(sock: &std::path::Path, bytes: &[u8]) -> String {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let _ = stream.write_all(bytes);
    let _ = stream.flush();
    let mut reader = BufReader::new(stream).take((MAX_IPC_FRAME_BYTES + 1024) as u64);
    let mut out = String::new();
    let _ = reader.read_line(&mut out);
    out
}

#[test]
fn hw1_04_ipc_invalid_utf8_returns_structured_error() {
    let (dir, sock, stop, handle) = start_server("utf8");
    let resp_line = send_raw_frame(&sock, b"\xff\xfe\xfd\x80\n");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = UnixStream::connect(&sock);
    let _ = handle.join();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !resp_line.trim().is_empty(),
        "AUGMEM-W1-04 RED: server silently dropped invalid UTF-8 frame with empty response"
    );
    let v: serde_json::Value = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "IPC_PROTOCOL");
}

#[test]
fn hw1_04_ipc_empty_or_control_id_and_method_rejected() {
    let (dir, sock, stop, handle) = start_server("idmethod");
    let cases = [
        r#"{"id":"","method":"ping","params":{}}"#,
        r#"{"id":"bad\nid","method":"ping","params":{}}"#,
        r#"{"id":"1","method":"","params":{}}"#,
        r#"{"id":"1","method":"ping\n","params":{}}"#,
    ];
    let mut failures = Vec::new();
    for raw in cases {
        let mut frame = raw.as_bytes().to_vec();
        frame.push(b'\n');
        let line = send_raw_frame(&sock, &frame);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
        if v["ok"] != false {
            failures.push(format!("{raw} -> {line}"));
        }
    }
    let long_id = "x".repeat(200);
    let long_frame = format!(r#"{{"id":"{long_id}","method":"ping","params":{{}}}}"#);
    let line = send_raw_frame(&sock, format!("{long_frame}\n").as_bytes());
    let v: serde_json::Value = serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
    if v["ok"] != false {
        failures.push(format!("long_id(200) -> {line}"));
    }

    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = UnixStream::connect(&sock);
    let _ = handle.join();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        failures.is_empty(),
        "AUGMEM-W1-04 RED: invalid IPC id/method accepted: {failures:?}"
    );
}

#[test]
fn hw1_prop_fuzz_ipc_framing_deterministic() {
    // Deterministic 500-case property/fuzz stress test on VaultDaemonState + IPC wire frames.
    let dir = temp_dir("propfuzz");
    let db = dir.join("augvault.dbf");
    let sock = dir.join("augvaultd.sock");
    let state = make_state(db);
    let mut rng = XorShift64(0x00A9_E4E3_0001);
    let uid = current_effective_uid();
    let mut checks = 0usize;

    let methods = [
        "ping",
        "status",
        "heartbeat",
        "list_metadata",
        "seal",
        "nope",
        "",
        "a\nb",
        "unlock",
    ];
    // 450 in-process fuzz dispatch checks (fast, zero socket churn)
    for i in 0..450 {
        let method = methods[rng.next_usize(methods.len())];
        let id = match rng.next_usize(4) {
            0 => format!("r-{i}"),
            1 => String::new(),
            2 => "k".repeat(16 + rng.next_usize(180)),
            _ => format!("id-{}\u{0}", i),
        };
        let params = match rng.next_usize(4) {
            0 => serde_json::json!({}),
            1 => serde_json::Value::Null,
            2 => serde_json::json!({"junk": rng.next_u64()}),
            _ => serde_json::json!(["not", "an", "object"]),
        };
        let req = augvault::ipc::IpcRequest {
            id,
            method: method.to_string(),
            params,
        };
        let resp = state
            .lock()
            .unwrap()
            .handle_request(&req, uid, 1_000 + i as u64);
        if method == "ping" || method == "status" || method == "seal" {
            // valid ping/status/seal succeed only if caller uid matches
            assert!(resp.ok, "expected ok for {method}");
        }
        // Serializing response must always succeed cleanly and remain bounded.
        let enc = serde_json::to_vec(&resp).unwrap();
        assert!(enc.len() < MAX_IPC_FRAME_BYTES);
        checks += 1;
    }

    // 50 live Unix-socket wire fuzz checks (malformed JSON, oversized, truncated, valid ping)
    let server = VaultIpcServer::bind(&sock, Arc::clone(&state)).unwrap();
    let stop = server.stop_handle();
    let handle = thread::spawn(move || {
        let _ = server.serve_until_stopped();
    });
    let client = VaultIpcClient::new(&sock);
    for i in 0..50 {
        match i % 5 {
            0 => {
                let s = client.status().unwrap();
                assert!(!s.vault_dbf_exists);
            }
            1 => {
                let line = send_raw_frame(&sock, b"{bad json\n");
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(v["ok"], false);
            }
            2 => {
                let mut big = vec![b'A'; MAX_IPC_FRAME_BYTES + 128];
                big.push(b'\n');
                let line = send_raw_frame(&sock, &big);
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(v["ok"], false);
                assert_eq!(v["error"]["code"], "IPC_PROTOCOL");
            }
            3 => {
                let mut raw = vec![0x80u8, 0xff, b'{', b'\n'];
                raw[2] = (i as u8) | 0x80;
                let line = send_raw_frame(&sock, &raw);
                assert!(!line.is_empty());
            }
            _ => {
                let mut payload = format!(r#"{{"id":"p-{i}","method":"ping","params":{{}}}}"#);
                payload.push('\n');
                let line = send_raw_frame(&sock, payload.as_bytes());
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(v["ok"], true);
                assert_eq!(v["id"], format!("p-{i}"));
            }
        }
        checks += 1;
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = UnixStream::connect(&sock);
    let _ = handle.join();
    let _ = std::fs::remove_dir_all(&dir);
    println!("AUGVAULT_HW1_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 500);
}
