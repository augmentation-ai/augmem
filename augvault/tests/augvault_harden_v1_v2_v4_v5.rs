//! Adversarial security regression tests closing DeepSeek 4 4/2 findings V1, V2, V4, V5
//! (`AUGMEM-V030-AUGVAULT-UTF8-AND-REDIRECT-HARDEN-01`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use augvault::biometric::{
    BiometricGate, CredentialPolicy, MockBiometricMode, SignedMockBiometricVerifier,
};
use augvault::broker::{
    BrokerResponse, EphemeralDropRequest, HttpBrokerRequest, HttpTransport,
    OfflineRefusingTransport, OutboundHttpCall, RawHttpReply, VaultBroker, VaultUseAction,
    VaultUseRequest,
};
use augvault::db::{Argon2Cost, CredentialKind, PutCredentialInput, SecretPayload, VaultDb};
use augvault::deadman::{DeadManConfig, DeadManLock, LockState};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer, MAX_IPC_FRAME_BYTES};
use augvault::ipc_client::VaultIpcClient;
use augvault::{now_unix_ms, VaultError};

struct TempDir0700 {
    path: PathBuf,
}

impl TempDir0700 {
    fn new(tag: &str) -> Self {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).expect("getrandom");
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("augvault-harden-{tag}-{hex}"));
        fs::create_dir_all(&path).expect("mkdir");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Self { path }
    }

    fn new_short_ipc(tag: &str) -> Self {
        let mut r = [0u8; 4];
        getrandom::fill(&mut r).expect("getrandom");
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let leaf = format!("av-{tag}-{hex}");
        let cand = std::env::temp_dir().join(&leaf);
        let sock_len = cand.join("a.sock").as_os_str().len();
        let path = if sock_len <= 102 {
            cand
        } else {
            PathBuf::from("/tmp").join(&leaf)
        };
        fs::create_dir_all(&path).expect("mkdir short ipc");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir0700 {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CapturingTransport {
    status: u16,
    location: Option<String>,
    body: String,
    seen_follow_redirects: Arc<Mutex<Option<bool>>>,
}

impl HttpTransport for CapturingTransport {
    fn execute(&self, call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        *self
            .seen_follow_redirects
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(call.follow_redirects);
        let mut headers = BTreeMap::new();
        if let Some(ref loc) = self.location {
            headers.insert("Location".to_string(), loc.clone());
        }
        Ok(RawHttpReply {
            status: self.status,
            headers,
            body: self.body.clone(),
        })
    }
}

struct PanickingTransport {
    should_panic: Arc<AtomicBool>,
}

impl HttpTransport for PanickingTransport {
    fn execute(&self, _call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        if self.should_panic.load(Ordering::SeqCst) {
            panic!("simulated transport panic inside broker.execute");
        }
        Ok(RawHttpReply {
            status: 200,
            headers: BTreeMap::new(),
            body: "{\"ok\":true}".to_string(),
        })
    }
}

fn setup_test_vault_at(
    dir: &Path,
    secret: &str,
    now_ms: u64,
) -> (VaultDb, DeadManLock, BiometricGate) {
    let db_path = dir.join("augvault.dbf");
    let (mut db, key) =
        VaultDb::create(&db_path, b"harden-pass", Argon2Cost::fast_for_tests()).expect("create db");
    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "api_key".to_string(),
            label: "Pinned API".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["api.example.test".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new(secret.to_string()),
        },
    )
    .expect("put cred");
    let mut lock = DeadManLock::new(DeadManConfig::default(), now_ms);
    lock.unlock(*key, now_ms);
    let gate = BiometricGate::new(
        Box::new(SignedMockBiometricVerifier::new(
            [7u8; 32],
            MockBiometricMode::Approve,
        )),
        30_000,
    );
    (db, lock, gate)
}

fn setup_test_vault(dir: &Path, secret: &str) -> (VaultDb, DeadManLock, BiometricGate) {
    setup_test_vault_at(dir, secret, 1_000)
}

#[test]
fn v1_multibyte_utf8_at_65536_boundary_truncates_safely_without_panic() {
    let dir = TempDir0700::new("v1-utf8");
    let secret = "tok-v1-secret-998877";
    let (db, mut lock, mut gate) = setup_test_vault(dir.path(), secret);

    // Construct bodies where multi-byte UTF-8 characters (2-byte, 3-byte, 4-byte) straddle 65_536.
    for (prefix_len, ch) in [
        (65_535usize, "\u{00E9}"),
        (65_534, "\u{20AC}"),
        (65_535, "\u{1F680}"),
    ] {
        let mut body = String::with_capacity(66_000);
        body.push_str("echo=");
        body.push_str(secret);
        body.push(':');
        while body.len() < prefix_len {
            body.push('a');
        }
        assert_eq!(body.len(), prefix_len);
        body.push_str(ch);
        body.push_str("trailing-after-64k");
        assert!(body.len() > 65_536);

        let seen = Arc::new(Mutex::new(None));
        let mut broker = VaultBroker::new(Box::new(CapturingTransport {
            status: 200,
            location: None,
            body,
            seen_follow_redirects: Arc::clone(&seen),
        }))
        .with_env_overrides(BTreeMap::new());

        let req = VaultUseRequest {
            cred_id: "api_key".to_string(),
            action: VaultUseAction::HttpRequest(HttpBrokerRequest {
                method: "GET".to_string(),
                url: "https://api.example.test/v1/docs".to_string(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: 5_000,
                return_body: true,
            }),
        };

        let resp = broker
            .execute(&db, &mut lock, &mut gate, &req, 1000, 1_100)
            .expect("UTF-8 straddling 65536 must never panic");
        assert_eq!(*seen.lock().unwrap(), Some(false));
        match resp.result {
            BrokerResponse::Http(h) => {
                assert_eq!(h.status, 200);
                assert!(h.body_preview.len() <= 65_536);
                assert!(!h.body_preview.contains(secret));
                assert!(h.redacted_echo_count >= 1);
            }
            other => panic!("expected Http response, got {other:?}"),
        }
    }
}

#[test]
fn v1_poisoned_mutex_and_transport_panic_do_not_brick_ipc_daemon() {
    let dir = TempDir0700::new("v1-poison");
    let sock_dir = TempDir0700::new_short_ipc("v1");
    let secret = "tok-poison-keepalive";
    let (db, lock, gate) = setup_test_vault_at(dir.path(), secret, now_unix_ms());
    let db_path = db.path().to_path_buf();
    let sock_path = sock_dir.path().join("a.sock");
    let uid = current_effective_uid();

    let should_panic = Arc::new(AtomicBool::new(true));
    let broker = VaultBroker::new(Box::new(PanickingTransport {
        should_panic: Arc::clone(&should_panic),
    }))
    .with_env_overrides(BTreeMap::new());

    let state = Arc::new(Mutex::new(VaultDaemonState::new(
        db_path, lock, gate, broker, uid,
    )));

    // Deliberately poison the Mutex from a separate thread before serving!
    let poison_ref = Arc::clone(&state);
    let _ = thread::spawn(move || {
        let _guard = poison_ref.lock().unwrap();
        panic!("deliberate pre-poison");
    })
    .join();
    assert!(state.is_poisoned(), "mutex must be poisoned for this test");

    let server = VaultIpcServer::bind(&sock_path, Arc::clone(&state)).expect("bind server");
    let stop = server.stop_handle();
    let handle = thread::spawn(move || server.serve_until_stopped());

    let client = VaultIpcClient::new(&sock_path);
    // 1. Daemon recovers from poisoned mutex and serves status cleanly (K_vault still Unlocked!).
    let st = client
        .status()
        .expect("status must succeed despite poisoned mutex");
    assert!(matches!(st.state, LockState::Unlocked { .. }));

    // 2. A panicking transport inside handle_request is caught and returned as error (daemon survives).
    let panic_req = VaultUseRequest {
        cred_id: "api_key".to_string(),
        action: VaultUseAction::HttpRequest(HttpBrokerRequest {
            method: "GET".to_string(),
            url: "https://api.example.test/v1/panic".to_string(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: 5_000,
            return_body: true,
        }),
    };
    let err = client
        .vault_use(&panic_req)
        .expect_err("panicking transport should return structured error");
    assert_eq!(err.status_code(), 500);

    // 3. Subsequent non-panicking call succeeds immediately with K_vault still Unlocked!
    should_panic.store(false, Ordering::SeqCst);
    let ok = client
        .vault_use(&panic_req)
        .expect("daemon must stay healthy after caught panic");
    assert!(ok.ok);

    stop.store(true, Ordering::SeqCst);
    handle
        .join()
        .expect("join server")
        .expect("server clean exit");
}

#[test]
fn v2_follow_redirects_false_and_all_3xx_rejected_including_same_origin() {
    let dir = TempDir0700::new("v2-3xx");
    let secret = "tok-v2-redir-secret";
    let (db, mut lock, mut gate) = setup_test_vault(dir.path(), secret);

    let req = VaultUseRequest {
        cred_id: "api_key".to_string(),
        action: VaultUseAction::HttpRequest(HttpBrokerRequest {
            method: "POST".to_string(),
            url: "https://api.example.test/v1/submit".to_string(),
            headers: BTreeMap::new(),
            body: Some("{\"a\":1}".to_string()),
            timeout_ms: 5_000,
            return_body: true,
        }),
    };

    let cases: &[(u16, Option<&str>)] = &[
        (301, Some("/v2/submit")),
        (302, Some("https://api.example.test/same-origin-downgrade")),
        (
            302,
            Some(&format!("https://api.example.test/echo?t={secret}")),
        ),
        (303, Some("/other")),
        (307, Some("https://api.example.test/temp")),
        (308, Some("https://evil.other.test/steal")),
        (302, None),
    ];

    for (status, loc) in cases {
        let seen = Arc::new(Mutex::new(None));
        let mut broker = VaultBroker::new(Box::new(CapturingTransport {
            status: *status,
            location: loc.map(str::to_string),
            body: String::new(),
            seen_follow_redirects: Arc::clone(&seen),
        }))
        .with_env_overrides(BTreeMap::new());

        let err = broker
            .execute(&db, &mut lock, &mut gate, &req, 1000, 1_200)
            .expect_err("all 3xx statuses must be rejected");
        assert_eq!(
            *seen.lock().unwrap(),
            Some(false),
            "follow_redirects must always be false"
        );
        assert_eq!(err.status_code(), 403);
        assert!(matches!(err, VaultError::CrossOriginRedirect { .. }));
        assert!(
            !err.to_string().contains(secret),
            "redirect error must scrub any echoed secret in Location"
        );
    }

    // OfflineRefusingTransport also rejects follow_redirects=true explicitly.
    let offline = OfflineRefusingTransport;
    let bad_call = OutboundHttpCall {
        method: "GET".to_string(),
        url: "https://api.example.test/".to_string(),
        pinned_host: "api.example.test".to_string(),
        headers: BTreeMap::new(),
        body: None,
        timeout_ms: 5_000,
        follow_redirects: true,
    };
    let offline_err = offline
        .execute(&bad_call)
        .expect_err("must reject follow_redirects=true");
    assert!(matches!(offline_err, VaultError::InvalidInput(_)));
}

#[test]
fn v4_ephemeral_drop_enforces_augvault_drop_dir_canonical_descent() {
    let root = TempDir0700::new("v4-root");
    let outside = TempDir0700::new("v4-outside");
    let sub = root.path().join("tenant-a");
    fs::create_dir_all(&sub).expect("mkdir sub");
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("chmod sub 0700");

    let sym_escape = root.path().join("escape-link");
    symlink(outside.path(), &sym_escape).expect("symlink");

    let secret = "tok-v4-drop-secret";
    let (db, mut lock, mut gate) = setup_test_vault(root.path(), secret);

    let mut env = BTreeMap::new();
    env.insert(
        "AUGVAULT_DROP_DIR".to_string(),
        root.path().display().to_string(),
    );
    let mut broker = VaultBroker::new(Box::new(OfflineRefusingTransport)).with_env_overrides(env);

    // 1. Descendant 0700 dir inside AUGVAULT_DROP_DIR succeeds.
    let ok_req = VaultUseRequest {
        cred_id: "api_key".to_string(),
        action: VaultUseAction::EphemeralFileDrop(EphemeralDropRequest {
            target_dir: sub.display().to_string(),
            ttl_secs: 30,
        }),
    };
    let ok_resp = broker
        .execute(&db, &mut lock, &mut gate, &ok_req, 1000, 1_300)
        .expect("descendant drop dir must succeed");
    match ok_resp.result {
        BrokerResponse::EphemeralFile(ef) => {
            let p = PathBuf::from(ef.file_ref.strip_prefix("$file:").expect("$file prefix"));
            assert!(p.starts_with(fs::canonicalize(root.path()).unwrap()));
        }
        other => panic!("expected EphemeralFile, got {other:?}"),
    }

    // 2. Absolute path outside AUGVAULT_DROP_DIR is rejected with 403 PermissionDenied.
    let outside_req = VaultUseRequest {
        cred_id: "api_key".to_string(),
        action: VaultUseAction::EphemeralFileDrop(EphemeralDropRequest {
            target_dir: outside.path().display().to_string(),
            ttl_secs: 30,
        }),
    };
    let err_out = broker
        .execute(&db, &mut lock, &mut gate, &outside_req, 1000, 1_301)
        .expect_err("outside dir must be refused");
    assert_eq!(err_out.status_code(), 403);
    assert!(matches!(err_out, VaultError::PermissionDenied(_)));

    // 3. Path traversal (`..`) escaping AUGVAULT_DROP_DIR is rejected with 403 PermissionDenied.
    let trav = sub.join("../..").join(outside.path().file_name().unwrap());
    let trav_req = VaultUseRequest {
        cred_id: "api_key".to_string(),
        action: VaultUseAction::EphemeralFileDrop(EphemeralDropRequest {
            target_dir: trav.display().to_string(),
            ttl_secs: 30,
        }),
    };
    let err_trav = broker
        .execute(&db, &mut lock, &mut gate, &trav_req, 1000, 1_302)
        .expect_err("traversal outside root must be refused");
    assert_eq!(err_trav.status_code(), 403);
    assert!(matches!(err_trav, VaultError::PermissionDenied(_)));

    // 4. Symlink inside root pointing outside is rejected with 403 SymlinkRefused.
    let sym_req = VaultUseRequest {
        cred_id: "api_key".to_string(),
        action: VaultUseAction::EphemeralFileDrop(EphemeralDropRequest {
            target_dir: sym_escape.display().to_string(),
            ttl_secs: 30,
        }),
    };
    let err_sym = broker
        .execute(&db, &mut lock, &mut gate, &sym_req, 1000, 1_303)
        .expect_err("symlink dir must be refused");
    assert_eq!(err_sym.status_code(), 403);
    assert!(matches!(err_sym, VaultError::SymlinkRefused(_)));

    // 5. Empty AUGVAULT_DROP_DIR fails closed with 403 PermissionDenied.
    let mut empty_env = BTreeMap::new();
    empty_env.insert("AUGVAULT_DROP_DIR".to_string(), "   ".to_string());
    let mut empty_broker =
        VaultBroker::new(Box::new(OfflineRefusingTransport)).with_env_overrides(empty_env);
    let err_empty = empty_broker
        .execute(&db, &mut lock, &mut gate, &ok_req, 1000, 1_304)
        .expect_err("empty AUGVAULT_DROP_DIR must fail closed");
    assert_eq!(err_empty.status_code(), 403);
    assert!(matches!(err_empty, VaultError::PermissionDenied(_)));

    broker.shred_all_drops();
}

#[test]
fn v5_ipc_oversized_stream_bounded_before_read_line_and_daemon_stays_healthy() {
    let dir = TempDir0700::new("v5-oom");
    let sock_dir = TempDir0700::new_short_ipc("v5");
    let (db, lock, gate) = setup_test_vault_at(dir.path(), "tok-v5-secret", now_unix_ms());
    let db_path = db.path().to_path_buf();
    let sock_path = sock_dir.path().join("a.sock");
    let uid = current_effective_uid();

    let broker =
        VaultBroker::new(Box::new(OfflineRefusingTransport)).with_env_overrides(BTreeMap::new());
    let state = Arc::new(Mutex::new(VaultDaemonState::new(
        db_path, lock, gate, broker, uid,
    )));
    let server = VaultIpcServer::bind(&sock_path, state).expect("bind");
    let stop = server.stop_handle();
    let handle = thread::spawn(move || server.serve_until_stopped());

    // Stream 512 KiB with NO newline; bounded take(MAX + 1) must stop immediately at 256 KiB + 1.
    let mut raw_stream = UnixStream::connect(&sock_path).expect("connect raw");
    raw_stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    raw_stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("set write timeout");
    let huge = vec![b'A'; MAX_IPC_FRAME_BYTES * 2];
    let _ = raw_stream.write_all(&huge);
    let _ = raw_stream.flush();
    let _ = raw_stream.shutdown(std::net::Shutdown::Write);

    let mut resp_line = String::new();
    let mut reader = BufReader::new(raw_stream);
    reader
        .read_line(&mut resp_line)
        .expect("daemon must reply with frame-limit error");
    assert!(
        resp_line.contains("256 KiB"),
        "expected 256 KiB limit error, got: {resp_line}"
    );

    // Follow-up normal client request succeeds immediately.
    let client = VaultIpcClient::new(&sock_path);
    let st = client.status().expect("daemon must remain responsive");
    assert!(matches!(st.state, LockState::Unlocked { .. }));

    stop.store(true, Ordering::SeqCst);
    handle.join().expect("join").expect("clean exit");
}
