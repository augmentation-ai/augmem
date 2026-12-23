//! Adversarial security regression tests closing DeepSeek 4 4/2 P2 findings V3, V6, V7
//! (`AUGMEM-V030-AUGVAULT-DEEPSEEK4-V3-V6-V7-HARDEN-01`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use augvault::biometric::{
    BiometricGate, CredentialPolicy, MockBiometricMode, SignedMockBiometricVerifier,
};
use augvault::broker::{
    scrub_secrets, BrokerResponse, HttpBrokerRequest, HttpTransport, OutboundHttpCall,
    RawHttpReply, VaultBroker, VaultUseAction, VaultUseRequest, DEFAULT_BODY_PREVIEW_BYTES,
};
use augvault::db::{Argon2Cost, CredentialKind, PutCredentialInput, SecretPayload, VaultDb};
use augvault::deadman::{hash_owner_token, DeadManConfig, DeadManLock, LockState};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer};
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
        let path = std::env::temp_dir().join(format!("augvault-v367-{tag}-{hex}"));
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
        let path = if cand.join("a.sock").as_os_str().len() <= 102 {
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

struct LargeEchoTransport {
    body: String,
}

impl HttpTransport for LargeEchoTransport {
    fn execute(&self, call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        assert!(!call.follow_redirects, "follow_redirects must be false");
        Ok(RawHttpReply {
            status: 200,
            headers: BTreeMap::new(),
            body: self.body.clone(),
        })
    }
}

#[test]
fn v3_scrubs_hex_and_json_unicode_escapes_and_caps_default_preview_at_512() {
    let secret = "sk-live-secret-9988";
    let hex_lower: String = secret
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hex_upper = hex_lower.to_ascii_uppercase();
    let json_lower: String = secret
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    let json_upper: String = secret
        .chars()
        .map(|c| format!("\\u{:04X}", c as u32))
        .collect();

    let payload =
        format!("hex_lo={hex_lower} hex_hi={hex_upper} json_lo={json_lower} json_hi={json_upper}");
    let (cleaned, hits) = scrub_secrets(&payload, &[secret]);
    assert_eq!(hits, 4);
    assert!(!cleaned.contains(&hex_lower));
    assert!(!cleaned.contains(&hex_upper));
    assert!(!cleaned.contains(&json_lower));
    assert!(!cleaned.contains(&json_upper));
    assert_eq!(cleaned.matches("[REDACTED_SECRET]").count(), 4);

    let dir = TempDir0700::new("v3");
    let db_path = dir.path().join("augvault.dbf");
    let (mut db, key) =
        VaultDb::create(&db_path, b"pass-v3", Argon2Cost::fast_for_tests()).expect("create db");
    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "cred-v3".to_string(),
            label: "API".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["api.example.com".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new(secret),
        },
    )
    .expect("put cred");

    let mut deadman = DeadManLock::new(DeadManConfig::default(), 1_000);
    deadman.unlock(*key, 1_000);
    let mut bio = BiometricGate::new(
        Box::new(SignedMockBiometricVerifier::new(
            [0x44u8; 32],
            MockBiometricMode::Approve,
        )),
        10_000,
    );
    let big_body = format!("{}{}", "A".repeat(2_000), hex_lower);
    let mut broker = VaultBroker::new(Box::new(LargeEchoTransport {
        body: big_body.clone(),
    }))
    .with_env_overrides(BTreeMap::new());

    let resp_default = broker
        .execute(
            &db,
            &mut deadman,
            &mut bio,
            &VaultUseRequest {
                cred_id: "cred-v3".to_string(),
                action: VaultUseAction::HttpRequest(HttpBrokerRequest {
                    method: "GET".to_string(),
                    url: "https://api.example.com/v1/data".to_string(),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout_ms: 5_000,
                    return_body: false,
                }),
            },
            1_000,
            2_000,
        )
        .expect("default request ok");

    match resp_default.result {
        BrokerResponse::Http(h) => {
            assert_eq!(h.content_length, big_body.len());
            assert_eq!(h.body_preview.len(), DEFAULT_BODY_PREVIEW_BYTES);
            assert!(h.redacted_echo_count >= 1);
            assert!(!h.body_preview.contains(&hex_lower));
        }
        other => panic!("unexpected response: {other:?}"),
    }

    let resp_full = broker
        .execute(
            &db,
            &mut deadman,
            &mut bio,
            &VaultUseRequest {
                cred_id: "cred-v3".to_string(),
                action: VaultUseAction::HttpRequest(HttpBrokerRequest {
                    method: "GET".to_string(),
                    url: "https://api.example.com/v1/data".to_string(),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout_ms: 5_000,
                    return_body: true,
                }),
            },
            1_000,
            2_100,
        )
        .expect("return_body=true ok");

    match resp_full.result {
        BrokerResponse::Http(h) => {
            assert!(h.body_preview.len() > DEFAULT_BODY_PREVIEW_BYTES);
            assert!(h.body_preview.contains("[REDACTED_SECRET]"));
            assert!(!h.body_preview.contains(&hex_lower));
        }
        other => panic!("unexpected response: {other:?}"),
    }
}

#[test]
fn v6_owner_remote_seal_uses_salted_argon2id_and_rejects_raw_blake3_or_wrong_token() {
    let owner_token = "mobile-approver-argon2-emergency-token";
    let cfg = DeadManConfig::default()
        .with_remote_seal_token(owner_token, Argon2Cost::fast_for_tests())
        .expect("argon2 owner token");
    let salt = cfg.remote_seal_token_salt.expect("salt set");
    let digest = cfg.remote_seal_token_hash.expect("hash set");
    assert_ne!(digest, *blake3::hash(owner_token.as_bytes()).as_bytes());
    assert_eq!(
        digest,
        hash_owner_token(owner_token.as_bytes(), &salt, Argon2Cost::fast_for_tests())
            .expect("rehash")
    );

    let mut lock = DeadManLock::new(cfg, 1_000);
    lock.unlock([0x77u8; 32], 1_000);
    assert!(lock.remote_seal("wrong-token", "attacker", 1_500).is_err());
    assert!(lock.is_unlocked());
    assert!(lock
        .remote_seal(owner_token, "mobile-approver", 1_600)
        .is_ok());
    assert!(matches!(lock.state(), LockState::Sealed { .. }));
}

#[test]
fn v7_unlock_exponential_backoff_and_nonblocking_concurrent_ping() {
    let cfg = DeadManConfig {
        unlock_backoff_free_attempts: 2,
        unlock_backoff_base_ms: 1_000,
        unlock_backoff_max_ms: 8_000,
        ..DeadManConfig::default()
    };
    let mut lock = DeadManLock::new(cfg, 10_000);
    assert_eq!(lock.record_unlock_failure(10_000), 0);
    assert_eq!(lock.record_unlock_failure(10_100), 0);
    assert_eq!(lock.record_unlock_failure(10_200), 1_000);
    assert!(lock.check_unlock_backoff(11_199).is_err());
    assert!(lock.check_unlock_backoff(11_200).is_ok());
    assert_eq!(lock.record_unlock_failure(11_200), 2_000);
    assert_eq!(lock.record_unlock_failure(13_200), 4_000);
    assert_eq!(lock.record_unlock_failure(17_200), 8_000);
    assert_eq!(lock.record_unlock_failure(25_200), 8_000);
    lock.unlock([0x55u8; 32], 33_200);
    assert_eq!(lock.failed_unlock_attempts(), 0);
    assert_eq!(lock.unlock_backoff_until_ms(), 0);
    assert!(lock.check_unlock_backoff(33_201).is_ok());

    let dir = TempDir0700::new("v7");
    let sock_dir = TempDir0700::new_short_ipc("v7");
    let sock_path = sock_dir.path().join("a.sock");
    let db_path = dir.path().join("augvault.dbf");
    let (_db, _key) =
        VaultDb::create(&db_path, b"pass-v7", Argon2Cost::fast_for_tests()).expect("create db");

    let state = Arc::new(Mutex::new(VaultDaemonState::new(
        db_path,
        DeadManLock::new(DeadManConfig::default(), now_unix_ms()),
        BiometricGate::new(
            Box::new(SignedMockBiometricVerifier::new(
                [0x22u8; 32],
                MockBiometricMode::Approve,
            )),
            10_000,
        ),
        VaultBroker::new(Box::new(LargeEchoTransport {
            body: "ok".to_string(),
        })),
        current_effective_uid(),
    )));

    let server = VaultIpcServer::bind(&sock_path, Arc::clone(&state)).expect("bind ipc");
    let stop = server.stop_handle();
    let srv_thread = std::thread::spawn(move || server.serve_until_stopped());

    // Open a slow client that writes partial bytes without newline (would stall a serial loop 5s!)
    let mut slow_client = UnixStream::connect(&sock_path).expect("connect slow");
    slow_client
        .write_all(b"{\"id\":\"slow\"")
        .expect("write partial");
    slow_client.flush().expect("flush partial");

    // Concurrent ping from a healthy client MUST return in << 5s!
    let t0 = Instant::now();
    let client = VaultIpcClient::new(&sock_path);
    let pong = client
        .call_raw("ping", serde_json::json!({}))
        .expect("ping ok");
    let elapsed = t0.elapsed();
    assert_eq!(pong["pong"], serde_json::json!(true));
    assert!(
        elapsed < Duration::from_millis(1500),
        "slow client stalled concurrent ping for {elapsed:?}"
    );

    drop(slow_client);
    stop.store(true, Ordering::SeqCst);
    srv_thread
        .join()
        .expect("join server")
        .expect("server exit ok");
}
