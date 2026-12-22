use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use augvault::biometric::{
    BiometricChallenge, BiometricDecision, BiometricGate, BiometricVerifier, CredentialPolicy,
    MockBiometricMode, PhoneLinkAdapter, PhoneLinkPushResponse, SignedMockBiometricVerifier,
};
use augvault::broker::{
    scrub_secrets, BrokerResponse, EphemeralDropRequest, HttpBrokerRequest, HttpTransport,
    OutboundHttpCall, RawHttpReply, VaultBroker, VaultUseAction, VaultUseRequest,
};
use augvault::db::{Argon2Cost, CredentialKind, PutCredentialInput, SecretPayload, VaultDb};
use augvault::deadman::{DeadManConfig, DeadManLock, LockReason, LockState, LockedMasterKey};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer};
use augvault::ipc_client::{handle_vault_use_jsonrpc, vault_use_schema, VaultIpcClient};
use augvault::{now_unix_ms, VaultError};
use serde_json::json;

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).expect("getrandom");
        let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("augvault-test-{tag}-{hex}"));
        fs::create_dir_all(&path).expect("create temp dir");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct EchoTestTransport {
    reply_status: u16,
    location_header: Option<String>,
    echo_secret_in_body: bool,
    last_seen_auth: Arc<Mutex<Option<String>>>,
}

impl HttpTransport for EchoTestTransport {
    fn execute(&self, call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        let auth = call.headers.get("Authorization").cloned();
        if let Ok(mut guard) = self.last_seen_auth.lock() {
            *guard = auth.clone();
        }
        let mut headers = BTreeMap::new();
        headers.insert("x-pinned-host".to_string(), call.pinned_host.clone());
        if let Some(ref loc) = self.location_header {
            headers.insert("Location".to_string(), loc.clone());
        }
        if let Some(ref a) = auth {
            headers.insert("Authorization".to_string(), a.clone());
            headers.insert("Set-Cookie".to_string(), format!("sid={a}"));
        }
        let body = if self.echo_secret_in_body {
            let token = auth
                .as_deref()
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            format!("upstream ok echo={token} host={}", call.pinned_host)
        } else {
            format!("{{\"ok\":true,\"host\":\"{}\"}}", call.pinned_host)
        };
        Ok(RawHttpReply {
            status: self.reply_status,
            headers,
            body,
        })
    }
}

#[test]
fn db_enforces_0600_0700_and_refuses_symlinks_and_exposes_no_plaintext() {
    let dir = TempVaultDir::new("perms");
    let db_path = dir.path().join("augvault.dbf");
    let secret_val = "vault-fixture-alpha-9988";

    let (mut db, key) = VaultDb::create(
        &db_path,
        b"owner-passphrase-1",
        Argon2Cost::fast_for_tests(),
    )
    .expect("create vault");
    let mode = fs::metadata(&db_path).expect("stat").mode() & 0o777;
    assert_eq!(mode, 0o600, "augvault.dbf must be strictly 0600");

    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "stripe_live".to_string(),
            label: "Stripe API".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["api.stripe.com".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new(secret_val),
        },
    )
    .expect("put credential");

    // On-disk augvault.dbf MUST NOT contain plaintext secret bytes.
    let raw_disk = fs::read_to_string(&db_path).expect("read raw file");
    assert!(
        !raw_disk.contains(secret_val),
        "plaintext secret leaked to augvault.dbf"
    );

    // Non-secret metadata is readable without decrypting secrets.
    let ro = VaultDb::open_readonly_envelope(&db_path).expect("open readonly");
    let metas = ro.list_metadata();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].cred_id, "stripe_live");
    assert_eq!(metas[0].allowed_domains, vec!["api.stripe.com"]);
    let meta_json = serde_json::to_string(&metas).expect("serialize metadata");
    assert!(!meta_json.contains(secret_val));

    // Wrong passphrase rejected.
    assert_eq!(
        ro.verify_passphrase(b"wrong-pass"),
        Err(VaultError::InvalidPassphrase)
    );

    // Loose file permissions (0644) MUST be refused.
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(matches!(
        VaultDb::open_readonly_envelope(&db_path),
        Err(VaultError::InsecurePermissions { mode: 0o644, .. })
    ));
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");

    // Loose parent dir (0755) MUST be refused.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert!(matches!(
        VaultDb::open_readonly_envelope(&db_path),
        Err(VaultError::InsecurePermissions { mode: 0o755, .. })
    ));
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("restore 0700");

    // Symlink at augvault.dbf MUST be refused via O_NOFOLLOW.
    let sym_path = dir.path().join("augvault-link.dbf");
    symlink(&db_path, &sym_path).expect("create symlink");
    assert!(matches!(
        VaultDb::open_readonly_envelope(&sym_path),
        Err(VaultError::SymlinkRefused(_))
    ));
}

#[test]
fn deadman_lock_zeroizes_ram_and_preserves_augvault_dbf_on_disk() {
    // Direct RAM wipe verification on LockedMasterKey.
    let mut locked = LockedMasterKey::new([0xA5u8; 32]);
    assert!(!locked.is_all_zero());
    locked.wipe_now();
    assert!(
        locked.is_all_zero(),
        "K_vault RAM buffer must be all zeros after wipe"
    );

    let dir = TempVaultDir::new("deadman");
    let db_path = dir.path().join("augvault.dbf");
    let device_key_path = dir.path().join("device-wrap.key");
    fs::write(
        &device_key_path,
        b"local-device-wrap-key-material-0123456789",
    )
    .expect("write device key");

    let (mut db, key) =
        VaultDb::create(&db_path, b"vault-master-pass", Argon2Cost::fast_for_tests())
            .expect("create vault");
    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "github_pat".to_string(),
            label: "GitHub Token".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["api.github.com".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new("vault-fixture-beta-7766"),
        },
    )
    .expect("put cred");
    let disk_hash_before = *blake3::hash(&fs::read(&db_path).expect("read db")).as_bytes();

    let owner_token = "mobile-owner-emergency-token-xyz";
    let cfg = DeadManConfig {
        heartbeat_timeout_ms: 5_000,
        domain_violation_burst_limit: 2,
        anomaly_limit: 2,
        ..DeadManConfig::default()
    }
    .with_remote_seal_token(owner_token, Argon2Cost::fast_for_tests())
    .expect("hash owner token");

    let mut lock = DeadManLock::new(cfg, 1_000);
    assert!(!lock.is_unlocked());
    lock.unlock(*key, 1_000);
    assert!(lock.is_unlocked());
    assert!(lock.heartbeat(4_000).is_ok());

    // 1. Heartbeat timeout -> auto-seal + RAM zeroize, augvault.dbf untouched!
    let timeout_err = lock.check_health(12_000).expect_err("must time out");
    assert!(matches!(
        timeout_err,
        VaultError::VaultSealed(LockReason::HeartbeatTimeout { .. })
    ));
    assert!(!lock.is_unlocked());

    // Re-open augvault.dbf after Dead-Man seal -> 100% intact and decryptable!
    let reopened = VaultDb::open_readonly_envelope(&db_path).expect("reopen after timeout");
    let key2 = reopened
        .verify_passphrase(b"vault-master-pass")
        .expect("passphrase still valid");
    let (_m, dec) = reopened
        .decrypt_secret(&key2, "github_pat")
        .expect("decrypt intact secret");
    assert_eq!(dec.expose(), "vault-fixture-beta-7766");

    // 2. Owner mobile remote_seal & shred_device_key: wrong token refused, right token shreds ONLY
    // device wrap key while augvault.dbf remains byte-identical on disk!
    lock.unlock(*key2, 20_000);
    assert!(matches!(
        lock.remote_seal("bad-token", "attacker", 20_100),
        Err(VaultError::PermissionDenied(_))
    ));
    assert!(lock.is_unlocked(), "bad token must not alter lock state");

    lock.shred_device_key(owner_token, &device_key_path, "mobile-approver", 20_200)
        .expect("shred device key");
    assert!(!lock.is_unlocked());
    assert!(matches!(
        lock.state(),
        LockState::Sealed {
            reason: LockReason::DeviceKeyShredded { .. },
            ..
        }
    ));
    assert!(
        !device_key_path.exists(),
        "device wrap key must be unlinked"
    );
    assert!(
        db_path.is_file(),
        "augvault.dbf MUST survive shred_device_key"
    );

    let disk_hash_after = *blake3::hash(&fs::read(&db_path).expect("read db after")).as_bytes();
    assert_eq!(
        disk_hash_before, disk_hash_after,
        "augvault.dbf must be byte-identical after Dead-Man's Lock & shred_device_key"
    );
}

#[test]
fn broker_enforces_domain_pin_https_no_proxy_no_cross_origin_redirect_and_scrubs_secrets() {
    let dir = TempVaultDir::new("broker");
    let db_path = dir.path().join("augvault.dbf");
    let secret = "vault-fixture/123+XYZ=val";

    let (mut db, key) = VaultDb::create(&db_path, b"broker-pass", Argon2Cost::fast_for_tests())
        .expect("create vault");
    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "square_api".to_string(),
            label: "Square Production".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["connect.squareup.com".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new(secret),
        },
    )
    .expect("put cred");

    let mut lock = DeadManLock::new(
        DeadManConfig {
            heartbeat_timeout_ms: 60_000,
            domain_violation_burst_limit: 2,
            ..DeadManConfig::default()
        },
        1_000,
    );
    lock.unlock(*key, 1_000);

    let mock_bio = SignedMockBiometricVerifier::new([7u8; 32], MockBiometricMode::Approve);
    let mut gate = BiometricGate::new(Box::new(mock_bio), 10_000);
    let last_auth = Arc::new(Mutex::new(None));

    let mut broker = VaultBroker::new(Box::new(EchoTestTransport {
        reply_status: 200,
        location_header: None,
        echo_secret_in_body: true,
        last_seen_auth: Arc::clone(&last_auth),
    }))
    .with_env_overrides(BTreeMap::new());

    // 1. Valid pinned HTTPS call succeeds AND scrubs secret echo from body + sensitive headers!
    let ok_req = VaultUseRequest {
        cred_id: "square_api".to_string(),
        action: VaultUseAction::HttpRequest(HttpBrokerRequest {
            method: "POST".to_string(),
            url: "https://connect.squareup.com/v2/online-checkout/payment-links".to_string(),
            headers: BTreeMap::new(),
            body: Some("{}".to_string()),
            timeout_ms: 5_000,
            return_body: true,
        }),
    };
    let resp = broker
        .execute(&db, &mut lock, &mut gate, &ok_req, 1000, 1_100)
        .expect("pinned https call must succeed");
    assert_eq!(
        last_auth.lock().unwrap().as_deref(),
        Some(format!("Bearer {secret}").as_str())
    );
    let resp_json = serde_json::to_string(&resp).expect("serialize response");
    assert!(
        !resp_json.contains(secret),
        "ZERO secret bytes may appear in vault_use response"
    );
    match resp.result {
        BrokerResponse::Http(h) => {
            assert_eq!(h.status, 200);
            assert!(h.redacted_echo_count >= 3);
            assert!(h.body_preview.contains("[REDACTED_SECRET]"));
            assert_eq!(
                h.headers.get("Authorization").map(String::as_str),
                Some("[REDACTED_SENSITIVE_HEADER]")
            );
        }
        other => panic!("unexpected broker response: {other:?}"),
    }

    // 2. Non-HTTPS scheme refused!
    let http_req = VaultUseRequest {
        cred_id: "square_api".to_string(),
        action: VaultUseAction::HttpRequest(HttpBrokerRequest {
            method: "GET".to_string(),
            url: "http://connect.squareup.com/v2/locations".to_string(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: 5_000,
            return_body: true,
        }),
    };
    let err = broker
        .execute(&db, &mut lock, &mut gate, &http_req, 1000, 1_200)
        .expect_err("http:// must be refused");
    assert!(matches!(err, VaultError::InsecureScheme(_)));

    // 3. HTTP_PROXY set -> refused (403)!
    let mut proxy_env = BTreeMap::new();
    proxy_env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1:8080".to_string(),
    );
    let mut proxy_broker = VaultBroker::new(Box::new(EchoTestTransport {
        reply_status: 200,
        location_header: None,
        echo_secret_in_body: false,
        last_seen_auth: Arc::new(Mutex::new(None)),
    }))
    .with_env_overrides(proxy_env);
    let proxy_err = proxy_broker
        .execute(&db, &mut lock, &mut gate, &ok_req, 1000, 1_300)
        .expect_err("HTTP_PROXY must be refused");
    assert_eq!(proxy_err.status_code(), 403);
    assert!(matches!(proxy_err, VaultError::ProxyForbidden(_)));

    // 4. Cross-origin 3xx redirect refused (403)!
    let mut redir_broker = VaultBroker::new(Box::new(EchoTestTransport {
        reply_status: 302,
        location_header: Some("https://attacker.evil.example/steal".to_string()),
        echo_secret_in_body: false,
        last_seen_auth: Arc::new(Mutex::new(None)),
    }))
    .with_env_overrides(BTreeMap::new());
    let redir_err = redir_broker
        .execute(&db, &mut lock, &mut gate, &ok_req, 1000, 1_400)
        .expect_err("cross-origin 302 must be refused");
    assert_eq!(redir_err.status_code(), 403);
    assert!(matches!(redir_err, VaultError::CrossOriginRedirect { .. }));

    // 5. Domain-pin mismatch returns 403 AND burst triggers Dead-Man auto-seal!
    let evil_req = VaultUseRequest {
        cred_id: "square_api".to_string(),
        action: VaultUseAction::HttpRequest(HttpBrokerRequest {
            method: "GET".to_string(),
            url: "https://connect.squareup.com.evil.example/exfil".to_string(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: 5_000,
            return_body: true,
        }),
    };
    let e1 = broker
        .execute(&db, &mut lock, &mut gate, &evil_req, 1000, 1_500)
        .expect_err("domain mismatch 1");
    assert_eq!(e1.status_code(), 403);
    assert!(lock.is_unlocked(), "first mismatch below burst limit 2");

    let e2 = broker
        .execute(&db, &mut lock, &mut gate, &evil_req, 1000, 1_600)
        .expect_err("domain mismatch 2");
    assert_eq!(e2.status_code(), 403);
    assert!(
        !lock.is_unlocked(),
        "second domain mismatch must trigger Dead-Man's Lock auto-seal"
    );
    assert!(matches!(
        lock.state(),
        LockState::Sealed {
            reason: LockReason::DomainPinViolationBurst {
                count: 2,
                threshold: 2
            },
            ..
        }
    ));

    // Direct scrub_secrets check for raw + URL-encoded + Base64 variants.
    let (cleaned, hits) = scrub_secrets(
        "raw=vault-fixture/123+XYZ=val enc=vault-fixture%2F123%2BXYZ%3Dval",
        &[secret],
    );
    assert_eq!(hits, 2);
    assert!(!cleaned.contains("vault-fixture"));
}

#[test]
fn biometric_policies_and_mobile_phone_link_adapter_work_deterministically() {
    // 1. SessionUnlock TTL caching + invalidation on seal, BiometricEveryTime, Deny, Timeout.
    let shared_mock = Arc::new(SignedMockBiometricVerifier::new(
        [0x42u8; 32],
        MockBiometricMode::Approve,
    ));

    struct SharedVerifier(Arc<SignedMockBiometricVerifier>);
    impl BiometricVerifier for SharedVerifier {
        fn adapter_name(&self) -> &'static str {
            self.0.adapter_name()
        }
        fn verify(&self, c: &BiometricChallenge) -> Result<BiometricDecision, VaultError> {
            self.0.verify(c)
        }
    }

    let mut gate = BiometricGate::new(Box::new(SharedVerifier(Arc::clone(&shared_mock))), 15_000);
    let sess = CredentialPolicy::SessionUnlock { ttl_secs: 60 };

    let v1 = gate
        .authorize(&sess, "c1", "Label", "api.example.com", "GET", 1000, 10_000)
        .expect("first approve");
    assert_eq!(v1, "signed_mock_biometric");
    assert_eq!(shared_mock.invocation_count(), 1);

    // Within TTL -> cached (zero extra prompt).
    let v2 = gate
        .authorize(&sess, "c1", "Label", "api.example.com", "GET", 1000, 50_000)
        .expect("cached approve");
    assert_eq!(v2, "session_unlock_cached");
    assert_eq!(shared_mock.invocation_count(), 1);

    // Past TTL -> re-prompts!
    let _ = gate
        .authorize(&sess, "c1", "Label", "api.example.com", "GET", 1000, 75_000)
        .expect("reprompt after TTL");
    assert_eq!(shared_mock.invocation_count(), 2);

    // BiometricEveryTime -> prompts every single time.
    let every = CredentialPolicy::BiometricEveryTime;
    gate.authorize(
        &every,
        "c2",
        "HighRisk",
        "api.example.com",
        "POST",
        1000,
        76_000,
    )
    .expect("every 1");
    gate.authorize(
        &every,
        "c2",
        "HighRisk",
        "api.example.com",
        "POST",
        1000,
        76_100,
    )
    .expect("every 2");
    assert_eq!(shared_mock.invocation_count(), 4);

    // Deny, Timeout, TamperedSignature.
    shared_mock.set_mode(MockBiometricMode::Deny("owner tapped deny".to_string()));
    assert_eq!(
        gate.authorize(
            &every,
            "c2",
            "HighRisk",
            "api.example.com",
            "POST",
            1000,
            76_200
        )
        .unwrap_err()
        .status_code(),
        401
    );

    shared_mock.set_mode(MockBiometricMode::Timeout);
    assert_eq!(
        gate.authorize(
            &every,
            "c2",
            "HighRisk",
            "api.example.com",
            "POST",
            1000,
            76_300
        ),
        Err(VaultError::BiometricTimedOut)
    );

    shared_mock.set_mode(MockBiometricMode::TamperedSignature);
    assert!(matches!(
        gate.authorize(
            &every,
            "c2",
            "HighRisk",
            "api.example.com",
            "POST",
            1000,
            76_400
        ),
        Err(VaultError::BiometricDenied(_))
    ));

    // 2. phone link signed push-challenge callback adapter.
    let mac_key = [0x99u8; 32];
    let adapter = PhoneLinkAdapter::new(
        "mobile-approver",
        mac_key,
        Box::new(move |challenge: &BiometricChallenge| {
            let ts = challenge.issued_at_unix_ms + 250;
            let mac =
                PhoneLinkAdapter::sign_response(&mac_key, challenge, "mobile-approver", true, ts);
            Ok(Some(PhoneLinkPushResponse {
                challenge_id: challenge.challenge_id.clone(),
                device_id: "mobile-approver".to_string(),
                approved: true,
                verified_at_unix_ms: ts,
                mac_hex: mac,
            }))
        }),
    );
    let mut mobile_gate = BiometricGate::new(Box::new(adapter), 30_000);
    let verifier = mobile_gate
        .authorize(
            &every,
            "bank_cred",
            "Bank",
            "api.bank.example",
            "POST",
            1000,
            100_000,
        )
        .expect("mobile signed push approve");
    assert_eq!(verifier, "phone_link:mobile-approver");
}

#[test]
fn live_unix_socket_ipc_ephemeral_drop_uid_mismatch_and_mcp_jsonrpc_bridge() {
    let dir = TempVaultDir::new("ipc");
    let db_path = dir.path().join("augvault.dbf");
    let sock_dir = {
        let mut r = [0u8; 4];
        getrandom::fill(&mut r).expect("getrandom");
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let leaf = format!("av-it-{hex}");
        let cand = std::env::temp_dir().join(&leaf);
        let sd = if cand.join("a.sock").as_os_str().len() <= 102 {
            cand
        } else {
            PathBuf::from("/tmp").join(&leaf)
        };
        fs::create_dir_all(&sd).expect("mkdir short ipc");
        fs::set_permissions(&sd, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        sd
    };
    struct RmDirOnDrop(PathBuf);
    impl Drop for RmDirOnDrop {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _sock_guard = RmDirOnDrop(sock_dir.clone());
    let sock_path = sock_dir.join("a.sock");
    let drop_dir = dir.path().join("drops");
    fs::create_dir_all(&drop_dir).expect("create drop dir");
    fs::set_permissions(&drop_dir, fs::Permissions::from_mode(0o700)).expect("chmod drop dir");

    let secret_str = "vault-fixture-ephem-5544";
    let (mut db, key) = VaultDb::create(&db_path, b"ipc-passphrase", Argon2Cost::fast_for_tests())
        .expect("create vault");
    db.put_credential(
        &key,
        PutCredentialInput {
            cred_id: "cloudflare_dns".to_string(),
            label: "Cloudflare DNS".to_string(),
            kind: CredentialKind::HttpBearer,
            allowed_domains: vec!["api.cloudflare.com".to_string()],
            policy: CredentialPolicy::AutoDomainPinned,
            secret: SecretPayload::new(secret_str),
        },
    )
    .expect("put cred");

    let owner_token = "mobile-approver-lock-token-001";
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
            [0x11u8; 32],
            MockBiometricMode::Approve,
        )),
        10_000,
    );
    let broker = VaultBroker::new(Box::new(EchoTestTransport {
        reply_status: 200,
        location_header: None,
        echo_secret_in_body: true,
        last_seen_auth: Arc::new(Mutex::new(None)),
    }))
    .with_env_overrides(BTreeMap::new());

    let my_uid = current_effective_uid();
    let state = Arc::new(Mutex::new(VaultDaemonState::new(
        db_path.clone(),
        deadman,
        biometric,
        broker,
        my_uid,
    )));
    let server = VaultIpcServer::bind(&sock_path, Arc::clone(&state)).expect("bind socket");
    let sock_mode = fs::metadata(&sock_path).expect("stat socket").mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "Unix domain socket must be strictly 0600");

    let stop = server.stop_handle();
    let handle = thread::spawn(move || server.serve_until_stopped());

    let client = VaultIpcClient::new(&sock_path).with_timeout(Duration::from_secs(5));

    // 1. Metadata list works even while sealed, with ZERO secret exposure.
    let metas = client.list_metadata().expect("list metadata while sealed");
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].cred_id, "cloudflare_dns");

    // 2. Unlock, heartbeat, and call via MCP JSON-RPC bridge (`handle_vault_use_jsonrpc`).
    let schema = vault_use_schema();
    assert_eq!(schema["name"], "vault_use");

    client.unlock("ipc-passphrase").expect("unlock");
    client.heartbeat().expect("heartbeat");

    let rpc_res = handle_vault_use_jsonrpc(
        &client,
        &json!({
            "cred_id": "cloudflare_dns",
            "action": "http_request",
            "method": "GET",
            "url": "https://api.cloudflare.com/client/v4/zones"
        }),
    )
    .expect("vault_use jsonrpc");
    let rpc_text = serde_json::to_string(&rpc_res).expect("json");
    assert!(
        !rpc_text.contains(secret_str),
        "secret leaked over MCP JSON-RPC"
    );
    assert_eq!(rpc_res["ok"], true);

    // 3. $file: ephemeral 0600 drop -> ZERO secret bytes in JSON, 0600 file on disk, shredded on seal!
    let drop_resp = client
        .vault_use(&VaultUseRequest {
            cred_id: "cloudflare_dns".to_string(),
            action: VaultUseAction::EphemeralFileDrop(EphemeralDropRequest {
                target_dir: drop_dir.display().to_string(),
                ttl_secs: 60,
            }),
        })
        .expect("ephemeral drop");
    let drop_json = serde_json::to_string(&drop_resp).expect("serialize drop");
    assert!(!drop_json.contains(secret_str));
    let drop_path = match drop_resp.result {
        BrokerResponse::EphemeralFile(d) => {
            assert!(d.file_ref.starts_with("$file:"));
            assert_eq!(d.mode_octal, "0600");
            let p = PathBuf::from(&d.path);
            let m = fs::metadata(&p).expect("stat drop").mode() & 0o777;
            assert_eq!(m, 0o600);
            assert_eq!(fs::read_to_string(&p).expect("read drop"), secret_str);
            p
        }
        other => panic!("unexpected drop result: {other:?}"),
    };

    // 4. Remote owner seal shreds ephemeral drop & seals RAM key, keeping augvault.dbf intact!
    // Also verify shred_device_key refuses to target augvault.dbf itself!
    assert!(matches!(
        client.shred_device_key(owner_token, &db_path, "mobile-approver"),
        Err(VaultError::PermissionDenied(_))
    ));
    client
        .remote_seal(owner_token, "mobile-approver")
        .expect("remote seal");
    assert!(
        !drop_path.exists(),
        "ephemeral drop must be shredded on seal"
    );
    assert!(db_path.is_file(), "augvault.dbf must remain intact on disk");

    // 5. Simulate peer UID mismatch on daemon state -> fails closed (403) and seals!
    client
        .unlock("ipc-passphrase")
        .expect("re-unlock after remote seal");
    {
        let mut guard = state.lock().unwrap();
        let fake_uid = my_uid.wrapping_add(1);
        let resp = guard.handle_request(
            &augvault::ipc::IpcRequest {
                id: "uid-test".to_string(),
                method: "ping".to_string(),
                params: json!({}),
            },
            fake_uid,
            now_unix_ms(),
        );
        assert!(!resp.ok);
        assert_eq!(resp.error.as_ref().unwrap().status, 403);
        assert!(
            !guard.deadman.is_unlocked(),
            "UID mismatch must seal vault immediately"
        );
        assert!(matches!(
            guard.deadman.state(),
            LockState::Sealed {
                reason: LockReason::PeerUidMismatch { .. },
                ..
            }
        ));
    }

    stop.store(true, Ordering::SeqCst);
    handle.join().expect("join server").expect("server exit ok");
    assert!(
        db_path.is_file(),
        "augvault.dbf must remain intact after daemon exit"
    );
}

#[test]
fn augvaultd_binary_init_and_check_only_and_platform_adapters_fail_closed() {
    use augvault::biometric::{LinuxPolkitFido2Adapter, MacOsTouchIdAdapter, WindowsHelloAdapter};
    use std::process::Command;

    let dir = TempVaultDir::new("bin");
    let db_path = dir.path().join("augvault.dbf");
    let sock_path = dir.path().join("augvault.sock");
    let bin_path = env!("CARGO_BIN_EXE_augvaultd");

    let out = Command::new(bin_path)
        .arg("--db")
        .arg(&db_path)
        .arg("--socket")
        .arg(&sock_path)
        .arg("--init-passphrase-env")
        .arg("AUGVAULT_TEST_PASS")
        .arg("--check-only")
        .env("AUGVAULT_TEST_PASS", "binary-test-passphrase-01")
        .output()
        .expect("run augvaultd --check-only");
    assert!(
        out.status.success(),
        "augvaultd --check-only failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"ok\":true"));
    assert!(
        !stdout.contains("binary-test-passphrase-01"),
        "passphrase must never be printed"
    );
    let mode = fs::metadata(&db_path).expect("stat").mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Platform adapters fail closed deterministically on Linux.
    let challenge = BiometricChallenge::new(
        "c1",
        "Test",
        "api.example.com",
        "GET /",
        current_effective_uid(),
        now_unix_ms(),
        10_000,
    )
    .expect("challenge");

    let mac = MacOsTouchIdAdapter::new("/usr/bin/security");
    assert!(mac.verify(&challenge).is_err());

    let win = WindowsHelloAdapter;
    assert!(win.verify(&challenge).is_err());

    let sym_helper = dir.path().join("fake-pkcheck");
    symlink("/bin/true", &sym_helper).expect("symlink helper");
    let lin = LinuxPolkitFido2Adapter::new(&sym_helper);
    assert!(matches!(
        lin.verify(&challenge),
        Err(VaultError::SymlinkRefused(_))
    ));
}
