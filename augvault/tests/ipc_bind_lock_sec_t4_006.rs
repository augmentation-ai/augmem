//! Regression tests for SEC-T4-006: VaultIpcServer::bind() flock sidecar,
//! stale-socket check (is_socket + ConnectionRefused), and race-free 0600 bind.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use augvault::biometric::{BiometricGate, MockBiometricMode, SignedMockBiometricVerifier};
use augvault::broker::{HttpTransport, OutboundHttpCall, RawHttpReply, VaultBroker};
use augvault::db::{Argon2Cost, VaultDb};
use augvault::deadman::{DeadManConfig, DeadManLock};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer};
use augvault::ipc_client::VaultIpcClient;
use augvault::{now_unix_ms, VaultError};

struct TempDir0700 {
    path: PathBuf,
}

impl TempDir0700 {
    fn new() -> Self {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).expect("getrandom");
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        // Reserve room for a separator and padding below a 90-byte parent.
        let mut root = std::env::temp_dir();
        let name = format!("av-{hex}");
        if root.join(&name).as_os_str().len() > 88 {
            root = PathBuf::from("/tmp");
        }
        let path = root.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("private fixture");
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

struct NoopTransport;

impl HttpTransport for NoopTransport {
    fn execute(&self, _call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        Ok(RawHttpReply {
            status: 200,
            headers: BTreeMap::new(),
            body: "ok".to_string(),
        })
    }
}

fn make_state(dir: &Path) -> Arc<Mutex<VaultDaemonState>> {
    let db_path = dir.join("augvault.dbf");
    if !db_path.exists() {
        let (_db, _key) =
            VaultDb::create(&db_path, b"pass-t4006", Argon2Cost::fast_for_tests()).expect("db");
    }
    Arc::new(Mutex::new(VaultDaemonState::new(
        db_path,
        DeadManLock::new(DeadManConfig::default(), now_unix_ms()),
        BiometricGate::new(
            Box::new(SignedMockBiometricVerifier::new(
                [0x11u8; 32],
                MockBiometricMode::Approve,
            )),
            10_000,
        ),
        VaultBroker::new(Box::new(NoopTransport)),
        current_effective_uid(),
    )))
}

#[test]
fn sec_t4_006_second_bind_blocked_by_exclusive_flock_leaves_first_alive() {
    let dir = TempDir0700::new();
    let sock = dir.path().join("v.sock");
    let state1 = make_state(dir.path());
    let state2 = make_state(dir.path());

    let srv1 = VaultIpcServer::bind(&sock, state1).expect("first bind");
    let stop1 = srv1.stop_handle();
    let t1 = std::thread::spawn(move || srv1.serve_until_stopped());

    let err = VaultIpcServer::bind(&sock, state2)
        .err()
        .expect("second bind must fail");
    assert!(
        err.to_string().to_lowercase().contains("lock"),
        "expected lock refusal error, got: {err}"
    );

    let lock_path = dir.path().join("v.sock.lock");
    let lock_meta = fs::symlink_metadata(&lock_path).expect("sidecar lock file must exist");
    assert_eq!(lock_meta.permissions().mode() & 0o777, 0o600);

    let client = VaultIpcClient::new(&sock);
    let pong = client
        .call_raw("ping", serde_json::json!({}))
        .expect("first server must remain alive after rejected second bind");
    assert_eq!(pong["pong"], serde_json::json!(true));

    stop1.store(true, Ordering::SeqCst);
    t1.join().expect("join").expect("clean exit");
}

#[test]
fn sec_t4_006_refuses_lock_symlink_non_regular_and_insecure_mode() {
    let dir = TempDir0700::new();

    // 1. Symlink sidecar .lock
    let sock1 = dir.path().join("s1.sock");
    let target = dir.path().join("real.lock");
    fs::write(&target, b"").expect("write target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod");
    symlink(&target, dir.path().join("s1.sock.lock")).expect("symlink lock");
    let err = VaultIpcServer::bind(&sock1, make_state(dir.path()))
        .err()
        .expect("symlink lock must fail");
    assert!(
        matches!(err, VaultError::SymlinkRefused(_)),
        "expected SymlinkRefused, got: {err:?}"
    );

    // 2. Directory at .lock path
    let sock2 = dir.path().join("s2.sock");
    fs::create_dir(dir.path().join("s2.sock.lock")).expect("mkdir lock");
    fs::set_permissions(
        dir.path().join("s2.sock.lock"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("chmod");
    assert!(
        VaultIpcServer::bind(&sock2, make_state(dir.path())).is_err(),
        "non-regular lock path must fail"
    );

    // 3. Insecure mode (0644) sidecar .lock
    let sock3 = dir.path().join("s3.sock");
    let bad_lock = dir.path().join("s3.sock.lock");
    fs::write(&bad_lock, b"").expect("write bad lock");
    fs::set_permissions(&bad_lock, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let err3 = VaultIpcServer::bind(&sock3, make_state(dir.path()))
        .err()
        .expect("0644 lock must fail");
    assert!(
        matches!(err3, VaultError::InsecurePermissions { .. }),
        "expected InsecurePermissions, got: {err3:?}"
    );
}

#[test]
fn sec_t4_006_refuses_to_unlink_regular_file_or_symlink_at_socket_path() {
    let dir = TempDir0700::new();

    // Regular file at socket path must not be removed.
    let sock_reg = dir.path().join("reg.sock");
    fs::write(&sock_reg, b"keep-me").expect("write regular");
    fs::set_permissions(&sock_reg, fs::Permissions::from_mode(0o600)).expect("chmod");
    let err = VaultIpcServer::bind(&sock_reg, make_state(dir.path()))
        .err()
        .expect("regular file at socket path must fail");
    assert!(
        err.to_string().contains("not a Unix domain socket"),
        "unexpected error: {err}"
    );
    assert_eq!(
        fs::read(&sock_reg).expect("regular file preserved"),
        b"keep-me"
    );

    // Symlink at socket path must not be followed or removed.
    let sock_sym = dir.path().join("sym.sock");
    let target = dir.path().join("sym-target");
    fs::write(&target, b"target-intact").expect("write target");
    symlink(&target, &sock_sym).expect("symlink");
    let err_sym = VaultIpcServer::bind(&sock_sym, make_state(dir.path()))
        .err()
        .expect("symlink socket must fail");
    assert!(matches!(err_sym, VaultError::SymlinkRefused(_)));
    assert_eq!(fs::read(&target).expect("target intact"), b"target-intact");
}

#[test]
fn sec_t4_006_refuses_to_unlink_live_socket_without_lock() {
    let dir = TempDir0700::new();
    let sock = dir.path().join("live.sock");
    let live_listener = UnixListener::bind(&sock).expect("raw listener");
    live_listener.set_nonblocking(true).expect("nonblocking");

    let err = VaultIpcServer::bind(&sock, make_state(dir.path()))
        .err()
        .expect("live socket must not be unlinked");
    assert!(
        err.to_string().to_lowercase().contains("active"),
        "expected active socket refusal, got: {err}"
    );

    // Confirm raw live listener is still reachable on the original socket path.
    assert!(UnixStream::connect(&sock).is_ok());
    drop(live_listener);
}

#[test]
fn sec_t4_006_replaces_stale_socket_and_binds_0600_clean_staging() {
    let dir = TempDir0700::new();
    let sock = dir.path().join("stale.sock");

    // Bind and drop without unlinking to produce a genuine stale socket (ConnectionRefused).
    {
        let _tmp = UnixListener::bind(&sock).expect("stale listener");
    }
    let connect_err = UnixStream::connect(&sock).expect_err("stale socket must refuse");
    assert_eq!(connect_err.kind(), std::io::ErrorKind::ConnectionRefused);

    let srv = VaultIpcServer::bind(&sock, make_state(dir.path())).expect("rebind stale ok");
    let sock_meta = fs::symlink_metadata(&sock).expect("stat bound socket");
    assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);

    // Ensure no temporary .av.* staging dir was left behind.
    for entry in fs::read_dir(dir.path()).expect("read_dir") {
        let name = entry.expect("entry").file_name();
        assert!(
            !name.as_bytes().starts_with(b".av."),
            "leftover staging dir found: {name:?}"
        );
    }

    let stop = srv.stop_handle();
    let t = std::thread::spawn(move || srv.serve_until_stopped());
    let pong = VaultIpcClient::new(&sock)
        .call_raw("ping", serde_json::json!({}))
        .expect("ping ok");
    assert_eq!(pong["pong"], serde_json::json!(true));
    stop.store(true, Ordering::SeqCst);
    t.join().expect("join").expect("exit ok");
}

#[test]
fn sec_t4_006_binds_97_byte_endpoint_via_short_fd_staging_without_stale_removal() {
    check_endpoint_of_len(97, "v.sock");
}

#[test]
fn sec_t4_006_binds_97_byte_endpoint_with_one_byte_name() {
    check_endpoint_of_len(97, "v");
}

#[test]
fn sec_t4_006_binds_102_and_103_byte_endpoints_with_one_byte_and_sock_names() {
    for len in [102usize, 103] {
        for name in ["v", "v.sock"] {
            check_endpoint_of_len(len, name);
        }
    }
}

fn check_endpoint_of_len(endpoint_len: usize, name: &str) {
    let base = TempDir0700::new();
    let parent_len = endpoint_len - 1 - name.len();
    let fill = parent_len - base.path().as_os_str().len() - 1;
    let parent = base.path().join("x".repeat(fill));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&parent)
        .expect("private parent");
    assert_eq!(parent.as_os_str().len(), parent_len);
    let sock = parent.join(name);
    assert_eq!(sock.as_os_str().len(), endpoint_len);

    // The full staging name would exceed the portable 103-byte limit.
    drop(UnixListener::bind(&sock).expect("OS bind accepts valid endpoint"));
    fs::remove_file(&sock).expect("remove probe");

    let srv = VaultIpcServer::bind(&sock, make_state(base.path()))
        .expect("VaultIpcServer::bind accepts valid endpoint");
    let sock_meta = fs::symlink_metadata(&sock).expect("stat bound socket");
    assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);
    let lock = parent.join(format!("{name}.lock"));
    for entry in fs::read_dir(&parent).expect("read parent") {
        let path = entry.expect("entry").path();
        assert!(
            path == sock || path == lock,
            "leftover staging entry: {path:?}"
        );
    }
    for entry in fs::read_dir(base.path()).expect("read base") {
        let fname = entry.expect("entry").file_name();
        assert!(
            !fname.as_bytes().starts_with(b".av."),
            "leftover staging dir in base: {fname:?}"
        );
    }

    let stop = srv.stop_handle();
    let t = std::thread::spawn(move || srv.serve_until_stopped());
    let pong = VaultIpcClient::new(&sock)
        .call_raw("ping", serde_json::json!({}))
        .expect("ping over endpoint");
    assert_eq!(pong["pong"], serde_json::json!(true));
    stop.store(true, Ordering::SeqCst);
    t.join().expect("join").expect("exit ok");
}
