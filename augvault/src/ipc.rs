//! UID-verified `0600` Unix Domain Socket server (`augvaultd` IPC layer).
//!
//! Security invariants:
//! - Socket sits inside a verified `0700` non-symlink directory, refuses symlink at socket path,
//!   and is chmodded `0600` immediately upon bind.
//! - Every accepted connection verifies peer UID via OS kernel credentials (`SO_PEERCRED` on
//!   Linux, `getpeereid` on macOS/BSD; fail-closed on mismatch or unsupported OS).
//! - Any UID mismatch immediately triggers `DeadManLock::record_uid_mismatch`, wiping `K_vault`
//!   in RAM and transitioning to `Sealed` while leaving `augvault.dbf` intact on disk.
//! - Frame size is capped at `256 KiB` to prevent memory exhaustion.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::biometric::{BiometricGate, CredentialPolicy};
use crate::broker::{VaultBroker, VaultUseRequest};
#[cfg(unix)]
use crate::db::{ensure_parent_dir_0700, refuse_if_symlink, verify_parent_dir_0700};
use crate::db::{CredentialKind, PutCredentialInput, SecretPayload, VaultDb};
use crate::deadman::{DeadManLock, LockReason, LockState};
#[cfg(unix)]
use crate::now_unix_ms;
use crate::VaultError;

pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_CONCURRENT_IPC_CONNS: usize = 16;

/// Verify the peer UID on a connected Unix domain socket using kernel credentials.
/// Fails closed on any OS error or UID mismatch.
#[cfg(unix)]
pub fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<u32, VaultError> {
    let actual_uid = query_peer_uid(stream)?;
    if actual_uid != expected_uid {
        return Err(VaultError::PermissionDenied(format!(
            "peer UID mismatch: expected {expected_uid}, got {actual_uid}"
        )));
    }
    Ok(actual_uid)
}

#[cfg(target_os = "linux")]
pub fn query_peer_uid(stream: &UnixStream) -> Result<u32, VaultError> {
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `fd` is a live UnixStream socket descriptor; `cred` and `len` are properly sized.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(VaultError::PermissionDenied(
            "SO_PEERCRED lookup failed".to_string(),
        ));
    }
    Ok(cred.uid)
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub fn query_peer_uid(stream: &UnixStream) -> Result<u32, VaultError> {
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `fd` is a valid UnixStream descriptor; `euid` and `egid` are valid pointers.
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    if rc != 0 {
        return Err(VaultError::PermissionDenied(
            "getpeereid lookup failed".to_string(),
        ));
    }
    Ok(euid as u32)
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
pub fn query_peer_uid(_stream: &UnixStream) -> Result<u32, VaultError> {
    Err(VaultError::UnsupportedPlatform(
        "peer credential verification unsupported on this OS".to_string(),
    ))
}

/// Current process effective UID (`0` on non-Unix platforms).
pub fn current_effective_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        unsafe { libc::geteuid() as u32 }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Wire request frame for `augvaultd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Wire response frame from `augvaultd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcErrorBody>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcErrorBody {
    pub status: u16,
    pub code: String,
    pub message: String,
}

/// Status snapshot returned by `status` (strictly non-secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusPayload {
    pub state: LockState,
    pub mlocked: bool,
    pub vault_dbf_exists: bool,
    pub record_count: usize,
    pub seal_count: u64,
    pub biometric_adapter: String,
}

/// Shared state protected inside `augvaultd`.
pub struct VaultDaemonState {
    pub db_path: PathBuf,
    pub db: Option<VaultDb>,
    pub deadman: DeadManLock,
    pub biometric: BiometricGate,
    pub broker: VaultBroker,
    pub expected_uid: u32,
}

impl VaultDaemonState {
    pub fn new(
        db_path: PathBuf,
        deadman: DeadManLock,
        biometric: BiometricGate,
        broker: VaultBroker,
        expected_uid: u32,
    ) -> Self {
        let db = VaultDb::open_readonly_envelope(&db_path).ok();
        Self {
            db_path,
            db,
            deadman,
            biometric,
            broker,
            expected_uid,
        }
    }

    /// Dispatch a single authenticated IPC request with verified `caller_uid`.
    pub fn handle_request(
        &mut self,
        req: &IpcRequest,
        caller_uid: u32,
        now_ms: u64,
    ) -> IpcResponse {
        if caller_uid != self.expected_uid {
            self.deadman
                .record_uid_mismatch(self.expected_uid, caller_uid, now_ms);
            self.biometric.invalidate_all();
            self.broker.shred_all_drops();
            return err_response(
                &req.id,
                VaultError::PermissionDenied(format!(
                    "peer UID mismatch: expected {}, got {caller_uid}",
                    self.expected_uid
                )),
            );
        }

        match self.dispatch_inner(req, caller_uid, now_ms) {
            Ok(val) => IpcResponse {
                id: req.id.clone(),
                ok: true,
                result: Some(val),
                error: None,
            },
            Err(err) => err_response(&req.id, err),
        }
    }

    fn dispatch_inner(
        &mut self,
        req: &IpcRequest,
        caller_uid: u32,
        now_ms: u64,
    ) -> Result<Value, VaultError> {
        match req.method.as_str() {
            "ping" => Ok(json!({ "pong": true, "uid": caller_uid })),
            "status" => {
                // Trigger passive timeout check without failing status read.
                if self.deadman.is_unlocked() && self.deadman.check_health(now_ms).is_err() {
                    self.biometric.invalidate_all();
                    self.broker.shred_all_drops();
                }
                let record_count = self.db.as_ref().map_or(0, VaultDb::record_count);
                let payload = VaultStatusPayload {
                    state: self.deadman.state().clone(),
                    mlocked: self.deadman.is_mlocked(),
                    vault_dbf_exists: self.db_path.is_file(),
                    record_count,
                    seal_count: self.deadman.seal_count(),
                    biometric_adapter: self.biometric.adapter_name().to_string(),
                };
                serde_json::to_value(payload)
                    .map_err(|e| VaultError::IpcProtocol(format!("encode status: {e}")))
            }
            "heartbeat" => {
                if let Err(err) = self.deadman.heartbeat(now_ms) {
                    self.biometric.invalidate_all();
                    self.broker.shred_all_drops();
                    return Err(err);
                }
                Ok(json!({ "alive": true, "now_ms": now_ms }))
            }
            "list_metadata" => {
                let db = self.ensure_db_loaded()?;
                let items = db.list_metadata();
                serde_json::to_value(json!({ "credentials": items }))
                    .map_err(|e| VaultError::IpcProtocol(format!("encode metadata: {e}")))
            }
            "unlock" => {
                self.deadman.check_unlock_backoff(now_ms)?;
                let pass = req
                    .params
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .ok_or_else(|| VaultError::InvalidInput("missing passphrase".to_string()))?;
                let pass_buf = Zeroizing::new(pass.as_bytes().to_vec());
                let db = VaultDb::open_readonly_envelope(&self.db_path)?;
                let key = match db.verify_passphrase(&pass_buf) {
                    Ok(k) => k,
                    Err(err) => {
                        self.deadman.record_unlock_failure(now_ms);
                        return Err(err);
                    }
                };
                self.deadman.unlock(*key, now_ms);
                self.db = Some(db);
                Ok(json!({
                    "unlocked": true,
                    "mlocked": self.deadman.is_mlocked(),
                    "record_count": self.db.as_ref().map_or(0, VaultDb::record_count),
                }))
            }
            "seal" => {
                self.deadman.seal(LockReason::ManualSeal, now_ms);
                self.biometric.invalidate_all();
                self.broker.shred_all_drops();
                Ok(json!({ "sealed": true, "vault_dbf_intact": self.db_path.is_file() }))
            }
            "remote_seal" => {
                let token = Zeroizing::new(
                    req.params
                        .get("owner_token")
                        .and_then(Value::as_str)
                        .ok_or_else(|| VaultError::InvalidInput("missing owner_token".to_string()))?
                        .to_string(),
                );
                let actor = req
                    .params
                    .get("actor")
                    .and_then(Value::as_str)
                    .unwrap_or("mobile-approver");
                self.deadman.remote_seal(token.as_str(), actor, now_ms)?;
                self.biometric.invalidate_all();
                self.broker.shred_all_drops();
                Ok(json!({
                    "sealed": true,
                    "reason": "remote_owner_seal",
                    "vault_dbf_intact": self.db_path.is_file(),
                }))
            }
            "shred_device_key" => {
                let token = Zeroizing::new(
                    req.params
                        .get("owner_token")
                        .and_then(Value::as_str)
                        .ok_or_else(|| VaultError::InvalidInput("missing owner_token".to_string()))?
                        .to_string(),
                );
                let path_str = req
                    .params
                    .get("device_key_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        VaultError::InvalidInput("missing device_key_path".to_string())
                    })?;
                let actor = req
                    .params
                    .get("actor")
                    .and_then(Value::as_str)
                    .unwrap_or("mobile-approver");
                let dev_path = PathBuf::from(path_str);
                // Hard safety rail: NEVER allow device_key_path to point at augvault.dbf!
                if dev_path == self.db_path {
                    return Err(VaultError::PermissionDenied(
                        "refusing to shred augvault.dbf; Dead-Man's Lock is non-destructive"
                            .to_string(),
                    ));
                }
                self.deadman
                    .shred_device_key(token.as_str(), &dev_path, actor, now_ms)?;
                self.biometric.invalidate_all();
                self.broker.shred_all_drops();
                Ok(json!({
                    "sealed": true,
                    "device_key_shredded": true,
                    "vault_dbf_intact": self.db_path.is_file(),
                }))
            }
            "put_credential" => {
                #[derive(Deserialize)]
                struct PutParams {
                    cred_id: String,
                    label: String,
                    kind: CredentialKind,
                    allowed_domains: Vec<String>,
                    policy: CredentialPolicy,
                    secret: String,
                }
                let p: PutParams = serde_json::from_value(req.params.clone()).map_err(|e| {
                    VaultError::InvalidInput(format!("invalid put_credential: {e}"))
                })?;
                let input = PutCredentialInput {
                    cred_id: p.cred_id,
                    label: p.label,
                    kind: p.kind,
                    allowed_domains: p.allowed_domains,
                    policy: p.policy,
                    secret: SecretPayload::new(p.secret),
                };
                if self.db.is_none() {
                    self.db = Some(VaultDb::open_readonly_envelope(&self.db_path)?);
                }
                let db = self
                    .db
                    .as_mut()
                    .ok_or_else(|| VaultError::Io("vault db not loaded".to_string()))?;
                let meta = self
                    .deadman
                    .with_key(now_ms, |key| db.put_credential(key, input))?;
                serde_json::to_value(json!({ "saved": true, "metadata": meta }))
                    .map_err(|e| VaultError::IpcProtocol(format!("encode put_credential: {e}")))
            }
            "vault_use" => {
                let use_req: VaultUseRequest = serde_json::from_value(req.params.clone())
                    .map_err(|e| VaultError::InvalidInput(format!("invalid vault_use: {e}")))?;
                if self.db.is_none() {
                    self.db = Some(VaultDb::open_readonly_envelope(&self.db_path)?);
                }
                let db = self
                    .db
                    .as_ref()
                    .ok_or_else(|| VaultError::Io("vault db not loaded".to_string()))?;
                let resp = self.broker.execute(
                    db,
                    &mut self.deadman,
                    &mut self.biometric,
                    &use_req,
                    caller_uid,
                    now_ms,
                )?;
                serde_json::to_value(resp)
                    .map_err(|e| VaultError::IpcProtocol(format!("encode vault_use: {e}")))
            }
            other => Err(VaultError::InvalidInput(format!(
                "unknown IPC method: {other}"
            ))),
        }
    }

    fn ensure_db_loaded(&mut self) -> Result<&VaultDb, VaultError> {
        if self.db.is_none() {
            self.db = Some(VaultDb::open_readonly_envelope(&self.db_path)?);
        }
        self.db
            .as_ref()
            .ok_or_else(|| VaultError::Io("vault db not loaded".to_string()))
    }
}

fn err_response(id: &str, err: VaultError) -> IpcResponse {
    IpcResponse {
        id: id.to_string(),
        ok: false,
        result: None,
        error: Some(IpcErrorBody {
            status: err.status_code(),
            code: err.code_str().to_string(),
            message: err.to_string(),
        }),
    }
}

/// Live `0600` Unix Domain Socket server for `augvaultd`.
#[cfg(unix)]
pub struct VaultIpcServer {
    socket_path: PathBuf,
    listener: UnixListener,
    state: Arc<Mutex<VaultDaemonState>>,
    stop_flag: Arc<AtomicBool>,
}

#[cfg(unix)]
impl VaultIpcServer {
    /// Bind a `0600` Unix socket inside a verified `0700` non-symlink parent directory.
    pub fn bind(
        socket_path: impl AsRef<Path>,
        state: Arc<Mutex<VaultDaemonState>>,
    ) -> Result<Self, VaultError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        ensure_parent_dir_0700(&socket_path)?;
        verify_parent_dir_0700(&socket_path)?;
        refuse_if_symlink(&socket_path)?;

        if socket_path.exists() {
            fs::remove_file(&socket_path)
                .map_err(|e| VaultError::Io(format!("remove stale socket: {e}")))?;
        }

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| VaultError::Io(format!("bind unix socket: {e}")))?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| VaultError::Io(format!("chmod 0600 socket: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| VaultError::Io(format!("set_nonblocking: {e}")))?;

        Ok(Self {
            socket_path,
            listener,
            state,
            stop_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    /// Run accept loop until `stop_flag` is set. Dispatches each accepted connection onto a
    /// bounded worker thread and runs Argon2id `unlock` KDF off-mutex so slow clients or KDF
    /// work never block `ping` / `status` (DeepSeek 4 V7). On exit, seals RAM key and unlinks
    /// socket (NEVER deleting `augvault.dbf`).
    pub fn serve_until_stopped(&self) -> Result<(), VaultError> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        while !self.stop_flag.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((mut stream, _addr)) => {
                    let prev = active_conns.fetch_add(1, Ordering::SeqCst);
                    if prev >= MAX_CONCURRENT_IPC_CONNS {
                        active_conns.fetch_sub(1, Ordering::SeqCst);
                        let resp = err_response(
                            "0",
                            VaultError::IpcProtocol(
                                "daemon busy: too many concurrent IPC clients".to_string(),
                            ),
                        );
                        let _ = write_json_line(&mut stream, &resp);
                        continue;
                    }
                    let state = Arc::clone(&self.state);
                    let active = Arc::clone(&active_conns);
                    let spawn_res = std::thread::Builder::new()
                        .name("augvault-ipc-worker".to_string())
                        .spawn(move || {
                            let _ = handle_connection_shared(&state, stream);
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    if spawn_res.is_err() {
                        active_conns.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(VaultError::Io(format!("accept unix socket: {e}")));
                }
            }
        }
        for _ in 0..20 {
            if active_conns.load(Ordering::SeqCst) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.deadman.seal(LockReason::ManualSeal, now_unix_ms());
            guard.biometric.invalidate_all();
            guard.broker.shred_all_drops();
        }
        let _ = fs::remove_file(&self.socket_path);
        Ok(())
    }
}

#[cfg(unix)]
fn handle_unlock_off_mutex(
    state: &Arc<Mutex<VaultDaemonState>>,
    req: &IpcRequest,
    actual_uid: u32,
) -> IpcResponse {
    let now_ms = now_unix_ms();
    let pass_buf = match req.params.get("passphrase").and_then(Value::as_str) {
        Some(p) => Zeroizing::new(p.as_bytes().to_vec()),
        None => {
            return err_response(
                &req.id,
                VaultError::InvalidInput("missing passphrase".to_string()),
            );
        }
    };
    let db_path = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let expected_uid = guard.expected_uid;
        if actual_uid != expected_uid {
            guard
                .deadman
                .record_uid_mismatch(expected_uid, actual_uid, now_ms);
            guard.biometric.invalidate_all();
            guard.broker.shred_all_drops();
            return err_response(
                &req.id,
                VaultError::PermissionDenied(format!(
                    "peer UID mismatch: expected {expected_uid}, got {actual_uid}"
                )),
            );
        }
        if let Err(err) = guard.deadman.check_unlock_backoff(now_ms) {
            return err_response(&req.id, err);
        }
        guard.db_path.clone()
    };

    let kdf_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let db = VaultDb::open_readonly_envelope(&db_path)?;
        let key = db.verify_passphrase(&pass_buf)?;
        Ok::<(VaultDb, Zeroizing<[u8; 32]>), VaultError>((db, key))
    }));

    match kdf_result {
        Ok(Ok((db, key))) => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            let finish_ms = now_unix_ms();
            guard.deadman.unlock(*key, finish_ms);
            guard.db = Some(db);
            IpcResponse {
                id: req.id.clone(),
                ok: true,
                result: Some(json!({
                    "unlocked": true,
                    "mlocked": guard.deadman.is_mlocked(),
                    "record_count": guard.db.as_ref().map_or(0, VaultDb::record_count),
                })),
                error: None,
            }
        }
        Ok(Err(err)) => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.deadman.record_unlock_failure(now_unix_ms());
            err_response(&req.id, err)
        }
        Err(_) => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.deadman.record_unlock_failure(now_unix_ms());
            err_response(
                &req.id,
                VaultError::IpcProtocol("daemon unlock worker panicked (recovered)".to_string()),
            )
        }
    }
}

#[cfg(unix)]
fn handle_connection_shared(
    state: &Arc<Mutex<VaultDaemonState>>,
    mut stream: UnixStream,
) -> Result<(), VaultError> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let actual_uid = query_peer_uid(&stream)?;
    let expected_uid = state.lock().unwrap_or_else(|e| e.into_inner()).expected_uid;

    if actual_uid != expected_uid {
        {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .deadman
                .record_uid_mismatch(expected_uid, actual_uid, now_unix_ms());
            guard.biometric.invalidate_all();
            guard.broker.shred_all_drops();
        }
        let resp = err_response(
            "0",
            VaultError::PermissionDenied(format!(
                "peer UID mismatch: expected {expected_uid}, got {actual_uid}"
            )),
        );
        let _ = write_json_line(&mut stream, &resp);
        return Ok(());
    }

    let reader_stream = stream
        .try_clone()
        .map_err(|e| VaultError::Io(format!("clone socket stream: {e}")))?;
    let reader = BufReader::new(reader_stream);
    let mut limited = reader.take((MAX_IPC_FRAME_BYTES + 1) as u64);
    let mut line = String::new();
    let n = limited
        .read_line(&mut line)
        .map_err(|e| VaultError::Io(format!("read ipc line: {e}")))?;
    if n == 0 {
        return Ok(());
    }
    if line.len() > MAX_IPC_FRAME_BYTES {
        let resp = err_response(
            "0",
            VaultError::IpcProtocol("IPC frame exceeds 256 KiB limit".to_string()),
        );
        return write_json_line(&mut stream, &resp);
    }

    let req: IpcRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let resp = err_response(
                "0",
                VaultError::IpcProtocol(format!("malformed IPC JSON: {e}")),
            );
            return write_json_line(&mut stream, &resp);
        }
    };

    let resp = if req.method == "unlock" {
        handle_unlock_off_mutex(state, &req, actual_uid)
    } else {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            guard.handle_request(&req, actual_uid, now_unix_ms())
        })) {
            Ok(r) => r,
            Err(_) => err_response(
                &req.id,
                VaultError::IpcProtocol("daemon request panicked (recovered)".to_string()),
            ),
        }
    };
    write_json_line(&mut stream, &resp)
}

#[cfg(unix)]
fn write_json_line(stream: &mut UnixStream, resp: &IpcResponse) -> Result<(), VaultError> {
    let mut encoded = serde_json::to_vec(resp)
        .map_err(|e| VaultError::IpcProtocol(format!("serialize IPC response: {e}")))?;
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .and_then(|()| stream.flush())
        .map_err(|e| VaultError::Io(format!("write IPC response: {e}")))
}

#[cfg(not(unix))]
pub struct VaultIpcServer {
    socket_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
}

#[cfg(not(unix))]
impl VaultIpcServer {
    pub fn bind(
        _socket_path: impl AsRef<Path>,
        _state: Arc<Mutex<VaultDaemonState>>,
    ) -> Result<Self, VaultError> {
        Err(VaultError::UnsupportedPlatform(
            "augvaultd Unix-socket IPC is unsupported on this OS".to_string(),
        ))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    pub fn serve_until_stopped(&self) -> Result<(), VaultError> {
        Err(VaultError::UnsupportedPlatform(
            "augvaultd Unix-socket IPC is unsupported on this OS".to_string(),
        ))
    }
}
