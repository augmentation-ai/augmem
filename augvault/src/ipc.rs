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
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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
use crate::db::{
    ensure_parent_dir_0700, hex_encode, refuse_if_symlink, verify_dir_0700, verify_parent_dir_0700,
};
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
    _lock_file: fs::File,
    listener: UnixListener,
    state: Arc<Mutex<VaultDaemonState>>,
    stop_flag: Arc<AtomicBool>,
}

#[cfg(unix)]
struct StagingDirGuard {
    dir: PathBuf,
    staged_sock: Option<PathBuf>,
}

#[cfg(unix)]
impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(ref sock) = self.staged_sock {
            let _ = fs::remove_file(sock);
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

#[cfg(unix)]
fn acquire_socket_lock(socket_path: &Path) -> Result<fs::File, VaultError> {
    let mut lock_os = socket_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    refuse_if_symlink(&lock_path)?;

    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let lock_file = opts.open(&lock_path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            return VaultError::SymlinkRefused(lock_path.display().to_string());
        }
        VaultError::Io(format!("open socket lock {}: {e}", lock_path.display()))
    })?;

    let meta = lock_file
        .metadata()
        .map_err(|e| VaultError::Io(format!("fstat socket lock {}: {e}", lock_path.display())))?;
    if !meta.file_type().is_file() {
        return Err(VaultError::InvalidInput(format!(
            "socket lock path is not a regular file: {}",
            lock_path.display()
        )));
    }
    let expected_uid = current_effective_uid();
    if meta.uid() != expected_uid {
        return Err(VaultError::PermissionDenied(format!(
            "socket lock owner UID mismatch on {}: expected {expected_uid}, got {}",
            lock_path.display(),
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(VaultError::InsecurePermissions {
            path: lock_path.display().to_string(),
            mode,
        });
    }

    // SAFETY: `lock_file` is an open regular file descriptor; LOCK_EX | LOCK_NB is non-blocking.
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(VaultError::PermissionDenied(format!(
            "socket lock already held or unavailable ({}): {err}",
            lock_path.display()
        )));
    }
    lock_file
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| VaultError::Io(format!("chmod 0600 socket lock: {e}")))?;
    Ok(lock_file)
}

#[cfg(unix)]
fn remove_stale_socket_if_present(socket_path: &Path) -> Result<(), VaultError> {
    let meta = match fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(VaultError::Io(format!(
                "stat existing socket {}: {e}",
                socket_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(VaultError::SymlinkRefused(
            socket_path.display().to_string(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(VaultError::PermissionDenied(format!(
            "existing path is not a Unix domain socket: {}",
            socket_path.display()
        )));
    }
    match UnixStream::connect(socket_path) {
        Ok(_stream) => Err(VaultError::PermissionDenied(format!(
            "existing unix socket is already active: {}",
            socket_path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(socket_path)
            .map_err(|rm_err| VaultError::Io(format!("remove stale socket: {rm_err}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VaultError::PermissionDenied(format!(
            "refusing to unlink socket with indeterminate state ({}): {e}",
            socket_path.display()
        ))),
    }
}

#[cfg(unix)]
fn staging_uses_proc_fd() -> bool {
    #[cfg(target_os = "linux")]
    {
        fs::symlink_metadata("/proc/self/fd").is_ok_and(|m| m.file_type().is_dir())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(unix)]
fn staging_candidates(
    socket_path: &Path,
    use_proc_fd: bool,
    max_endpoint_len: usize,
) -> Result<Vec<(PathBuf, usize)>, VaultError> {
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| VaultError::InvalidInput("socket path has no parent dir".to_string()))?;
    if socket_path.as_os_str().len() > max_endpoint_len {
        return Err(VaultError::InvalidInput(format!(
            "socket path too long for sun_path ({} > {max_endpoint_len}): {}",
            socket_path.as_os_str().len(),
            socket_path.display()
        )));
    }
    // A proc fd bind does not include the parent or staging name in sun_path.
    // Otherwise reserve both separators and the one-byte socket name, falling back
    // to shorter same-filesystem directories when the leaf parent is too tight.
    if use_proc_fd {
        return Ok(vec![(parent.to_path_buf(), 12)]);
    }

    let mut out = Vec::new();
    let parent_budget = max_endpoint_len
        .saturating_sub(parent.as_os_str().len() + 3)
        .min(12);
    if parent_budget > 0 {
        out.push((parent.to_path_buf(), parent_budget));
    }

    let parent_dev = fs::symlink_metadata(parent)
        .map_err(|e| VaultError::Io(format!("stat socket parent {}: {e}", parent.display())))?
        .dev();

    let mut cur: &Path = parent;
    while let Some(anc_raw) = cur.parent() {
        let anc = if anc_raw.as_os_str().is_empty() {
            Path::new(".")
        } else {
            anc_raw
        };
        if let Ok(meta) = fs::metadata(anc) {
            if meta.file_type().is_dir() && meta.dev() == parent_dev {
                let budget = max_endpoint_len
                    .saturating_sub(anc.as_os_str().len() + 3)
                    .min(12);
                if budget > 0 && !out.iter().any(|(p, _)| p == anc) {
                    out.push((anc.to_path_buf(), budget));
                }
            }
        }
        if anc_raw.as_os_str().is_empty() || anc_raw == Path::new("/") {
            break;
        }
        cur = anc_raw;
    }

    let sys_tmp = std::env::temp_dir();
    if let Ok(meta) = fs::metadata(&sys_tmp) {
        if meta.file_type().is_dir() && meta.dev() == parent_dev {
            let budget = max_endpoint_len
                .saturating_sub(sys_tmp.as_os_str().len() + 3)
                .min(12);
            if budget > 0 && !out.iter().any(|(p, _)| p == &sys_tmp) {
                out.push((sys_tmp, budget));
            }
        }
    }

    if out.is_empty() {
        return Err(VaultError::InvalidInput(
            "no room for a private socket staging directory".to_string(),
        ));
    }
    Ok(out)
}

#[cfg(unix)]
fn create_staging_dir_in(
    dir_parent: &Path,
    budget: usize,
    avoid: Option<&Path>,
) -> Result<PathBuf, VaultError> {
    // Keep the random end of the name on tight paths. Never reuse an existing
    // entry, even if a shorter name collides with an unrelated sibling.
    for _ in 0..16 {
        let mut rand_suffix = [0u8; 4];
        getrandom::fill(&mut rand_suffix)
            .map_err(|e| VaultError::CryptoFailure(format!("getrandom staging suffix: {e}")))?;
        let name = format!(".av.{}", hex_encode(&rand_suffix));
        let dir = dir_parent.join(&name[name.len().saturating_sub(budget)..]);
        if avoid.is_some_and(|p| dir == p) {
            continue;
        }
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(VaultError::Io(format!("create 0700 staging dir: {e}"))),
        }
    }
    Err(VaultError::Io("no free socket staging name".to_string()))
}

#[cfg(unix)]
fn bind_socket_0600_staged(
    socket_path: &Path,
    use_proc_fd: bool,
    candidates: &[(PathBuf, usize)],
) -> Result<UnixListener, VaultError> {
    let socket_parent = socket_path.parent();
    let mut last_err: Option<VaultError> = None;

    for (idx, (dir_parent, budget)) in candidates.iter().enumerate() {
        let has_more = idx + 1 < candidates.len();
        let avoid = if socket_parent.is_some_and(|p| p == dir_parent) {
            Some(socket_path)
        } else {
            None
        };
        let stage_dir = match create_staging_dir_in(dir_parent, *budget, avoid) {
            Ok(d) => d,
            Err(e) if has_more => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        let staged_sock = stage_dir.join("s");
        let mut guard = StagingDirGuard {
            dir: stage_dir.clone(),
            staged_sock: Some(staged_sock.clone()),
        };
        verify_dir_0700(&stage_dir)?;

        let stage_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&stage_dir)
            .map_err(|e| VaultError::Io(format!("open 0700 staging dir fd: {e}")))?;
        let dir_meta = stage_fd
            .metadata()
            .map_err(|e| VaultError::Io(format!("fstat staging dir fd: {e}")))?;
        if !dir_meta.file_type().is_dir()
            || dir_meta.uid() != current_effective_uid()
            || (dir_meta.mode() & 0o777) != 0o700
        {
            return Err(VaultError::InsecurePermissions {
                path: stage_dir.display().to_string(),
                mode: dir_meta.mode() & 0o777,
            });
        }

        let proc_sock = PathBuf::from(format!("/proc/self/fd/{}/s", stage_fd.as_raw_fd()));
        let bind_path = if use_proc_fd {
            &proc_sock
        } else {
            &staged_sock
        };

        let listener = UnixListener::bind(bind_path)
            .map_err(|e| VaultError::Io(format!("bind staged unix socket: {e}")))?;
        drop(stage_fd);
        fs::set_permissions(&staged_sock, fs::Permissions::from_mode(0o600))
            .map_err(|e| VaultError::Io(format!("chmod 0600 staged socket: {e}")))?;
        let meta = fs::symlink_metadata(&staged_sock)
            .map_err(|e| VaultError::Io(format!("stat staged socket: {e}")))?;
        let mode = meta.mode() & 0o777;
        if mode != 0o600 {
            return Err(VaultError::InsecurePermissions {
                path: staged_sock.display().to_string(),
                mode,
            });
        }

        refuse_if_symlink(socket_path)?;
        match fs::rename(&staged_sock, socket_path) {
            Ok(()) => {
                guard.staged_sock = None;
                drop(guard);
                return Ok(listener);
            }
            Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices && has_more => {
                last_err = Some(VaultError::Io(format!("atomic rename socket: {e}")));
                continue;
            }
            Err(e) => {
                return Err(VaultError::Io(format!("atomic rename socket: {e}")));
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| VaultError::Io("unable to stage private unix socket".to_string())))
}

#[cfg(unix)]
impl VaultIpcServer {
    /// Bind a `0600` Unix socket inside a verified `0700` non-symlink parent directory.
    /// Holds an exclusive non-blocking `flock` on a sidecar `0600` `.lock` file (`O_NOFOLLOW`),
    /// removes an existing target only when verified to be a stale socket (`ConnectionRefused`),
    /// and binds inside a private `0700` staging directory before `chmod 0600` + atomic `rename`.
    pub fn bind(
        socket_path: impl AsRef<Path>,
        state: Arc<Mutex<VaultDaemonState>>,
    ) -> Result<Self, VaultError> {
        let max_endpoint_len = if cfg!(target_os = "linux") { 107 } else { 103 };
        Self::bind_with_staging(socket_path, state, staging_uses_proc_fd(), max_endpoint_len)
    }

    fn bind_with_staging(
        socket_path: impl AsRef<Path>,
        state: Arc<Mutex<VaultDaemonState>>,
        use_proc_fd: bool,
        max_endpoint_len: usize,
    ) -> Result<Self, VaultError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        ensure_parent_dir_0700(&socket_path)?;
        verify_parent_dir_0700(&socket_path)?;
        refuse_if_symlink(&socket_path)?;
        let candidates = staging_candidates(&socket_path, use_proc_fd, max_endpoint_len)?;

        let lock_file = acquire_socket_lock(&socket_path)?;
        remove_stale_socket_if_present(&socket_path)?;

        let listener = bind_socket_0600_staged(&socket_path, use_proc_fd, &candidates)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| VaultError::Io(format!("set_nonblocking: {e}")))?;

        Ok(Self {
            socket_path,
            _lock_file: lock_file,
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
    let mut raw = Zeroizing::new(Vec::new());
    let n = limited
        .read_until(b'\n', &mut raw)
        .map_err(|e| VaultError::Io(format!("read ipc line: {e}")))?;
    if n == 0 {
        return Ok(());
    }
    if raw.len() > MAX_IPC_FRAME_BYTES {
        let resp = err_response(
            "0",
            VaultError::IpcProtocol("IPC frame exceeds 256 KiB limit".to_string()),
        );
        return write_json_line(&mut stream, &resp);
    }
    let line = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(e) => {
            let resp = err_response(
                "0",
                VaultError::IpcProtocol(format!("IPC frame is not valid UTF-8: {e}")),
            );
            return write_json_line(&mut stream, &resp);
        }
    };

    let req: IpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let resp = err_response(
                "0",
                VaultError::IpcProtocol(format!("malformed IPC JSON: {e}")),
            );
            return write_json_line(&mut stream, &resp);
        }
    };

    if req.id.is_empty() || req.id.len() > 128 || req.id.chars().any(|c| c.is_control()) {
        let resp = err_response(
            "0",
            VaultError::InvalidInput("IPC request id must be 1..=128 printable bytes".to_string()),
        );
        return write_json_line(&mut stream, &resp);
    }
    if req.method.is_empty() || req.method.len() > 64 || req.method.chars().any(|c| c.is_control())
    {
        let resp = err_response(
            &req.id,
            VaultError::InvalidInput(
                "IPC request method must be 1..=64 printable bytes".to_string(),
            ),
        );
        return write_json_line(&mut stream, &resp);
    }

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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStrExt;

    use crate::biometric::{MockBiometricMode, SignedMockBiometricVerifier};
    use crate::broker::{HttpTransport, OutboundHttpCall, RawHttpReply};
    use crate::db::Argon2Cost;
    use crate::deadman::DeadManConfig;
    use crate::ipc_client::VaultIpcClient;

    struct TempDir0700 {
        path: PathBuf,
    }

    impl TempDir0700 {
        fn new() -> Self {
            let mut r = [0u8; 8];
            getrandom::fill(&mut r).expect("getrandom");
            let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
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

    fn make_test_state(dir: &Path) -> Arc<Mutex<VaultDaemonState>> {
        let db_path = dir.join("augvault.dbf");
        if !db_path.exists() {
            let (_db, _key) =
                VaultDb::create(&db_path, b"pass-t4006-unit", Argon2Cost::fast_for_tests())
                    .expect("db");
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

    fn assert_fallback_endpoint(endpoint_len: usize, name: &str, max_endpoint_len: usize) {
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

        let srv = VaultIpcServer::bind_with_staging(
            &sock,
            make_test_state(base.path()),
            false,
            max_endpoint_len,
        )
        .expect("fallback staging must accept valid endpoint");

        let sock_meta = fs::symlink_metadata(&sock).expect("stat bound socket");
        assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);
        let lock = parent.join(format!("{name}.lock"));
        for entry in fs::read_dir(&parent).expect("read parent") {
            let path = entry.expect("entry").path();
            assert!(
                path == sock || path == lock,
                "leftover staging entry in parent: {path:?}"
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
            .expect("ping over fallback endpoint");
        assert_eq!(pong["pong"], serde_json::json!(true));
        stop.store(true, Ordering::SeqCst);
        t.join().expect("join").expect("clean exit");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sec_t4_006_fallback_accepts_one_char_and_sock_endpoints_at_106_and_107_linux_limit() {
        for len in [106usize, 107] {
            for name in ["v", "v.sock"] {
                assert_fallback_endpoint(len, name, 107);
            }
        }
        let base = TempDir0700::new();
        let parent_len = 108 - 1 - 1;
        let fill = parent_len - base.path().as_os_str().len() - 1;
        let parent = base.path().join("x".repeat(fill));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .expect("private parent");
        let too_long = parent.join("v");
        assert_eq!(too_long.as_os_str().len(), 108);
        assert!(VaultIpcServer::bind_with_staging(
            &too_long,
            make_test_state(base.path()),
            false,
            107
        )
        .is_err());
    }

    #[test]
    fn sec_t4_006_fallback_accepts_one_char_and_sock_endpoints_at_102_and_103_portable_limit() {
        for len in [102usize, 103] {
            for name in ["v", "v.sock"] {
                assert_fallback_endpoint(len, name, 103);
            }
        }
        let base = TempDir0700::new();
        let parent_len = 104 - 1 - 1;
        let fill = parent_len - base.path().as_os_str().len() - 1;
        let parent = base.path().join("x".repeat(fill));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .expect("private parent");
        let too_long = parent.join("v");
        assert_eq!(too_long.as_os_str().len(), 104);
        assert!(VaultIpcServer::bind_with_staging(
            &too_long,
            make_test_state(base.path()),
            false,
            103
        )
        .is_err());
    }
}
