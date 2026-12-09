//! Pure-std Unix Domain Socket client + `vault_use` MCP JSON-RPC schema & handler.
//!
//! Designed for zero-overlap future wiring into `engine/src/mcp.rs` (~40 lines of glue) without
//! pulling any async runtime or HTTP client into `augmem`.

#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{json, Value};
#[cfg(unix)]
use zeroize::Zeroizing;

use crate::broker::{VaultUseRequest, VaultUseResponse};
use crate::db::CredentialMetadata;
#[cfg(unix)]
use crate::db::{refuse_if_symlink, verify_parent_dir_0700};
use crate::ipc::VaultStatusPayload;
#[cfg(unix)]
use crate::ipc::{
    current_effective_uid, verify_peer_uid, IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES,
};
use crate::VaultError;

#[cfg(unix)]
static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn verify_socket_0600_and_owner(socket_path: &Path) -> Result<(), VaultError> {
    let meta = std::fs::symlink_metadata(socket_path)
        .map_err(|e| VaultError::Io(format!("stat augvaultd socket: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::SymlinkRefused(
            socket_path.display().to_string(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(VaultError::PermissionDenied(format!(
            "augvaultd path is not a Unix domain socket: {}",
            socket_path.display()
        )));
    }
    let expected_uid = current_effective_uid();
    if meta.uid() != expected_uid {
        return Err(VaultError::PermissionDenied(format!(
            "augvaultd socket owner UID mismatch: expected {expected_uid}, got {}",
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(VaultError::PermissionDenied(format!(
            "augvaultd socket permissions {:04o} must not be group/world accessible (expected 0600)",
            mode
        )));
    }
    Ok(())
}

/// Pure-std client for talking to `augvaultd` over its `0600` Unix Domain Socket.
#[derive(Debug, Clone)]
pub struct VaultIpcClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl VaultIpcClient {
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            timeout: Duration::from_secs(10),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = if timeout.is_zero() {
            Duration::from_millis(1)
        } else {
            timeout
        };
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send one typed JSON-RPC frame to `augvaultd`, verifying non-symlink `0600` socket,
    /// `0700` parent dir, and connected server kernel peer UID before transmitting any bytes.
    #[cfg(not(unix))]
    pub fn call_raw(&self, _method: &str, _params: Value) -> Result<Value, VaultError> {
        Err(VaultError::UnsupportedPlatform(
            "augvault Unix-socket IPC client is unsupported on this OS".to_string(),
        ))
    }

    /// Send one typed JSON-RPC frame to `augvaultd`, verifying non-symlink `0600` socket,
    /// `0700` parent dir, and connected server kernel peer UID before transmitting any bytes.
    #[cfg(unix)]
    pub fn call_raw(&self, method: &str, params: Value) -> Result<Value, VaultError> {
        verify_parent_dir_0700(&self.socket_path)?;
        refuse_if_symlink(&self.socket_path)?;
        verify_socket_0600_and_owner(&self.socket_path)?;

        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| VaultError::Io(format!("connect augvaultd socket: {e}")))?;
        verify_peer_uid(&stream, current_effective_uid())?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| VaultError::Io(format!("set socket read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| VaultError::Io(format!("set socket write timeout: {e}")))?;

        let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed).to_string();
        let frame = IpcRequest {
            id: req_id.clone(),
            method: method.to_string(),
            params,
        };
        let mut wire = Zeroizing::new(
            serde_json::to_vec(&frame)
                .map_err(|e| VaultError::IpcProtocol(format!("serialize request: {e}")))?,
        );
        if wire.len() >= MAX_IPC_FRAME_BYTES {
            return Err(VaultError::IpcProtocol(
                "request exceeds 256 KiB IPC limit".to_string(),
            ));
        }
        wire.push(b'\n');
        stream
            .write_all(&wire)
            .and_then(|()| stream.flush())
            .map_err(|e| VaultError::Io(format!("write socket request: {e}")))?;
        drop(wire);

        let reader = BufReader::new(stream);
        let mut limited = reader.take((MAX_IPC_FRAME_BYTES + 1) as u64);
        let mut line = Zeroizing::new(String::new());
        let n = limited
            .read_line(&mut line)
            .map_err(|e| VaultError::Io(format!("read socket response: {e}")))?;
        if n == 0 {
            return Err(VaultError::IpcProtocol(
                "augvaultd closed connection without response".to_string(),
            ));
        }
        if line.len() > MAX_IPC_FRAME_BYTES {
            return Err(VaultError::IpcProtocol(
                "response exceeds 256 KiB IPC limit".to_string(),
            ));
        }

        let resp: IpcResponse = serde_json::from_str(&line)
            .map_err(|e| VaultError::IpcProtocol(format!("parse IPC response: {e}")))?;
        if resp.ok {
            if resp.id != req_id {
                return Err(VaultError::IpcProtocol(format!(
                    "IPC response id mismatch: expected {req_id}, got {}",
                    resp.id
                )));
            }
            Ok(resp.result.unwrap_or(Value::Null))
        } else {
            if resp.id != req_id && resp.id != "0" {
                return Err(VaultError::IpcProtocol(format!(
                    "IPC error response id mismatch: expected {req_id}, got {}",
                    resp.id
                )));
            }
            if let Some(err) = resp.error {
                Err(map_ipc_error(&err.code, &err.message))
            } else {
                Err(VaultError::IpcProtocol(
                    "IPC error response missing body".to_string(),
                ))
            }
        }
    }

    pub fn status(&self) -> Result<VaultStatusPayload, VaultError> {
        let v = self.call_raw("status", json!({}))?;
        serde_json::from_value(v)
            .map_err(|e| VaultError::IpcProtocol(format!("decode status: {e}")))
    }

    pub fn heartbeat(&self) -> Result<(), VaultError> {
        let _ = self.call_raw("heartbeat", json!({}))?;
        Ok(())
    }

    pub fn list_metadata(&self) -> Result<Vec<CredentialMetadata>, VaultError> {
        let v = self.call_raw("list_metadata", json!({}))?;
        let creds = v
            .get("credentials")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(creds)
            .map_err(|e| VaultError::IpcProtocol(format!("decode list_metadata: {e}")))
    }

    pub fn unlock(&self, passphrase: &str) -> Result<Value, VaultError> {
        self.call_raw("unlock", json!({ "passphrase": passphrase }))
    }

    pub fn seal(&self) -> Result<Value, VaultError> {
        self.call_raw("seal", json!({}))
    }

    pub fn remote_seal(&self, owner_token: &str, actor: &str) -> Result<Value, VaultError> {
        self.call_raw(
            "remote_seal",
            json!({ "owner_token": owner_token, "actor": actor }),
        )
    }

    pub fn shred_device_key(
        &self,
        owner_token: &str,
        device_key_path: &Path,
        actor: &str,
    ) -> Result<Value, VaultError> {
        self.call_raw(
            "shred_device_key",
            json!({
                "owner_token": owner_token,
                "device_key_path": device_key_path.display().to_string(),
                "actor": actor,
            }),
        )
    }

    pub fn vault_use(&self, req: &VaultUseRequest) -> Result<VaultUseResponse, VaultError> {
        let params = serde_json::to_value(req)
            .map_err(|e| VaultError::InvalidInput(format!("encode vault_use: {e}")))?;
        let v = self.call_raw("vault_use", params)?;
        serde_json::from_value(v)
            .map_err(|e| VaultError::IpcProtocol(format!("decode vault_use response: {e}")))
    }
}

#[cfg(unix)]
fn map_ipc_error(code: &str, msg: &str) -> VaultError {
    match code {
        "PERMISSION_DENIED" => VaultError::PermissionDenied(msg.to_string()),
        "INVALID_PASSPHRASE" => VaultError::InvalidPassphrase,
        "CREDENTIAL_NOT_FOUND" => VaultError::CredentialNotFound(msg.to_string()),
        "DOMAIN_PIN_MISMATCH" => VaultError::DomainPinMismatch {
            host: msg.to_string(),
            cred_id: String::new(),
        },
        "INSECURE_SCHEME" => VaultError::InsecureScheme(msg.to_string()),
        "PROXY_FORBIDDEN" => VaultError::ProxyForbidden(msg.to_string()),
        "CROSS_ORIGIN_REDIRECT" => VaultError::CrossOriginRedirect {
            from_host: String::new(),
            location: msg.to_string(),
        },
        "BIOMETRIC_DENIED" => VaultError::BiometricDenied(msg.to_string()),
        "BIOMETRIC_TIMED_OUT" => VaultError::BiometricTimedOut,
        "VAULT_SEALED" => VaultError::VaultSealed(crate::deadman::LockReason::ManualSeal),
        "SYMLINK_REFUSED" => VaultError::SymlinkRefused(msg.to_string()),
        "INVALID_INPUT" => VaultError::InvalidInput(msg.to_string()),
        _ => VaultError::IpcProtocol(format!("{code}: {msg}")),
    }
}

/// Deterministic MCP JSON Schema for `vault_use` (ready for future `engine/src/mcp.rs` wiring).
pub fn vault_use_schema() -> Value {
    json!({
        "name": "vault_use",
        "description": "Use a credential stored in sibling augvault.dbf via augvaultd without ever exposing secret bytes to the model or workspace. Enforces exact https:// domain pinning, per-credential biometric approval, and response secret scrubbing.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["cred_id", "action"],
            "properties": {
                "cred_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Non-secret credential identifier from augvault metadata."
                },
                "action": {
                    "type": "string",
                    "enum": ["http_request", "ephemeral_file_drop"],
                    "description": "Brokered zero-secret action to perform."
                },
                "method": {
                    "type": "string",
                    "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
                    "description": "HTTP method (required when action=http_request)."
                },
                "url": {
                    "type": "string",
                    "description": "Exact https:// URL pinned to the credential's allowed_domains (required when action=http_request)."
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Optional non-secret request headers."
                },
                "body": {
                    "type": "string",
                    "description": "Optional request body."
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 500,
                    "maximum": 120000
                },
                "target_dir": {
                    "type": "string",
                    "description": "Existing 0700 directory for a 0600 $file: drop (required when action=ephemeral_file_drop)."
                },
                "ttl_secs": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": 3600
                }
            }
        },
        // MCP behavior hints: an http_request may change state on the pinned remote
        // service (POST/PUT/PATCH/DELETE), so this tool is not read-only, may be
        // destructive, is not idempotent, and reaches an outside system.
        "annotations": {
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": true
        }
    })
}

/// Clean JSON-RPC handler bridging MCP `tools/call` params directly to `VaultIpcClient::vault_use`.
/// Guarantees zero secret bytes in returned JSON and deterministic status/error mapping.
pub fn handle_vault_use_jsonrpc(
    client: &VaultIpcClient,
    params: &Value,
) -> Result<Value, VaultError> {
    let req: VaultUseRequest = serde_json::from_value(params.clone())
        .map_err(|e| VaultError::InvalidInput(format!("invalid vault_use params: {e}")))?;
    let resp = client.vault_use(&req)?;
    serde_json::to_value(resp)
        .map_err(|e| VaultError::IpcProtocol(format!("encode vault_use jsonrpc result: {e}")))
}
