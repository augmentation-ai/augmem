//! Durable save acknowledgements, bounded lock waits and retry classification.
use super::*;
use std::sync::{MutexGuard, RwLock, RwLockReadGuard};
use std::time::Duration;

use crate::store::StoreError as E;

/// Extra response header lines, each ending in CRLF (empty when none). A 503/429 whose body carries an integer retry_after_s
/// in 1..=3600 gets a standard `Retry-After` header (before MF only the body had it). Extension point: append more headers
/// here instead of editing the write! in respond().
pub(super) fn response_extra_headers(code: u16, body: &serde_json::Value) -> String {
    let mut h = String::new();
    if code == 401 {
        h.push_str("WWW-Authenticate: Bearer realm=\"augmem\"\r\n");
    }
    if code == 503 || code == 429 {
        let secs = body
            .get("retry_after_s")
            .and_then(|v| v.as_u64())
            .filter(|s| (1..=3600).contains(s));
        if let Some(s) = secs {
            h.push_str(&format!("Retry-After: {s}\r\n"));
        }
    }
    h
}

/// One structured /save failure. `retryable` is true exactly when the status is >= 500 (499 is set by save_gone_reply).
pub(super) fn save_fail(
    code: u16,
    reason: &str,
    msg: String,
    retry_after_s: Option<u64>,
) -> (u16, serde_json::Value) {
    let retryable = code >= 500 || code == 429;
    let mut b =
        serde_json::json!({"saved": false, "error": msg, "reason": reason, "retryable": retryable});
    if let Some(s) = retry_after_s {
        b["retry_after_s"] = serde_json::json!(s);
    }
    (code, b)
}

/// The store's write path (or its mutex) is poisoned: every save is refused until the engine restarts.
pub(super) fn save_poisoned_reply() -> (u16, serde_json::Value) {
    let msg = "store is poisoned (a panic while the store lock was held, or a failed fsync/superblock write); saves are refused until the engine restarts";
    let (code, mut b) = save_fail(503, "store_poisoned", msg.into(), Some(30));
    b["requires_restart"] = serde_json::json!(true);
    (code, b)
}

pub(super) fn save_err_is_refusal(e: &E) -> bool {
    e.is_refusal()
}

/// contention / interruption wording. The store's open-time exclusive lock reports "operation would block"
/// (augmemdb.rs:313, asserted by tests/wire_staleness.rs). Codec errors are data errors, never transient.
pub(super) fn save_err_is_transient(e: &E) -> bool {
    e.is_transient()
}

/// (unwind builds only; release is panic=abort) is handled where the lock is taken (`save_lock_store`).
pub(super) fn save_store_write_poisoned(s: &Store) -> bool {
    s.is_poisoned()
}

/// Map a store failure during /save. A refusal is a definitive 400; a poisoned handle is 503 `store_poisoned`; contention is
/// 503 `store_busy`; any other backend/codec failure is 503 `store_unavailable`; an incompatible store is a 500. NEVER a 4xx
/// for a server-side condition (before MF every put_node error was a 400, which native capture reads as "refused" and
/// advances its cursor over: a transient disk or lock error silently dropped the captured turn).
pub(super) fn save_error_reply(stage: &str, e: &E, poisoned: bool) -> (u16, serde_json::Value) {
    if save_err_is_refusal(e) {
        let reason = match e {
            E::SecretRefused => "secret_refused",
            E::TitleRequired => "title_required",
            E::BlockLocked(_) => "block_locked",
            E::LockedNode { .. } => "locked_node",
            _ => "store_refused",
        };
        return save_fail(400, reason, format!("store refused node: {e}"), None);
    }
    if poisoned {
        return save_poisoned_reply();
    }
    if save_err_is_transient(e) {
        return save_fail(503, "store_busy", format!("{stage}: {e}"), Some(2));
    }
    match e {
        E::FormatMismatch { .. } | E::NotOurStore => {
            save_fail(500, "store_incompatible", format!("{stage}: {e}"), None)
        }
        _ => save_fail(503, "store_unavailable", format!("{stage}: {e}"), Some(5)),
    }
}

/// The ONLY builder of a /save success. An id of 0 can never be acknowledged (a client that reads a 200 without a positive id
/// as "saved 0" would advance its cursor over a row that was not stored). `extra` is a JSON object of additional fields; it can
/// never override `saved` or `id`.
pub(super) fn save_saved_reply(
    id: u64,
    duplicate: bool,
    extra: serde_json::Value,
) -> (u16, serde_json::Value) {
    if id == 0 {
        return save_fail(
            500,
            "no_valid_id",
            "save produced no valid node id; nothing is acknowledged".into(),
            Some(5),
        );
    }
    let mut b = if extra.is_object() {
        extra
    } else {
        serde_json::json!({})
    };
    b["saved"] = serde_json::json!(true);
    b["id"] = serde_json::json!(id);
    if duplicate {
        b["duplicate"] = serde_json::json!(true);
    }
    (200, b)
}

/// Idempotency receipt lookup. Ok(Some(id)) is a duplicate with id > 0; 409 when the key was used for different content;
/// 500 `invalid_receipt` when the receipt cannot yield a positive id (before MF: a 200 with `"id": null`).
pub(super) fn save_receipt_lookup(
    s: &Store,
    key: &[u8],
    fingerprint: &str,
) -> Result<Option<u64>, (u16, serde_json::Value)> {
    let bytes = match s.get_raw_strict("meta", key) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(None),
        Err(e) => {
            return Err(save_error_reply(
                "receipt lookup failed",
                &e,
                save_store_write_poisoned(s),
            ))
        }
    };
    let receipt: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            return Err(save_fail(
                500,
                "invalid_receipt",
                "invalid save receipt".into(),
                None,
            ))
        }
    };
    if receipt["fingerprint"].as_str() != Some(fingerprint) {
        return Err(save_fail(
            409,
            "idempotency_conflict",
            "idempotency key reused with different content".into(),
            None,
        ));
    }
    match receipt["id"].as_u64() {
        Some(id) if id > 0 => Ok(Some(id)),
        _ => Err(save_fail(
            500,
            "invalid_receipt",
            "invalid save receipt: no positive id".into(),
            None,
        )),
    }
}

/// Stage and COMMIT one /save row (node + optional idempotency receipt) in ONE commit_delta under the caller's store lock.
/// Err(reply): no success is acknowledged; after I/O failure the durable outcome can be unknown. Retry with the same key.
pub(super) fn save_commit_locked(
    s: &mut Store,
    n: &crate::node::Node,
    receipt: Option<(&[u8], &str)>,
) -> Result<(), (u16, serde_json::Value)> {
    if let Err(e) = s.put_node(n) {
        let _ = s.discard_staged();
        return Err(save_error_reply(
            "store write failed",
            &e,
            save_store_write_poisoned(s),
        ));
    }
    if let Some((key, fingerprint)) = receipt {
        let body = serde_json::to_vec(&serde_json::json!({"id": n.id, "fingerprint": fingerprint}))
            .unwrap();
        if let Err(e) = s.put_raw("meta", key, &body) {
            let _ = s.discard_staged();
            return Err(save_error_reply(
                "receipt write failed",
                &e,
                save_store_write_poisoned(s),
            ));
        }
    }
    if let Err(e) = s.commit_delta(MAX_DELTA_ENTRIES) {
        let _ = s.discard_staged();
        return Err(save_error_reply(
            "commit failed",
            &e,
            save_store_write_poisoned(s),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------- hangup-aware locks

/// 499 for a /save whose client left BEFORE any write (never abort between put_node and commit_delta).
pub(super) fn save_gone_reply(phase: u8) -> (u16, serde_json::Value) {
    let (code, mut b) = hangup::gone_reply(phase);
    b["saved"] = serde_json::json!(false);
    b["reason"] = serde_json::json!("client_gone");
    b["retryable"] = serde_json::json!(true);
    (code, b)
}

fn save_lock_wait_ms() -> u64 {
    std::env::var("SUBSTRATE_SAVE_LOCK_WAIT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(30_000)
        .min(600_000)
}

/// /save's two `idx.read()` (in wire.rs), the SAME pattern the connection guard gave /query: `conn_guard::read_idx` polls
/// try_read, asks `request_gone` every nap, is capped by `index_wait_ms()` (SUBSTRATE_INDEX_READ_WAIT_MS, 30 s) and recovers a
/// poisoned index lock. Gone -> 499 (nothing written yet), cap -> 503 index_busy + Retry-After 1.
pub(super) fn save_read_idx(
    idx: &RwLock<Option<Served>>,
) -> Result<RwLockReadGuard<'_, Option<Served>>, (u16, serde_json::Value)> {
    match conn_guard::read_idx(
        idx,
        Duration::from_millis(conn_guard::index_wait_ms()),
        &conn_guard::request_gone,
    ) {
        Ok(g) => Ok(g),
        Err(conn_guard::WaitErr::Gone) => Err(save_gone_reply(10)),
        Err(_) => Err(save_fail(503, "index_busy", "index busy".into(), Some(1))),
    }
}

/// /save's `store.lock().unwrap()`: the same `conn_guard::lock_store` used for the freshness probe. A client that left
/// while /save queued behind a long writer is not served late (its retry would otherwise duplicate the row unless it sent an
/// idempotency_key); a poisoned mutex is a structured 503 instead of an unwrap panic. Cap: SUBSTRATE_SAVE_LOCK_WAIT_MS (30 s).
pub(super) fn save_lock_store(
    store: &Mutex<Store>,
) -> Result<MutexGuard<'_, Store>, (u16, serde_json::Value)> {
    match conn_guard::lock_store(
        store,
        Duration::from_millis(save_lock_wait_ms()),
        &conn_guard::request_gone,
    ) {
        Ok(g) => Ok(g),
        Err(conn_guard::WaitErr::Gone) => Err(save_gone_reply(11)),
        Err(conn_guard::WaitErr::Poisoned) => Err(save_poisoned_reply()),
        Err(conn_guard::WaitErr::TimedOut) => Err(save_fail(
            503,
            "store_busy",
            "store busy: lock wait elapsed".into(),
            Some(2),
        )),
    }
}

// ---------------------------------------------------------------------------------------------- final normaliser

fn save_default_reason(code: u16) -> &'static str {
    match code {
        400 => "invalid_request",
        403 => "forbidden",
        409 => "idempotency_conflict",
        499 => "client_gone",
        503 => "store_unavailable",
        _ => "internal_error",
    }
}

/// Applied ONCE to the reply of every /save (wire.rs `route`, last statement). A 200 that is not
/// {"saved":true,"id":<positive>} can never leave the engine (it becomes the structured 500 no_valid_id); every other reply
/// gets saved:false, reason and retryable if the arm's older literals did not set them, and a 503/429 always carries
/// retry_after_s (so respond() always emits a Retry-After header).
pub(super) fn save_reply_final(reply: (u16, serde_json::Value)) -> (u16, serde_json::Value) {
    let (code, mut body) = reply;
    if code == 200 {
        let acked = body.get("saved").and_then(|v| v.as_bool()) == Some(true)
            && body
                .get("id")
                .and_then(|v| v.as_u64())
                .map(|i| i > 0)
                .unwrap_or(false);
        return if acked {
            (200, body)
        } else {
            save_fail(
                500,
                "no_valid_id",
                "save produced no valid node id; nothing is acknowledged".into(),
                Some(5),
            )
        };
    }
    if let Some(o) = body.as_object_mut() {
        o.entry("saved").or_insert(serde_json::Value::Bool(false));
        o.entry("retryable").or_insert(serde_json::Value::Bool(
            code >= 500 || code == 499 || code == 429,
        ));
        if !o.contains_key("reason") {
            o.insert(
                "reason".to_string(),
                serde_json::Value::String(save_default_reason(code).to_string()),
            );
        }
        if (code == 503 || code == 429) && !o.contains_key("retry_after_s") {
            o.insert("retry_after_s".to_string(), serde_json::json!(5));
        }
    }
    (code, body)
}
