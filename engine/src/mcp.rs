//! MCP, natively. Build row I-9: "all new mcp upgrades built deep into the engine."
//!
//! The engine speaks the Model Context Protocol itself, over stdio, with no
//! shim process in front of it. Earlier MCP surfaces were
//! wrappers talking HTTP to something else (a shell script posting
//! memory_query/memory_write to an HTTP endpoint); the engine behind
//! them never knew the protocol existed. Here the loop, the dispatch and the
//! error objects live in the binary, against the store directly.
//!
//! WHAT "ONLY STD" MEANS HERE. The transport and the loop are pure std:
//! `BufRead` over stdin, one locked `BufWriter` over stdout, one request per
//! line, one response per line, no threads, no async runtime, no socket. JSON
//! itself reuses the crate's existing serde_json dependency (Cargo.toml is
//! unchanged, zero new crates) -- the dependency policy at the top of
//! Cargo.toml already rules that "writing a correct JSON parser is a week
//! that buys nothing", and this file is not the place to relitigate it.
//!
//! NO PLACEHOLDER IN THE QUERY PATH. `memory_query` runs the engine's real
//! ranker: `index::Index::build` + `query_parents`, the same BM25 lane with
//! the same default `Weights` the `augmem query` scripted tool serves. A save->query
//! round trip through this file and one through the CLI are the same path,
//! so they cannot disagree. (Cost, stated honestly: the index is built per
//! request, exactly as the `query` subcommand builds it per invocation -- O(corpus)
//! per call. Fine at MCP request rates; revisit if a long-lived session ever
//! makes it hot.)
//!
//! ERRORS are JSON-RPC 2.0 objects: -32700 parse, -32600 invalid request,
//! -32601 method not found, -32602 invalid params, -32603 internal. The `id`
//! is echoed on every response; a request with no `id` is a notification and
//! gets no response (it is still executed), except that a line that does not
//! parse at all answers with `id: null` -- you cannot echo what you cannot
//! read.
//!
//! THE LOOP DOES NOT DIE. A malformed line is answered with -32700 and the
//! next line is read. That guarantee is asserted at the process boundary in
//! tests/mcp_native.rs, not merely in-process: the binary is spawned, fed
//! garbage, and must still answer the ping after it.

use crate::chunk::ChunkGeometry;
use crate::crypto::KeySource;
use crate::index::{Index, Weights};
use crate::judge::{Judge, JudgeContext};
use crate::node::{self, Node};
use crate::store::{Store, StoreError};
use serde_json::{json, Value};
use std::io::{BufRead, BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Default emit width, matching the `query` subcommand's default `--k`.
pub const DEFAULT_QUERY_LIMIT: usize = 6;
/// Ceiling on a caller-supplied limit. An unbounded k is an unbounded
/// response buffer on a loopback pipe; 100 is far past any sane consumer.
pub const MAX_QUERY_LIMIT: usize = 100;
/// Ceiling on a single stdio JSON-RPC frame (bytes). Prevents unbounded RAM
/// growth from an unterminated or malicious line.
pub const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Default lock wait ceiling for concurrent local `--mcp` clients (ms).
pub const DEFAULT_MCP_LOCK_WAIT_MS: u64 = 5_000;

/// Result of reading one bounded newline-delimited JSON-RPC frame over stdio.
#[derive(Debug, PartialEq, Eq)]
pub enum McpFrame {
    Line(String),
    InvalidUtf8,
    Oversized,
    Eof,
}

/// Read one newline-delimited frame without allocating past `max_bytes`.
/// Oversized frames are drained through the next `\n` so the loop stays synced
/// and continues serving subsequent requests.
pub fn read_mcp_frame<R: BufRead>(reader: &mut R, max_bytes: usize) -> McpFrame {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return McpFrame::Eof,
        };
        if avail.is_empty() {
            if oversized {
                return McpFrame::Oversized;
            }
            if buf.is_empty() {
                return McpFrame::Eof;
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if !oversized {
                let chunk = &avail[..pos];
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    oversized = true;
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(pos + 1);
            if oversized {
                return McpFrame::Oversized;
            }
            break;
        }
        let len = avail.len();
        if !oversized {
            if buf.len().saturating_add(len) > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(s) => McpFrame::Line(s),
        Err(_) => McpFrame::InvalidUtf8,
    }
}

/// JSON-RPC 2.0 section 4: request `id`, when present, MUST be String, Number, or Null.
fn is_valid_rpc_id(id: &Value) -> bool {
    id.is_string() || id.is_number() || id.is_null()
}

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const INTERNAL_ERROR: i32 = -32603;

/// Read `AUGMEM_MCP_LOCK_WAIT_MS` (default 5000 ms, capped at 60 s).
/// Falls back to `SUBSTRATE_STORE_LOCK_WAIT_MS` when `AUGMEM_MCP_LOCK_WAIT_MS` is unset.
pub fn mcp_lock_wait_from_env() -> Duration {
    let raw = std::env::var("AUGMEM_MCP_LOCK_WAIT_MS")
        .ok()
        .or_else(|| std::env::var("SUBSTRATE_STORE_LOCK_WAIT_MS").ok());
    let ms = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_MCP_LOCK_WAIT_MS)
        .min(60_000);
    Duration::from_millis(ms)
}

/// Open the native store for a single MCP RPC with bounded jittered retry/backoff
/// on transient `StoreError::Busy` contention. Returns `(store, waited_ms, retries)`.
pub fn open_mcp_store_with_retry(
    store_path: &Path,
    key: Option<&KeySource>,
    wait: Duration,
) -> Result<(Store, u64, u32), StoreError> {
    let started = Instant::now();
    let deadline = started + wait;
    let pid = std::process::id() as u64;
    let mut backoff_ms: u64 = 4;
    let mut retries: u32 = 0;

    loop {
        match Store::open_native_wait_with_key(store_path, Duration::ZERO, key) {
            Ok(store) => {
                let waited_ms = started.elapsed().as_millis() as u64;
                if retries > 0 && std::env::var("AUGMEM_MCP_LOCK_METRICS").as_deref() == Ok("1") {
                    eprintln!(
                        "augmem mcp: acquired store lock after {waited_ms}ms ({retries} retries)"
                    );
                }
                return Ok((store, waited_ms, retries));
            }
            Err(StoreError::Busy(msg)) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(StoreError::Busy(format!(
                        "{msg} (waited {}ms across {retries} retries)",
                        started.elapsed().as_millis()
                    )));
                }
                retries = retries.saturating_add(1);
                // Deterministic per-PID/attempt jitter (0..=6 ms) prevents lockstep retries.
                let jitter_ms = (pid ^ (retries as u64).wrapping_mul(2_654_435_761)) % 7;
                let sleep_for = Duration::from_millis(backoff_ms + jitter_ms)
                    .min(deadline.saturating_duration_since(now));
                std::thread::sleep(sleep_for);
                backoff_ms = (backoff_ms * 2).min(80);
            }
            Err(other) => return Err(other),
        }
    }
}

/// Result of attempting to answer a JSON-RPC line without opening the store.
enum LockFreeOutcome {
    /// Already resolved (`Some(json)` reply or `None` for notifications).
    Done(Option<String>),
    /// Requires store access; carries the echoed request `id` for error formatting.
    NeedsStore { id: Option<Value> },
}

fn try_handle_lock_free(line: &str) -> LockFreeOutcome {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return LockFreeOutcome::Done(Some(error_response(
                Value::Null,
                PARSE_ERROR,
                "Parse error",
                Some(json!({ "detail": e.to_string() })),
            )))
        }
    };
    if !req.is_object() {
        return LockFreeOutcome::Done(Some(error_response(
            Value::Null,
            INVALID_REQUEST,
            "Invalid Request",
            None,
        )));
    }
    let id = req.get("id").cloned();
    if let Some(ref raw_id) = id {
        if !is_valid_rpc_id(raw_id) {
            return LockFreeOutcome::Done(Some(error_response(
                Value::Null,
                INVALID_REQUEST,
                r#""id" must be a string, number, or null"#,
                None,
            )));
        }
    }
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return LockFreeOutcome::Done(finish(
            id,
            Err(rpc_error(INVALID_REQUEST, r#""jsonrpc" must be "2.0""#)),
        ));
    }
    let Some(method) = req.get("method").and_then(|m| m.as_str()) else {
        return LockFreeOutcome::Done(finish(
            id,
            Err(rpc_error(INVALID_REQUEST, "missing method")),
        ));
    };
    match method {
        "initialize" => LockFreeOutcome::Done(finish(
            id,
            Ok(json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {
                    "tools": { "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": { "name": "augmem", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Recall relevant project memory before saving. Follow the tool schema; cite authoritative sources, preserve history and access restrictions, and never save credentials or unsupported claims. The server assigns registered agent and record IDs and timestamps. Confidence is null when unknown. Require a positive native save receipt."
            })),
        )),
        "ping" => LockFreeOutcome::Done(finish(id, Ok(json!({})))),
        "tools/list" => LockFreeOutcome::Done(finish(id, tools_list())),
        m if m.starts_with("notifications/") => LockFreeOutcome::Done(None),
        "tools/call"
        | "prompts/list"
        | "prompts/get"
        | "memory_save"
        | "memory_query"
        | "memory_export_envelope"
        | "memory_import_envelope"
        | "lineage_commit"
        | "tag_add"
        | "tag_members"
        | "tag_of"
        | "file_ingest"
        | "lineage_log"
        | "lineage_survey"
        | "eureka_pass"
        | "sleep_cycle"
        | "verify_battery" => LockFreeOutcome::NeedsStore { id },
        other => LockFreeOutcome::Done(finish(
            id,
            Err(rpc_error(
                METHOD_NOT_FOUND,
                format!("Method not found: {other}"),
            )),
        )),
    }
}

/// Multi-client concurrent stdio MCP loop (`v0.2.0`):
/// 1. Validates/initializes the store path and key once at startup, then drops
///    the `flock` immediately so other MCP clients can attach concurrently.
/// 2. Keeps process-global ONNX encoders (`RESIDENT_ENCODER`, `INGEST_ENCODER`,
///    `KALM`) and the stamped retrieval index warm across RPCs.
/// 3. Serves `initialize`, `ping`, `tools/list`, and `notifications/*` lock-free.
/// 4. On each store-backed RPC, acquires `flock` with bounded jittered retry/backoff,
///    runs against fresh on-disk state, commits + fsyncs writes, and drops `flock`
///    synchronously before flushing stdout.
pub fn serve_stdio_path(store_path: &Path, key: Option<&KeySource>) -> Result<(), StoreError> {
    crate::wire::RetrievalRuntime::disable_background_supervisors();
    let wait = mcp_lock_wait_from_env();
    // Validate path + encryption key once at startup (creating store if absent),
    // then immediately release flock so sibling MCP sessions never block on open.
    {
        let (startup_store, _, _) = open_mcp_store_with_retry(store_path, key, wait)?;
        crate::governance::warn_era(&startup_store);
        drop(startup_store);
    }

    let shared_idx: Arc<RwLock<Option<crate::wire::Served>>> = Arc::new(RwLock::new(None));
    bind_trusted_principal();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut out = BufWriter::new(stdout.lock());
    loop {
        let line = match read_mcp_frame(&mut reader, MAX_MCP_LINE_BYTES) {
            McpFrame::Eof => break,
            McpFrame::InvalidUtf8 => {
                let resp = error_response(
                    Value::Null,
                    PARSE_ERROR,
                    "Parse error",
                    Some(json!({ "detail": "request frame is not valid UTF-8" })),
                );
                let _ = writeln!(out, "{resp}");
                let _ = out.flush();
                continue;
            }
            McpFrame::Oversized => {
                let resp = error_response(
                    Value::Null,
                    INVALID_REQUEST,
                    "Invalid Request",
                    Some(
                        json!({ "detail": format!("request frame exceeds {MAX_MCP_LINE_BYTES} bytes") }),
                    ),
                );
                let _ = writeln!(out, "{resp}");
                let _ = out.flush();
                continue;
            }
            McpFrame::Line(l) => l,
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = match try_handle_lock_free(&line) {
            LockFreeOutcome::Done(resp) => resp,
            LockFreeOutcome::NeedsStore { id } => {
                match open_mcp_store_with_retry(store_path, key, wait) {
                    Ok((st, _, _)) => {
                        let store = Arc::new(Mutex::new(st));
                        let runtime = crate::wire::RetrievalRuntime::with_shared_index(
                            Arc::clone(&store),
                            Arc::clone(&shared_idx),
                        );
                        let resp = handle_line_with_runtime(&store, &runtime, &line);
                        // Fold any queued recall feedback synchronously within this scoped
                        // per-RPC store lifetime (background folder thread is disabled in --mcp).
                        if crate::recall_feedback::feedback_enabled() {
                            let _ = crate::recall_feedback::fold_pending(&store);
                        }
                        // Explicitly drop runtime + store BEFORE flushing stdout so
                        // flock is guaranteed released by the time the client sees the reply.
                        drop(runtime);
                        debug_assert_eq!(
                            Arc::strong_count(&store),
                            1,
                            "MCP RPC must not retain Arc<Mutex<Store>> clones after returning"
                        );
                        drop(store);
                        resp
                    }
                    Err(e) => finish(id, Err(rpc_error(INTERNAL_ERROR, e.to_string()))),
                }
            }
        };
        if let Some(response) = response {
            let _ = writeln!(out, "{response}");
            let _ = out.flush();
        }
    }
    Ok(())
}

/// Legacy in-process stdio loop holding an already-open `Arc<Mutex<Store>>`.
/// Kept for backwards compatibility with in-process callers and tests;
/// CLI `--mcp` uses [`serve_stdio_path`] for multi-client concurrency.
#[allow(dead_code)]
pub fn serve_stdio(store: Arc<Mutex<Store>>) {
    let runtime = crate::wire::RetrievalRuntime::new(Arc::clone(&store));
    bind_trusted_principal();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut out = BufWriter::new(stdout.lock());
    loop {
        let line = match read_mcp_frame(&mut reader, MAX_MCP_LINE_BYTES) {
            McpFrame::Eof => break,
            McpFrame::InvalidUtf8 => {
                let resp = error_response(
                    Value::Null,
                    PARSE_ERROR,
                    "Parse error",
                    Some(json!({ "detail": "request frame is not valid UTF-8" })),
                );
                let _ = writeln!(out, "{resp}");
                let _ = out.flush();
                continue;
            }
            McpFrame::Oversized => {
                let resp = error_response(
                    Value::Null,
                    INVALID_REQUEST,
                    "Invalid Request",
                    Some(
                        json!({ "detail": format!("request frame exceeds {MAX_MCP_LINE_BYTES} bytes") }),
                    ),
                );
                let _ = writeln!(out, "{resp}");
                let _ = out.flush();
                continue;
            }
            McpFrame::Line(l) => l,
        };
        if line.trim().is_empty() {
            continue; // framing noise, not a request; answering it would desync the 1:1 line map
        }
        if let Some(response) = handle_line_with_runtime(&store, &runtime, &line) {
            let _ = writeln!(out, "{response}");
            let _ = out.flush(); // one line in, one line OUT, not buffered until exit
        }
    }
}

/// One request line -> Optionally one response line (`None` = notification).
/// Public so the process-level and in-process tests drive the exact code the
/// loop drives; there is no second dispatch path to drift from this one.
pub fn handle_line(store: &Arc<Mutex<Store>>, line: &str) -> Option<String> {
    handle_line_inner(store, None, line)
}

fn handle_line_with_runtime(
    store: &Arc<Mutex<Store>>,
    runtime: &crate::wire::RetrievalRuntime,
    line: &str,
) -> Option<String> {
    handle_line_inner(store, Some(runtime), line)
}

fn handle_line_inner(
    store: &Arc<Mutex<Store>>,
    runtime: Option<&crate::wire::RetrievalRuntime>,
    line: &str,
) -> Option<String> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        // A line that is not JSON cannot carry an id. -32700 with id null is
        // the only compliant answer, and the caller keeps its loop.
        Err(e) => {
            return Some(error_response(
                Value::Null,
                PARSE_ERROR,
                "Parse error",
                Some(json!({ "detail": e.to_string() })),
            ))
        }
    };
    if !req.is_object() {
        return Some(error_response(
            Value::Null,
            INVALID_REQUEST,
            "Invalid Request",
            None,
        ));
    }
    let id = req.get("id").cloned();
    if let Some(ref raw_id) = id {
        if !is_valid_rpc_id(raw_id) {
            return Some(error_response(
                Value::Null,
                INVALID_REQUEST,
                r#""id" must be a string, number, or null"#,
                None,
            ));
        }
    }
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return finish(
            id,
            Err(rpc_error(INVALID_REQUEST, r#""jsonrpc" must be "2.0""#)),
        );
    }
    let Some(method) = req.get("method").and_then(|m| m.as_str()) else {
        return finish(id, Err(rpc_error(INVALID_REQUEST, "missing method")));
    };
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    let outcome = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {
                "tools": { "listChanged": false },
                "prompts": { "listChanged": false }
            },
            "serverInfo": { "name": "augmem", "version": env!("CARGO_PKG_VERSION") }
            ,"instructions": "Recall relevant project memory before saving. Follow the tool schema; cite authoritative sources, preserve history and access restrictions, and never save credentials or unsupported claims. The server assigns registered agent and record IDs and timestamps. Confidence is null when unknown. Require a positive native save receipt."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => tools_list(),
        "tools/call" => tools_call(store, runtime, &params),
        "prompts/list" => prompts_list(store, &params),
        "prompts/get" => prompts_get(store, &params),
        "memory_save"
        | "memory_query"
        | "memory_export_envelope"
        | "memory_import_envelope"
        | "lineage_commit"
        | "tag_add"
        | "tag_members"
        | "tag_of"
        | "file_ingest"
        | "lineage_log"
        | "lineage_survey"
        | "eureka_pass"
        | "sleep_cycle"
        | "verify_battery" => dispatch_legacy(store, method, &params),
        other => Err(rpc_error(
            METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        )),
    };
    finish(id, outcome)
}

fn bind_trusted_principal() {
    crate::acl::reset();
    if !crate::acl::enabled() {
        return;
    }
    let ctx = match crate::encode::env_any(&["AUGMEM_MCP_PRINCIPAL", "SUBSTRATE_MCP_PRINCIPAL"]) {
        Some(value) => match crate::acl::Requester::parse_header(&value) {
            Ok(requester) => crate::acl::Ctx::Header(requester),
            Err(_) => crate::acl::Ctx::Bad("invalid trusted MCP principal configuration"),
        },
        None => crate::acl::Ctx::Bad(
            "trusted MCP principal configuration is required when ACL is enabled",
        ),
    };
    crate::acl::set_current(ctx);
}

fn reserved_auth_argument(p: &Value) -> bool {
    [
        "principal",
        "owner",
        "owner_space",
        "space",
        "sub",
        "role",
        "org",
    ]
    .iter()
    .any(|key| p.get(*key).is_some())
}

fn authorize_method(method: &str, p: &Value) -> Result<(), RpcError> {
    if reserved_auth_argument(p) {
        return Err(rpc_error(
            INVALID_PARAMS,
            "principal and ownership claims are transport configuration, not method arguments",
        ));
    }
    if !crate::acl::enabled() {
        return Ok(());
    }
    match crate::acl::current() {
        crate::acl::Ctx::Header(r) if r.authenticated => {
            if r.is_operator()
                || matches!(
                    method,
                    "memory_context"
                        | "memory_open"
                        | "memory_query"
                        | "memory_save"
                        | "scripted_tools_list"
                        | "prompts/list"
                        | "prompts/get"
                )
            {
                Ok(())
            } else {
                Err(rpc_error(
                    -32003,
                    "operator principal required for this method when AUGMEM_ACL=1",
                ))
            }
        }
        _ => Err(rpc_error(
            -32003,
            "a valid trusted MCP principal is required when ACL is enabled",
        )),
    }
}

fn dispatch_legacy(store: &Arc<Mutex<Store>>, method: &str, p: &Value) -> Result<Value, RpcError> {
    authorize_method(method, p)?;
    match method {
        "memory_save" => memory_save(store, p),
        "memory_query" => memory_query(store, p),
        "memory_export_envelope" => memory_export_envelope(store, p),
        "memory_import_envelope" => memory_import_envelope(store, p),
        "lineage_commit" => lineage_commit(store, p),
        "tag_add" => tag_add(store, p),
        "tag_members" => tag_members(store, p),
        "tag_of" => tag_of(store, p),
        "file_ingest" => file_ingest(store, p),
        "lineage_log" => lineage_log(store, p),
        "lineage_survey" => lineage_survey(store, p),
        "eureka_pass" => eureka_pass(store, p),
        "sleep_cycle" => sleep_cycle(store, p),
        "verify_battery" => verify_battery(store, p),
        _ => Err(rpc_error(
            METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
        )),
    }
}

/// MCP tool hints are literal booleans on each tool object. All four are
/// explicit because clients treat an omitted hint as the spec default, which
/// does not match these handlers.
///
/// `memory_context` is not read-only: `/context` records the session trail
/// (on unless `SUBSTRATE_SESSION_TRAIL=0`) when `session_id` is set, and when
/// `SUBSTRATE_RECALL_FEEDBACK=1` it queues a side-ledger fold. Those effects
/// are additive. The nodes table is not deleted or replaced, and a repeat is
/// not a no-op (the trail's last-seen time moves, and feedback appends another
/// delivery). Nothing leaves the local store.
///
/// `memory_query` only builds an in-memory index and reads nodes.
///
/// `memory_save` allocates new ids and commits a new document. The same
/// arguments create another record. It does not delete or replace an existing
/// one, and encoding stays in-process.
fn tools_list() -> Result<Value, RpcError> {
    if crate::acl::enabled()
        && !matches!(crate::acl::current(), crate::acl::Ctx::Header(ref r) if r.authenticated)
    {
        return Ok(json!({"tools":[]}));
    }
    let mut tools = vec![
        json!({"name":"memory_open","description":"Read one accessible record in UTF-8 pages. Pass next_cursor to continue.","inputSchema":{"type":"object","properties":{"id":{"type":["integer","string"]},"cursor":{"type":"string"}},"required":["id"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"memory_context","description":"Native context retrieval using the same scoped V2/V3 context pipeline as HTTP /context.","inputSchema":{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":16384},"k":{"type":"integer","minimum":1,"maximum":32},"ns":{"type":"string"},"project_id":{"type":"string"},"exclude_ns":{"type":"string"},"render":{"type":"string","enum":["v2","v3"]},"budget_bytes":{"type":"integer","minimum":512,"maximum":32768},"session_id":{"type":"string"},"brief_id":{"type":"string"},"must_recall":{"type":"string"},"shown":{"type":"string"}},"required":["query"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"memory_query","description":"Legacy lexical BM25 query with judged results. This is not equivalent to memory_context or the V3 context pipeline.","inputSchema":{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":16384},"limit":{"type":"integer","minimum":1,"maximum":100},"p_floor":{"type":"number","minimum":0.0,"maximum":1.0},"ns":{"type":"string"},"project_id":{"type":"string"}},"required":["query"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"memory_save","description":"Save one memory node in the caller's configured ACL space; writes are stamped from trusted transport principal configuration.","inputSchema":{"type":"object","properties":{"namespace":{"type":"string","minLength":1},"content":{"type":"string","minLength":1},"mem_type":{"type":"string","description":"Writer classification: episodic, semantic, decision, rule, trait, observation, event, system_status or unknown; unrecognized labels remain unknown."},"type":{"type":"string","description":"Ingest-compatible alias for mem_type; conflicting values are rejected."},"importance":{"type":"number","minimum":0.0,"maximum":1.0},"memory_record":crate::memory_record::input_schema()},"required":["namespace","content"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"memory_bootstrap","description":"Return a deterministic zero-LLM session-start priming packet: pinned rules, active non-superseded decisions, synced repository wikis/skills/git digests, and recent lessons.","inputSchema":{"type":"object","properties":{"project_id":{"type":"string"},"k":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"memory_decide","description":"Save a binding decision in the `decisions` namespace after running a deterministic conflict guard against active decisions. List every conflicting decision ID in `supersedes`. The legacy force flag cannot bypass this check.","inputSchema":{"type":"object","properties":{"content":{"type":"string","minLength":1},"project_id":{"type":"string"},"supersedes":{"type":"array","items":{"type":"integer","minimum":1}},"force":{"type":"boolean"}},"required":["content"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"memory_pin","description":"Save a permanent standing rule in the `pinned` namespace (idempotent on exact content match).","inputSchema":{"type":"object","properties":{"content":{"type":"string","minLength":1},"project_id":{"type":"string"}},"required":["content"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"memory_board","description":"Run the deterministic zero-LLM Memory Invariants Board (store integrity, secret hygiene without exposing values, decision conflict audit, duplicate health, wiki coverage, encryption posture).","inputSchema":{"type":"object","properties":{"project_id":{"type":"string"}},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"memory_upkeep","description":"Run deterministic zero-LLM memory upkeep: links Supersedes decision chains and reversibly demotes exact duplicate records to on-demand reach without deleting history or touching pinned/skills.","inputSchema":{"type":"object","properties":{"project_id":{"type":"string"},"dry_run":{"type":"boolean"}},"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"memory_dm","description":"Send or read caller-attributed cross-agent asynchronous messages in dm/<recipient> with SHA-256 content receipts (action: send | inbox).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["send","inbox"]},"to":{"type":"string","minLength":1},"from":{"type":"string"},"message":{"type":"string"},"project_id":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["action","to"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"memory_handoff","description":"Save a structured cross-session handoff packet into handoffs/<topic> with summary and next steps.","inputSchema":{"type":"object","properties":{"topic":{"type":"string","minLength":1},"from":{"type":"string","minLength":1},"summary":{"type":"string","minLength":1},"next_steps":{"type":"string"},"project_id":{"type":"string"}},"required":["topic","from","summary"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"memory_rate","description":"Reversible auto-learning recall rating loop (op: rate | inspect | undo | reset). Logs verdict (useful | wrong | stale | irrelevant) plus optional correct_id in feedback/ratings and gently nudges ranking importance without editing record text.","inputSchema":{"type":"object","properties":{"op":{"type":"string","enum":["rate","inspect","undo","reset"]},"record_id":{"type":"integer","minimum":1},"verdict":{"type":"string","enum":["useful","wrong","stale","irrelevant"]},"correct_id":{"type":"integer","minimum":1},"rating_id":{"type":"integer","minimum":1},"note":{"type":"string"},"project_id":{"type":"string"}},"required":["op"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"memory_sync_repo","description":"Index a local Git repository's Markdown docs, SKILL.md playbooks, and recent git commit digests into wiki/<slug>, skills/<slug>, and git/<slug> with heading breadcrumbs, content-hash deduplication, and inline secret guards (zero LLM calls).","inputSchema":{"type":"object","properties":{"path":{"type":"string","minLength":1},"name":{"type":"string"},"project_id":{"type":"string"},"core_only":{"type":"boolean"},"git_log_limit":{"type":"integer","minimum":0,"maximum":200},"dry_run":{"type":"boolean"}},"required":["path"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"scripted_tools_list","description":"List all 22 deterministic (no model calls) scripted tools for statistics, evaluation, and debugging (or return the full input schema for one named tool).","inputSchema":{"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"scripted_tools_run","description":"Execute one deterministic (no model calls) scripted tool (e.g. falsify, paired_delta, ab_ci, mde, stats, mirror, debug.replay, debug.diagnose, debug.autopsy) returning exact results and SHA-256 receipts.","inputSchema":{"type":"object","properties":{"op":{"type":"string","minLength":1},"args":{"type":"object"},"root":{"type":"string"}},"required":["op"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
    ];
    if configured_augvault_socket().is_some() {
        tools.push(augvault::vault_use_schema());
    }
    tools.retain(|t| authorize_method(t["name"].as_str().unwrap_or(""), &json!({})).is_ok());
    Ok(json!({"tools":tools}))
}

fn configured_augvault_socket() -> Option<String> {
    std::env::var("AUGVAULT_SOCKET")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn tools_call(
    store: &Arc<Mutex<Store>>,
    runtime: Option<&crate::wire::RetrievalRuntime>,
    p: &Value,
) -> Result<Value, RpcError> {
    let name = p
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "tools/call requires a tool name"))?;
    let mut args = p.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return Err(rpc_error(
            INVALID_PARAMS,
            "tool arguments must be an object",
        ));
    }
    validate_tool_arguments(name, &args)?;
    if matches!(
        name,
        "memory_context"
            | "memory_query"
            | "memory_decide"
            | "memory_bootstrap"
            | "memory_board"
            | "memory_upkeep"
            | "memory_pin"
            | "memory_sync_repo"
            | "memory_rate"
            | "memory_dm"
            | "memory_handoff"
    ) && args.get("project_id").is_none()
    {
        if let Ok(p) = std::env::var("AUGMEM_PROJECT") {
            if !p.trim().is_empty() {
                args["project_id"] = json!(p);
            }
        }
    }
    let mut skill_notice: Option<String> = None;
    let result = match name {
        "memory_open" => {
            authorize_method(name, &args)?;
            let id = args["id"]
                .as_u64()
                .or_else(|| {
                    let s = args["id"].as_str()?;
                    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| s.parse::<u64>().ok())
                        .flatten()
                })
                .ok_or_else(|| rpc_error(INVALID_PARAMS, "invalid record id"))?;
            let st = lock(store);
            let n = st
                .get_node(id)
                .map_err(|_| rpc_error(INTERNAL_ERROR, "record read failed"))?
                .filter(|n| {
                    n.is_live()
                        && (!crate::acl::enabled()
                            || crate::acl::active()
                                .is_some_and(|r| crate::acl::can_read_in(&st, &r, n)))
                })
                .ok_or_else(|| rpc_error(INVALID_PARAMS, "record unavailable"))?;
            let content = &n.content;
            let start = match args.get("cursor") {
                None => 0,
                Some(c) => c
                    .as_str()
                    .and_then(|v| v.strip_prefix(&format!("{id}:")))
                    .and_then(|v| {
                        (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| v.parse::<usize>().ok())
                            .flatten()
                    })
                    .filter(|&i| content.is_char_boundary(i))
                    .ok_or_else(|| rpc_error(INVALID_PARAMS, "invalid page cursor"))?,
            };
            let end = content.floor_char_boundary(start.saturating_add(4096).min(content.len()));
            let next = (end < content.len()).then(|| format!("{id}:{end}"));
            json!({"id":id,"namespace":n.namespace,"content":&content[start..end],"offset_bytes":start,"total_bytes":content.len(),"next_cursor":next,"complete":next.is_none()})
        }
        "memory_context" => {
            authorize_method(name, &args)?;
            let runtime = runtime
                .ok_or_else(|| rpc_error(-32000, "native retrieval runtime is unavailable"))?;
            let (status, mut body) = runtime.context(&args);
            if status != 200 {
                return Ok(tool_result(body, true));
            }
            skill_notice = attach_skill_hints(store, &args, &mut body)?;
            body
        }
        "memory_query" => {
            let body = dispatch_legacy(store, name, &args)?;
            skill_notice = body
                .get("skill_notice")
                .and_then(Value::as_str)
                .map(str::to_owned);
            body
        }
        "memory_save" => dispatch_legacy(store, name, &args)?,
        "memory_bootstrap" => {
            authorize_method(name, &args)?;
            let pid = args.get("project_id").and_then(Value::as_str);
            let k = args.get("k").and_then(Value::as_u64).unwrap_or(50) as usize;
            let st = lock(store);
            let pkt = crate::governance::bootstrap(&st, pid, k)
                .map_err(|e| rpc_error(INTERNAL_ERROR, e))?;
            serde_json::to_value(&pkt)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize bootstrap: {e}")))?
        }
        "memory_decide" => {
            authorize_method(name, &args)?;
            let content = str_param(&args, "content")?;
            let project_id = args
                .get("project_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let supersedes = args
                .get("supersedes")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_u64).collect::<Vec<u64>>())
                .unwrap_or_default();
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mut st = lock(store);
            let out = crate::governance::decide(
                &mut st,
                &crate::governance::DecideRequest {
                    content,
                    project_id,
                    supersedes,
                    force,
                },
            )
            .map_err(|e| rpc_error(INVALID_PARAMS, e))?;
            serde_json::to_value(&out)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize decide: {e}")))?
        }
        "memory_pin" => {
            authorize_method(name, &args)?;
            let content = str_param(&args, "content")?;
            let pid = args.get("project_id").and_then(Value::as_str);
            let mut st = lock(store);
            let out = crate::governance::pin_rule(&mut st, &content, pid)
                .map_err(|e| rpc_error(INVALID_PARAMS, e))?;
            serde_json::to_value(&out)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize pin: {e}")))?
        }
        "memory_board" => {
            authorize_method(name, &args)?;
            let pid = args.get("project_id").and_then(Value::as_str);
            let st = lock(store);
            let store_path_opt = st.snapshot_path();
            let rep = crate::governance::run_board(&st, store_path_opt.as_deref(), pid)
                .map_err(|e| rpc_error(INTERNAL_ERROR, e))?;
            serde_json::to_value(&rep)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize board: {e}")))?
        }
        "memory_upkeep" => {
            authorize_method(name, &args)?;
            let pid = args.get("project_id").and_then(Value::as_str);
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rep = {
                let mut st = lock(store);
                crate::governance::upkeep(&mut st, pid, dry_run)
                    .map_err(|e| rpc_error(INTERNAL_ERROR, e))?
            };
            if !dry_run && crate::recall_feedback::feedback_enabled() {
                let _ = crate::recall_feedback::fold_pending(store);
            }
            serde_json::to_value(&rep)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize upkeep: {e}")))?
        }
        "memory_dm" => {
            authorize_method(name, &args)?;
            let action = str_param(&args, "action")?;
            let to = str_param(&args, "to")?;
            let pid = args.get("project_id").and_then(Value::as_str);
            match action.as_str() {
                "send" => {
                    let configured = std::env::var("AUGMEM_MCP_AGENT_ID").ok();
                    let supplied = args.get("from").and_then(Value::as_str);
                    if configured.is_some()
                        && supplied.is_some()
                        && configured.as_deref() != supplied
                    {
                        return Err(rpc_error(
                            INVALID_PARAMS,
                            "sender differs from configured agent",
                        ));
                    }
                    let from = configured.as_deref().or(supplied).unwrap_or("mcp-agent");
                    let message = str_param(&args, "message")?;
                    let mut st = lock(store);
                    let out = crate::governance::dm_send(&mut st, &to, from, &message, pid)
                        .map_err(|e| rpc_error(INVALID_PARAMS, e))?;
                    serde_json::to_value(&out)
                        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize dm: {e}")))?
                }
                "inbox" => {
                    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
                    let st = lock(store);
                    let rows = crate::governance::dm_inbox(&st, &to, pid, limit)
                        .map_err(|e| rpc_error(INTERNAL_ERROR, e))?;
                    json!({"to": to, "messages": rows})
                }
                _ => {
                    return Err(rpc_error(
                        INVALID_PARAMS,
                        "memory_dm action must be 'send' or 'inbox'",
                    ))
                }
            }
        }
        "memory_handoff" => {
            authorize_method(name, &args)?;
            let topic = str_param(&args, "topic")?;
            let from = str_param(&args, "from")?;
            let summary = str_param(&args, "summary")?;
            let next_steps = args.get("next_steps").and_then(Value::as_str).unwrap_or("");
            let pid = args.get("project_id").and_then(Value::as_str);
            let mut st = lock(store);
            let out =
                crate::governance::handoff_save(&mut st, &topic, &from, &summary, next_steps, pid)
                    .map_err(|e| rpc_error(INVALID_PARAMS, e))?;
            serde_json::to_value(&out)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize handoff: {e}")))?
        }
        "memory_rate" => {
            authorize_method(name, &args)?;
            let req = crate::governance::RateRequest {
                op: str_param(&args, "op")?,
                record_id: args.get("record_id").and_then(Value::as_u64),
                verdict: args
                    .get("verdict")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                correct_id: args.get("correct_id").and_then(Value::as_u64),
                rating_id: args.get("rating_id").and_then(Value::as_u64),
                note: args.get("note").and_then(Value::as_str).map(str::to_owned),
                project_id: args
                    .get("project_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            };
            let mut st = lock(store);
            let out = crate::governance::rate_memory(&mut st, &req)
                .map_err(|e| rpc_error(INVALID_PARAMS, e))?;
            serde_json::to_value(&out)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize rate: {e}")))?
        }
        "memory_sync_repo" => {
            authorize_method(name, &args)?;
            let path = str_param(&args, "path")?;
            let allowed_roots = configured_mcp_roots().ok_or_else(|| {
                rpc_error(
                    INVALID_PARAMS,
                    "memory_sync_repo over MCP requires server-configured --mcp-root or AUGMEM_MCP_ROOT",
                )
            })?;
            let checked = resolve_within_mcp_roots(&path, &allowed_roots, "memory_sync_repo path")?;
            let opts = crate::wiki_sync::SyncRepoOptions {
                source: checked.to_string_lossy().into_owned(),
                name: args.get("name").and_then(Value::as_str).map(str::to_owned),
                project_id: args
                    .get("project_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                core_only: args
                    .get("core_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                git_log_limit: args
                    .get("git_log_limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(20) as usize,
                dry_run: args
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                allow_remote_https: false,
            };
            let mut st = lock(store);
            let rep = crate::wiki_sync::sync_repo(&mut st, &opts)
                .map_err(|e| rpc_error(INVALID_PARAMS, e))?;
            serde_json::to_value(&rep)
                .map_err(|e| rpc_error(INTERNAL_ERROR, format!("serialize sync_repo: {e}")))?
        }
        "scripted_tools_list" => {
            authorize_method(name, &args)?;
            if let Some(tool_name) = args.get("name").and_then(Value::as_str) {
                match crate::scripted_tools::registry::schema(tool_name) {
                    Some(sch) => json!({"name": tool_name, "schema": sch}),
                    None => {
                        return Err(rpc_error(
                            INVALID_PARAMS,
                            format!("unknown scripted tool: {tool_name}"),
                        ));
                    }
                }
            } else {
                json!({"tools": crate::scripted_tools::registry::list()})
            }
        }
        "scripted_tools_run" => {
            authorize_method(name, &args)?;
            let op = str_param(&args, "op")?;
            let tool_args = args.get("args").cloned().unwrap_or_else(|| json!({}));
            let configured = configured_mcp_roots();
            let roots: Vec<std::path::PathBuf> = match args.get("root").and_then(Value::as_str) {
                Some(requested) => {
                    let allowed = configured.ok_or_else(|| {
                        rpc_error(
                            INVALID_PARAMS,
                            "scripted_tools_run file-path root requires server-configured --mcp-root or AUGMEM_MCP_ROOT",
                        )
                    })?;
                    let checked =
                        resolve_within_mcp_roots(requested, &allowed, "scripted_tools_run root")?;
                    vec![checked]
                }
                None => configured.unwrap_or_default(),
            };
            let ctx = crate::scripted_tools::tools::Ctx::new(&roots);
            let who = crate::scripted_tools::st_ops::Caller::lead();
            match crate::scripted_tools::registry::run(&op, &tool_args, &who, &ctx) {
                Ok(run) => json!({
                    "ok": true,
                    "op": run.op,
                    "result": run.result,
                    "receipt": run.receipt,
                }),
                Err(err) => {
                    return Ok(tool_result(
                        json!({
                            "ok": false,
                            "op": op,
                            "code": err.code(),
                            "error": err.detail(),
                        }),
                        true,
                    ));
                }
            }
        }
        "vault_use" => {
            authorize_method(name, &args)?;
            let sock = configured_augvault_socket()
                .ok_or_else(|| rpc_error(INVALID_PARAMS, "unknown tool: vault_use"))?;
            let client = augvault::VaultIpcClient::new(sock);
            match augvault::handle_vault_use_jsonrpc(&client, &args) {
                Ok(val) => val,
                Err(err) => {
                    return Ok(tool_result(
                        json!({
                            "ok": false,
                            "status": err.status_code(),
                            "code": err.code_str(),
                            "error": err.to_string(),
                        }),
                        true,
                    ));
                }
            }
        }
        _ => return Err(rpc_error(INVALID_PARAMS, format!("unknown tool: {name}"))),
    };
    Ok(tool_result_with_notice(
        result,
        false,
        skill_notice.as_deref(),
    ))
}

fn validate_tool_arguments(name: &str, args: &Value) -> Result<(), RpcError> {
    let object = args
        .as_object()
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "tool arguments must be an object"))?;
    let (allowed, required): (&[&str], &[&str]) = match name {
        "memory_open" => (&["id", "cursor"], &["id"]),
        "memory_context" => (
            &[
                "query",
                "k",
                "ns",
                "project_id",
                "exclude_ns",
                "render",
                "budget_bytes",
                "session_id",
                "brief_id",
                "must_recall",
                "shown",
            ],
            &["query"],
        ),
        "memory_query" => (
            &["query", "limit", "p_floor", "ns", "project_id"],
            &["query"],
        ),
        "memory_save" => (
            &[
                "namespace",
                "content",
                "importance",
                "mem_type",
                "type",
                "memory_record",
            ],
            &["namespace", "content"],
        ),
        "memory_bootstrap" => (&["project_id", "k"], &[]),
        "memory_decide" => (
            &["content", "project_id", "supersedes", "force"],
            &["content"],
        ),
        "memory_pin" => (&["content", "project_id"], &["content"]),
        "memory_board" => (&["project_id"], &[]),
        "memory_upkeep" => (&["project_id", "dry_run"], &[]),
        "memory_dm" => (
            &["action", "to", "from", "message", "project_id", "limit"],
            &["action", "to"],
        ),
        "memory_handoff" => (
            &["topic", "from", "summary", "next_steps", "project_id"],
            &["topic", "from", "summary"],
        ),
        "memory_rate" => (
            &[
                "op",
                "record_id",
                "verdict",
                "correct_id",
                "rating_id",
                "note",
                "project_id",
            ],
            &["op"],
        ),
        "memory_sync_repo" => (
            &[
                "path",
                "name",
                "project_id",
                "core_only",
                "git_log_limit",
                "dry_run",
            ],
            &["path"],
        ),
        "scripted_tools_list" => (&["name"], &[]),
        "scripted_tools_run" => (&["op", "args", "root"], &["op"]),
        "vault_use" => {
            if configured_augvault_socket().is_none() {
                return Err(rpc_error(INVALID_PARAMS, "unknown tool: vault_use"));
            }
            (
                &[
                    "cred_id",
                    "action",
                    "method",
                    "url",
                    "headers",
                    "body",
                    "timeout_ms",
                    "target_dir",
                    "ttl_secs",
                ],
                &["cred_id", "action"],
            )
        }
        _ => return Err(rpc_error(INVALID_PARAMS, format!("unknown tool: {name}"))),
    };
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(rpc_error(
            INVALID_PARAMS,
            format!("unsupported {name} argument: {key}"),
        ));
    }
    for key in required {
        if !object.contains_key(*key) {
            return Err(rpc_error(INVALID_PARAMS, format!("{name} requires {key}")));
        }
    }
    for key in [
        "query",
        "namespace",
        "content",
        "ns",
        "project_id",
        "exclude_ns",
        "render",
        "session_id",
        "brief_id",
        "must_recall",
        "shown",
        "mem_type",
        "type",
        "path",
        "name",
        "action",
        "to",
        "from",
        "message",
        "topic",
        "summary",
        "next_steps",
        "op",
        "root",
        "verdict",
        "note",
    ] {
        if let Some(value) = object.get(key) {
            if !value.is_string() {
                return Err(rpc_error(INVALID_PARAMS, format!("{key} must be a string")));
            }
        }
    }
    for key in ["force", "dry_run", "core_only"] {
        if let Some(value) = object.get(key) {
            if !value.is_boolean() {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    format!("{key} must be a boolean"),
                ));
            }
        }
    }
    if let Some(value) = object.get("git_log_limit") {
        match value.as_u64() {
            Some(n) if n <= 200 => {}
            _ => {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    "git_log_limit must be an integer in 0..=200",
                ))
            }
        }
    }
    if name == "memory_bootstrap" {
        if let Some(value) = object.get("k") {
            match value.as_u64() {
                Some(n) if (1..=200).contains(&n) => {}
                _ => return Err(rpc_error(INVALID_PARAMS, "k must be an integer in 1..=200")),
            }
        }
    }
    if let Some(value) = object.get("supersedes") {
        let Some(arr) = value.as_array() else {
            return Err(rpc_error(
                INVALID_PARAMS,
                "supersedes must be an array of positive integers",
            ));
        };
        for item in arr {
            match item.as_u64() {
                Some(n) if n >= 1 => {}
                _ => {
                    return Err(rpc_error(
                        INVALID_PARAMS,
                        "supersedes elements must be integers >= 1",
                    ))
                }
            }
        }
    }
    for key in ["record_id", "correct_id", "rating_id"] {
        if let Some(value) = object.get(key) {
            match value.as_u64() {
                Some(n) if n >= 1 => {}
                _ => {
                    return Err(rpc_error(
                        INVALID_PARAMS,
                        format!("{key} must be a positive integer >= 1"),
                    ))
                }
            }
        }
    }
    if name == "scripted_tools_run" {
        if let Some(value) = object.get("args") {
            if !value.is_object() {
                return Err(rpc_error(INVALID_PARAMS, "args must be a JSON object"));
            }
        }
    }
    if name == "memory_dm" {
        if let Some(act) = object.get("action").and_then(Value::as_str) {
            if act != "send" && act != "inbox" {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    "memory_dm action must be 'send' or 'inbox'",
                ));
            }
        }
    }
    if let Some(value) = object.get("query") {
        let query = value.as_str().unwrap_or_default();
        if query.trim().is_empty() || query.len() > 16_384 {
            return Err(rpc_error(
                INVALID_PARAMS,
                "query must be 1..16384 UTF-8 bytes",
            ));
        }
    }
    if name == "memory_save"
        && object
            .get("namespace")
            .and_then(Value::as_str)
            .is_some_and(str::is_empty)
    {
        return Err(rpc_error(INVALID_PARAMS, "namespace must not be empty"));
    }
    if let Some(value) = object.get("limit") {
        match value.as_u64() {
            Some(n) if (1..=MAX_QUERY_LIMIT as u64).contains(&n) => {}
            _ => {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    "limit must be an integer in 1..100",
                ))
            }
        }
    }
    if let Some(value) = object.get("p_floor") {
        match value.as_f64() {
            Some(n) if (0.0..=1.0).contains(&n) => {}
            _ => {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    "p_floor must be a number in 0..1",
                ))
            }
        }
    }
    if let Some(value) = object.get("importance") {
        match value.as_f64() {
            Some(n) if (0.0..=1.0).contains(&n) => {}
            _ => {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    "importance must be a number in 0..1",
                ))
            }
        }
    }
    Ok(())
}

fn tool_result(value: Value, is_error: bool) -> Value {
    tool_result_with_notice(value, is_error, None)
}

fn tool_result_with_notice(value: Value, is_error: bool, notice: Option<&str>) -> Value {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "null".to_owned());
    let mut content = vec![json!({"type":"text","text":text})];
    if let Some(extra) = notice.filter(|s| !s.is_empty()) {
        content.push(json!({"type":"text","text":extra}));
    }
    json!({"content":content,"structuredContent":value,"isError":is_error})
}

fn attach_skill_hints(
    store: &Arc<Mutex<Store>>,
    args: &Value,
    body: &mut Value,
) -> Result<Option<String>, RpcError> {
    let Some(query) = args.get("query").and_then(Value::as_str) else {
        return Ok(None);
    };
    let project_scope = args.get("project_id").and_then(Value::as_str);
    let ns_scope = args.get("ns").and_then(Value::as_str);
    let st = lock(store);
    if crate::governance::vector_status(&st).is_ok_and(|v| v.status == "VIOLATED") {
        body["notice"] = json!(crate::governance::ERA_NOTICE);
    }
    let hits = crate::skills::match_store_skills(&st, query, project_scope, ns_scope)
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("skill match failed: {e}")))?;
    let Some(notice) = crate::skills::format_skill_hints(&hits) else {
        return Ok(None);
    };
    let hint_lines: Vec<String> = hits
        .iter()
        .map(crate::skills::SkillHit::format_hint)
        .collect();
    if let Some(obj) = body.as_object_mut() {
        obj.insert("skill_hints".to_owned(), json!(hint_lines));
        obj.insert("skill_notice".to_owned(), json!(notice));
    }
    Ok(Some(notice))
}

fn prompts_list(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    authorize_method("prompts/list", p)?;
    let st = lock(store);
    let skills = crate::skills::list_skills_all(&st)
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("skill list failed: {e}")))?;
    let slug_counts = crate::skills::skill_slug_counts(&skills);
    let prompts: Vec<Value> = skills
        .into_iter()
        .map(|s| {
            let pname = crate::skills::prompt_name_for_record(&s, &slug_counts);
            json!({
                "name": pname,
                "description": s.description,
                "arguments": [
                    {
                        "name": "task",
                        "description": "Optional task context to pair with this skill.",
                        "required": false
                    },
                    {
                        "name": "project_id",
                        "description": "Optional project scope when multiple projects define the same skill slug.",
                        "required": false
                    }
                ]
            })
        })
        .collect();
    Ok(json!({ "prompts": prompts }))
}

fn prompts_get(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    authorize_method("prompts/get", p)?;
    let prompt_name = p
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "prompts/get requires a prompt name"))?;
    let (slug, name_project) = crate::skills::parse_prompt_name(prompt_name).ok_or_else(|| {
        rpc_error(
            INVALID_PARAMS,
            format!("unknown skill prompt: {prompt_name}"),
        )
    })?;
    let (task_arg, arg_project) = match p.get("arguments") {
        None | Some(Value::Null) => (None, None),
        Some(Value::Object(map)) => {
            let task = match map.get("task") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(rpc_error(
                        INVALID_PARAMS,
                        "prompts/get argument task must be a string",
                    ))
                }
            };
            let proj = match map.get("project_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(rpc_error(
                        INVALID_PARAMS,
                        "prompts/get argument project_id must be a string",
                    ))
                }
            };
            (task, proj)
        }
        Some(_) => {
            return Err(rpc_error(
                INVALID_PARAMS,
                "prompts/get arguments must be an object",
            ))
        }
    };
    let effective_project = name_project.as_deref().or(arg_project);
    let st = lock(store);
    let skill = crate::skills::get_skill_by_prompt(&st, &slug, effective_project)
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("skill lookup failed: {e}")))?
        .ok_or_else(|| {
            rpc_error(
                INVALID_PARAMS,
                format!("skill prompt not found: {prompt_name}"),
            )
        })?;
    let rendered = crate::skills::render_skill_prompt_text(&skill, task_arg);
    Ok(json!({
        "description": skill.description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": rendered
                }
            }
        ]
    }))
}

/// `memory_save {namespace, content, importance?, mem_type?, type?} -> {id}`.
///
/// Writes through the engine's real write path -- `alloc_ids` -> `Node::new`
/// -> `put_document` (chunk-at-write, same geometry as ingest) -> `commit` --
/// so an MCP-saved row is indistinguishable from an ingested one: content-
/// hashed, titled, classed `memory`, ambient by the membership rule. The
/// actor comes from the trusted principal when ACL is enabled and is "mcp"
/// otherwise; provenance is a field, not an inference.
fn memory_save(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let namespace = str_param(p, "namespace")?;
    let content = str_param(p, "content")?;
    if content.trim().is_empty() {
        return Err(rpc_error(INVALID_PARAMS, "content must be non-empty"));
    }
    let mem_type =
        node::MemType::from_save_request(p).map_err(|error| rpc_error(INVALID_PARAMS, error))?;
    let importance = node::parse_save_importance(p.get("importance"))
        .map_err(|error| rpc_error(INVALID_PARAMS, error))?;
    let memory_record = crate::memory_record::parse(p.get("memory_record"), mem_type, &content)
        .map_err(|error| rpc_error(INVALID_PARAMS, error))?;
    if let Some(record) = &memory_record {
        let binding = crate::encode::env_any(&["AUGMEM_MCP_AGENT_ID", "SUBSTRATE_MCP_AGENT_ID"])
            .ok_or_else(|| {
                rpc_error(
                    -32003,
                    "trusted MCP agent binding is required for structured writes",
                )
            })?;
        if !crate::memory_record::valid_agent_id(&binding) || record.source_agent != binding {
            return Err(rpc_error(
                -32003,
                "structured source_agent disagrees with trusted MCP transport binding",
            ));
        }
    }
    let now = unix_now();
    // A poisoned lock means a previous request panicked mid-write; the store's
    // commit boundary (LMDB) is what protects the data, so we take the guard
    // rather than kill the loop.
    let mut st = lock(store);
    let id = st.alloc_ids(1);
    let mut n = Node::new(
        id,
        derive_title(&content),
        &content,
        &namespace,
        node::Class::Memory,
        crate::acl::active()
            .map(|r| r.subject)
            .unwrap_or_else(|| "mcp".to_owned()),
        now,
    );
    n.importance = importance;
    n.mem_type = mem_type;
    n.memory_record = memory_record;
    crate::acl::stamp_new_node(&mut n, p).map_err(|(status, body)| {
        rpc_error(
            -32003,
            format!(
                "ACL write denied ({status}): {}",
                body["error"].as_str().unwrap_or("request refused")
            ),
        )
    })?;
    let receipt = st
        .put_document(&n, ChunkGeometry::default(), now)
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("write failed: {e}")))?;
    // Zero-config hybrid MCP: when Nomic weights are configured or auto-discovered,
    // embed the newly saved node(s) so `memory_context` immediately serves dense+BM25.
    // Fails open to lexical-only if model weights are absent.
    let encoded = try_encode_mcp_saved(&mut st, &receipt);
    st.commit()
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("commit failed: {e}")))?;
    Ok(save_reply(id, encoded))
}

enum SaveEncoding {
    Complete,
    Partial { missing: usize, total: usize },
    EraMismatch { existing: String, active: String },
    Lexical,
}

fn verify_non_symlink_mcp_dir(p: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut cursor = std::path::PathBuf::new();
    for comp in p.components() {
        cursor.push(comp.as_os_str());
        let cm = std::fs::symlink_metadata(&cursor).ok()?;
        if cm.file_type().is_symlink() && !crate::augmemdb::is_macos_system_root_symlink(&cursor) {
            return None;
        }
    }
    let meta = std::fs::symlink_metadata(p).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(p)
            .ok()?;
    }
    let canon = std::fs::canonicalize(p).ok()?;
    if canon.is_dir() && canon.parent().is_some() {
        Some(canon)
    } else {
        None
    }
}

fn configured_mcp_roots() -> Option<Vec<std::path::PathBuf>> {
    let raw = std::env::var_os("AUGMEM_MCP_ROOT")?;
    let mut out = Vec::new();
    for entry in std::env::split_paths(&raw) {
        if entry.as_os_str().is_empty() {
            continue;
        }
        if let Some(canon) = verify_non_symlink_mcp_dir(&entry) {
            out.push(canon);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn resolve_within_mcp_roots(
    requested: &str,
    allowed_roots: &[std::path::PathBuf],
    label: &str,
) -> Result<std::path::PathBuf, RpcError> {
    let trimmed = requested.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(rpc_error(
            INVALID_PARAMS,
            format!("{label} must be non-empty"),
        ));
    }
    let p = std::path::Path::new(trimmed);
    let Some(canon) = verify_non_symlink_mcp_dir(p) else {
        return Err(rpc_error(
            INVALID_PARAMS,
            format!("{label} must be a real non-symlink directory"),
        ));
    };
    if let Some(matched_root) = allowed_roots.iter().find(|root| canon.starts_with(root)) {
        if let Ok(rel) = p.strip_prefix(matched_root) {
            let mut cursor = matched_root.clone();
            for comp in rel.components() {
                cursor.push(comp.as_os_str());
                if std::fs::symlink_metadata(&cursor).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(rpc_error(
                        INVALID_PARAMS,
                        format!("{label} must not traverse symlinks"),
                    ));
                }
            }
        }
        Ok(canon)
    } else {
        Err(rpc_error(
            INVALID_PARAMS,
            format!("{label} is outside server-configured AUGMEM_MCP_ROOT"),
        ))
    }
}

fn save_reply(id: u64, result: Result<SaveEncoding, String>) -> Value {
    let retry = "With the models installed and the store closed, run augmem encode --store PATH --only-missing.";
    match result {
        Ok(SaveEncoding::Complete) => json!({
            "id": id, "encoding": "complete", "notice": "Saved and encoded for semantic search."
        }),
        Ok(SaveEncoding::Partial { missing, total }) => json!({
            "id": id, "encoding": "partial", "unencoded_chunks": missing,
            "notice": format!("Saved. {missing} of {total} chunks lack a vector. {retry}")
        }),
        Ok(SaveEncoding::EraMismatch { existing, active }) => json!({
            "id": id,
            "encoding": "lexical",
            "era_mismatch": { "existing": existing, "active": active },
            "notice": format!(
                "Saved for lexical search without mixing vector eras (store uses era {existing}, active encoder is {active}; e.g. upgrading from v0.4 without the bundled LoRA adapter). Run `augmem encode --store PATH --force` once to upgrade existing vectors, or set AUGMEM_NO_ADAPTER=1 to keep the previous era."
            )
        }),
        outcome => {
            let mut reply = json!({
                "id": id, "encoding": "lexical",
                "notice": format!("Saved words-only. Run scripts/fetch-models.sh from the release directory to install models. {retry}")
            });
            if let Err(detail) = outcome {
                reply["encoding_error"] = json!(detail);
            }
            reply
        }
    }
}

static MCP_ENCODER: std::sync::OnceLock<Mutex<Option<Box<dyn crate::encode::Encoder>>>> =
    std::sync::OnceLock::new();

fn try_encode_mcp_saved(
    st: &mut Store,
    receipt: &crate::store::WriteReceipt,
) -> Result<SaveEncoding, String> {
    let choice = crate::encode::EncoderChoice::from_env();
    if choice != crate::encode::EncoderChoice::Nomic
        || !choice.spec().is_some_and(|s| s.onnx_path().is_file())
    {
        return Ok(SaveEncoding::Lexical);
    }
    let cell = MCP_ENCODER.get_or_init(|| Mutex::new(None));
    let mut guard = cell
        .lock()
        .map_err(|_| "encoder lock unavailable".to_string())?;
    if guard.is_none() {
        let producer = format!("augmem/{} mcp-save", env!("CARGO_PKG_VERSION"));
        *guard = crate::encode::open_encoder(choice, &producer, &crate::encode::now_utc())
            .map_err(|e| format!("could not open encoder: {e}"))?;
    }
    let Some(enc) = guard.as_mut() else {
        return Ok(SaveEncoding::Lexical);
    };
    let result = encode_saved_targets(st, receipt, enc.as_mut());
    if result.is_err() {
        *guard = None;
    }
    result
}

fn encode_saved_targets(
    st: &mut Store,
    receipt: &crate::store::WriteReceipt,
    enc: &mut dyn crate::encode::Encoder,
) -> Result<SaveEncoding, String> {
    let targets = if receipt.chunk_ids.is_empty() {
        std::slice::from_ref(&receipt.parent_id)
    } else {
        receipt.chunk_ids.as_slice()
    };
    let nodes: Vec<Node> = targets
        .iter()
        .filter_map(|id| st.get_node(*id).ok().flatten())
        .collect();
    if nodes.is_empty() {
        return Ok(SaveEncoding::Lexical);
    }
    let active_era_id = enc.era().id();
    // Guard against mixed-era store poisoning (e.g. a v0.4 store encoded without the
    // bundled LoRA adapter opened by v0.5 which auto-discovers the adapter). Keep the
    // newly saved record lexical-only instead of mixing incompatible vector geometries.
    let mut existing_other_era: Option<crate::encode::EraId> = None;
    let _ = st.for_each_node(&mut |node| {
        if let Some(ref rep) = node.representation {
            if rep.era() != active_era_id {
                existing_other_era = Some(rep.era());
                return false;
            }
        }
        true
    });
    if let Some(existing) = existing_other_era {
        return Ok(SaveEncoding::EraMismatch {
            existing: existing.to_string(),
            active: active_era_id.to_string(),
        });
    }
    let texts: Vec<String> = nodes
        .iter()
        .map(|node| {
            crate::encode::EncoderEra::doc_text(&node.title, &node.namespace, &node.content)
        })
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let reps = enc
        .encode(&refs)
        .map_err(|e| format!("could not encode saved chunks: {e}"))?;
    if reps.len() != nodes.len() {
        return Err("encoder returned an unexpected number of vectors".into());
    }
    let era = enc.era();
    let era_key = crate::encode::era_table_key(era.id());
    if st
        .get_raw("meta", &era_key)
        .map_err(|e| format!("could not read encoder era: {e}"))?
        .is_none()
    {
        st.put_raw("meta", &era_key, era.canonical().as_bytes())
            .map_err(|e| format!("could not write encoder era: {e}"))?;
    }
    let mut written = 0;
    for (mut node, rep) in nodes.into_iter().zip(reps) {
        node.representation = Some(rep);
        if st.put_node(&node).is_ok() {
            written += 1;
        }
    }
    Ok(if written == targets.len() {
        SaveEncoding::Complete
    } else if written == 0 {
        SaveEncoding::Lexical
    } else {
        SaveEncoding::Partial {
            missing: targets.len() - written,
            total: targets.len(),
        }
    })
}

/// `memory_query {query, limit?} -> {results: [...]}` over the REAL ranker
/// (see the module header: Index::build + query_parents, the `query` subcommand's
/// own lane; not a placeholder scan). Returns PARENTS per SPEC 3.2 -- a chunk
/// competes as itself and is reported as its document.
fn memory_query(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let query = str_param(p, "query")?;
    let limit = match p.get("limit") {
        None => DEFAULT_QUERY_LIMIT,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| rpc_error(INVALID_PARAMS, "limit must be a positive integer"))?;
            if n == 0 {
                return Err(rpc_error(INVALID_PARAMS, "limit must be >= 1"));
            }
            (n as usize).min(MAX_QUERY_LIMIT)
        }
    };
    // JUDGE-GATED SERVING (I-14 consumer 1): every emitted hit carries the
    // judge's P(this content answers) + tier. Optional p_floor filters by
    // calibrated probability instead of a raw score floor -- the abstention
    // cliff becomes a curve. Default 0.0 = emit everything, judged.
    let p_floor = p.get("p_floor").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
    let st = lock(store);
    let idx = Index::build(&st)
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("index build failed: {e}")))?;
    let ns_scope = p.get("ns").and_then(Value::as_str);
    let ns_filter = ns_scope
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let project_scope = p.get("project_id").and_then(Value::as_str);
    let project_filter = normalize_query_project_scope(project_scope);
    // ACL and explicit ns/project_id scope filtering precede truncation,
    // judging, and returned hit diagnostics. BM25's corpus-wide lexical
    // statistics can still depend on hidden rows, so this does not claim score
    // independence from the rest of the corpus.
    let mut hits = crate::acl::retain_hits(
        &st,
        idx.query_parents(&query, MAX_QUERY_LIMIT, Weights::default()),
    );
    if ns_filter.is_some() || project_filter.is_some() {
        hits.retain(|(id, _)| {
            let Ok(Some(node)) = st.get_node(*id) else {
                return false;
            };
            if let Some(prefix) = ns_filter {
                let ns_ok = node.namespace == prefix
                    || node
                        .namespace
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/'));
                if !ns_ok {
                    return false;
                }
            }
            if let Some(scope_key) = project_filter.as_deref() {
                let proj_ok = match &node.organization {
                    Some(org) => org.project_id() == scope_key,
                    None => true,
                };
                if !proj_ok {
                    return false;
                }
            }
            true
        });
    }
    hits.truncate(limit);
    let judge = Judge::new();
    let top = hits.first().map(|(_, s)| *s as f32).unwrap_or(0.0);
    let second = hits.get(1).map(|(_, s)| *s as f32).unwrap_or(0.0);
    let mut results = Vec::with_capacity(hits.len());
    for (rank, (id, score)) in hits.iter().enumerate() {
        if let Ok(Some(n)) = st.get_node(*id) {
            let ctx = JudgeContext {
                bm25_score: *score as f32,
                bm25_margin: if rank == 0 { top - second } else { 0.0 },
                lane_agreement: 1.0, // single lexical lane today; each new lane adds a vote
                importance: n.importance,
                coherence: crate::coherence::latest_report(&st)
                    .map(|r| r.bounded as f32)
                    .unwrap_or(0.5),
            };
            let js = judge.judge(&query, &n.content, &ctx);
            if js.p < p_floor {
                continue; // judge-gated abstention
            }
            results.push(json!({
                "id": n.id,
                "score": score,
                "p": js.p,
                "tier": format!("{:?}", js.tier),
                "namespace": n.namespace,
                "title": n.title,
                "content": n.content,
            }));
        }
    }
    let skill_hits = crate::skills::match_store_skills(&st, &query, project_scope, ns_scope)
        .map_err(|e| rpc_error(INTERNAL_ERROR, format!("skill match failed: {e}")))?;
    let mut payload = json!({ "lane": "lexical-bm25", "judged": true, "results": results });
    if crate::governance::vector_status(&st).is_ok_and(|v| v.status == "VIOLATED") {
        payload["notice"] = json!(crate::governance::ERA_NOTICE);
    }
    if let Some(notice) = crate::skills::format_skill_hints(&skill_hits) {
        let hint_lines: Vec<String> = skill_hits
            .iter()
            .map(crate::skills::SkillHit::format_hint)
            .collect();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("skill_hints".to_owned(), json!(hint_lines));
            obj.insert("skill_notice".to_owned(), json!(notice));
        }
    }
    Ok(payload)
}

fn normalize_query_project_scope(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    let stripped = match trimmed.get(..8) {
        Some(prefix) if prefix.eq_ignore_ascii_case("project:") => trimmed[8..].trim(),
        _ => trimmed,
    };
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("global") {
        return None;
    }
    let slug = if let Some(rest) = stripped.strip_prefix("projects.") {
        rest.split('.').next().unwrap_or(rest).trim()
    } else {
        stripped
    };
    if slug.is_empty() {
        None
    } else {
        Some(slug.to_owned())
    }
}

// ---- envelope federation ----------

/// `memory_export_envelope {namespace_prefix?, content_id?} -> {count, envelopes}`.
///
/// The replication interface's EXPORT side, surfaced over MCP. Produces store-independent
/// semantic envelopes for every live node matching the filter, via `envelope::envelope_from_node`
/// -- the same exporter `apply_envelope` round-trips against, so MCP and
/// library consumers cannot drift. Envelopes carry NO source-native ids,
/// vectors or topology columns; `content_id` (the blake3 hex) is how the
/// caller refers to a specific content, never a row id.
fn memory_export_envelope(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    for name in ["namespace_prefix", "content_id"] {
        if let Some(v) = p.get(name) {
            if !v.is_string() {
                return Err(rpc_error(
                    INVALID_PARAMS,
                    format!("param {name} must be a string"),
                ));
            }
        }
    }
    if let Some(c) = p.get("content_id") {
        let c = c.as_str().unwrap();
        if c.trim().is_empty() || c.chars().count() > crate::envelope::MAX_CONTENT_ID_CHARS {
            return Err(rpc_error(
                INVALID_PARAMS,
                format!(
                    "content_id must be 1..{} characters",
                    crate::envelope::MAX_CONTENT_ID_CHARS
                ),
            ));
        }
    }
    let ns_prefix = p.get("namespace_prefix").and_then(|v| v.as_str());
    let content_id = p.get("content_id").and_then(|v| v.as_str());

    let st = lock(store);
    let mut exported: Vec<crate::envelope::SemanticEnvelope> = Vec::new();
    st.for_each_node(&mut |n| {
        // Only live rows replicate. A superseded or invalidated row is
        // source-local history, not meaning to federate.
        if !n.is_live() {
            return true;
        }
        if let Some(pre) = ns_prefix {
            if !n.namespace.starts_with(pre) {
                return true;
            }
        }
        let env = crate::envelope::envelope_from_node(&n);
        if let Some(cid) = content_id {
            if env.metadata.content_id.as_deref() != Some(cid) {
                return true;
            }
        }
        exported.push(env);
        true
    })
    .map_err(|e| rpc_error(INTERNAL_ERROR, format!("store scan failed: {e}")))?;
    let envelopes: Vec<Value> = exported
        .iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| {
            rpc_error(
                INTERNAL_ERROR,
                format!("envelope serialization failed: {e}"),
            )
        })?;
    Ok(json!({ "count": envelopes.len(), "envelopes": envelopes }))
}

/// `memory_import_envelope {envelope} -> {id}`.
///
/// The receiver's INGEST side: validate, allocate a
/// DESTINATION id, map the access restriction to a class, write through
/// `put_node` (complements stamped destination-side, atomically). A poisoned
/// envelope is INVALID_PARAMS and consumes no id.
fn memory_import_envelope(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let raw = p
        .get("envelope")
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "missing required param: envelope"))?;
    let env: crate::envelope::SemanticEnvelope =
        serde_json::from_value(raw.clone()).map_err(|e| {
            rpc_error(
                INVALID_PARAMS,
                format!("envelope is not a valid semantic envelope: {e}"),
            )
        })?;
    let now = unix_now();
    let mut st = lock(store);
    crate::envelope::apply_envelope(&mut st, &env, now)
        .map(|id| json!({ "id": id }))
        .map_err(|e| match e {
            crate::envelope::EnvelopeError::Invalid(msg) => rpc_error(INVALID_PARAMS, msg),
            crate::envelope::EnvelopeError::Store(se) => {
                rpc_error(INTERNAL_ERROR, format!("write failed: {se}"))
            }
        })
}

// ---- plumbing -----------------------------------------------------------

struct RpcError {
    code: i32,
    message: String,
}

fn rpc_error(code: i32, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
    }
}

/// `None` means notification: executed, never answered. (Notifications with
/// errors are also silent -- spec silence, not swallowed evidence: the method
/// ran and its effects are on the store.)
fn finish(id: Option<Value>, outcome: Result<Value, RpcError>) -> Option<String> {
    match (id, outcome) {
        (Some(id), Ok(result)) => {
            Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string())
        }
        (Some(id), Err(e)) => Some(error_response(id, e.code, &e.message, None)),
        (None, _) => None,
    }
}

fn error_response(id: Value, code: i32, message: &str, data: Option<Value>) -> String {
    let mut err = json!({ "code": code, "message": message });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": err }).to_string()
}

fn str_param(p: &Value, name: &str) -> Result<String, RpcError> {
    match p.get(name) {
        None => Err(rpc_error(
            INVALID_PARAMS,
            format!("missing required param: {name}"),
        )),
        Some(v) => v
            .as_str()
            .map(String::from)
            .ok_or_else(|| rpc_error(INVALID_PARAMS, format!("param {name} must be a string"))),
    }
}

/// The store requires a title (D8: a row that cannot be named cannot be
/// audited). MCP callers give content, not titles, so the title is DERIVED,
/// deterministically, from the first non-empty line -- never invented.
/// Delegates to `envelope::derive_title` so both writers title identically.
fn derive_title(content: &str) -> String {
    crate::envelope::derive_title(content)
}

fn lock(store: &Arc<Mutex<Store>>) -> std::sync::MutexGuard<'_, Store> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// ENGINE SCRIPTED TOOLS: the whole engine, MCP-reachable. Every capability with a CLI subcommand now has a wire tool
// — agents on ANY surface can drive augmem's memory engine: commit lineage, mine eureka, run
// a sleep cycle, verify integrity, and watch which floor is serving.
// ---------------------------------------------------------------------------

fn now_i64() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod native_tools_tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(name: &str) -> (PathBuf, Arc<Mutex<Store>>) {
        let dir =
            std::env::temp_dir().join(format!("augmem-mcp-tools-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, 1).unwrap();
        (dir, Arc::new(Mutex::new(store)))
    }

    #[test]
    fn save_reports_an_unreadable_chunk_and_counts_all_targets() {
        let (dir, store) = fixture("partial-encoding");
        let mut st = lock(&store);
        let id = st.alloc_ids(1);
        let node = Node::new(
            id,
            "fixture",
            "A copper finch nested.",
            "test",
            node::Class::Memory,
            "test",
            1,
        );
        let mut receipt = st.put_document(&node, ChunkGeometry::default(), 1).unwrap();
        let mut encoder = crate::encode::HashEncoder::new(8);
        let report = |st: &mut Store,
                      receipt: &crate::store::WriteReceipt,
                      enc: &mut crate::encode::HashEncoder| {
            save_reply(id, encode_saved_targets(st, receipt, enc))
        };
        st.commit().unwrap();
        let mut read_only = Store::open_native_readonly_file(&st.snapshot_path().unwrap()).unwrap();
        let failed = report(&mut read_only, &receipt, &mut encoder);
        assert_eq!(failed["encoding"], "lexical");
        assert!(failed["encoding_error"]
            .as_str()
            .unwrap()
            .contains("write encoder era"));
        drop(read_only);
        assert_eq!(
            report(&mut st, &receipt, &mut encoder)["encoding"],
            "complete"
        );
        receipt.chunk_ids = vec![id, u64::MAX];
        assert!(st.get_node(u64::MAX).unwrap().is_none());
        let reply = report(&mut st, &receipt, &mut encoder);
        assert_eq!(reply["encoding"], "partial");
        assert_eq!(reply["unencoded_chunks"], 1);
        assert!(reply["notice"].as_str().unwrap().contains("--only-missing"));
        receipt.chunk_ids = vec![u64::MAX];
        assert_eq!(
            report(&mut st, &receipt, &mut encoder)["encoding"],
            "lexical"
        );
        drop(st);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn save_refuses_mixed_era_poisoning_and_keeps_index_buildable() {
        let (dir, store) = fixture("era-mismatch-guard");
        let mut st = lock(&store);
        let id1 = st.alloc_ids(1);
        let n1 = Node::new(
            id1,
            "v04-doc",
            "Existing v0.4 memory encoded under prior era.",
            "test",
            node::Class::Memory,
            "test",
            1,
        );
        let r1 = st.put_document(&n1, ChunkGeometry::default(), 1).unwrap();
        let mut enc_old = crate::encode::HashEncoder::new(8);
        let rep1 = save_reply(id1, encode_saved_targets(&mut st, &r1, &mut enc_old));
        assert_eq!(rep1["encoding"], "complete");
        st.commit().unwrap();

        // Now save a second document using a DIFFERENT encoder era (simulating v0.5 auto-adapter).
        let id2 = st.alloc_ids(1);
        let n2 = Node::new(
            id2,
            "v05-doc",
            "New v0.5 memory saved before re-encoding store.",
            "test",
            node::Class::Memory,
            "test",
            2,
        );
        let r2 = st.put_document(&n2, ChunkGeometry::default(), 2).unwrap();
        let mut enc_new = crate::encode::HashEncoder::new(16);
        let check =
            crate::governance::check_eras(&st, || Some(crate::encode::Encoder::era_id(&enc_new)))
                .unwrap();
        assert_eq!(check.status, "VIOLATED");
        assert!(check.summary.contains("augmem encode --force"));
        let rep2 = save_reply(id2, encode_saved_targets(&mut st, &r2, &mut enc_new));
        assert_eq!(rep2["encoding"], "lexical");
        assert!(
            rep2.get("era_mismatch").is_some(),
            "expected era_mismatch: {rep2}"
        );
        assert!(
            rep2["notice"]
                .as_str()
                .unwrap()
                .contains("AUGMEM_NO_ADAPTER=1"),
            "notice must explain upgrade/opt-out: {rep2}"
        );
        st.commit().unwrap();

        // Store must remain 100% buildable (no MIXED-ERA STORE poisoning).
        let ix =
            crate::index::Index::build(&st).expect("index build must succeed without MixedEra");
        assert!(ix.era().is_some());
        drop(st);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn response(
        st: &Arc<Mutex<Store>>,
        runtime: &crate::wire::RetrievalRuntime,
        request: Value,
    ) -> Value {
        let line = request.to_string();
        let raw = handle_line_with_runtime(st, runtime, &line).expect("request response");
        serde_json::from_str(&raw).unwrap()
    }

    fn wait_context(st: &Arc<Mutex<Store>>, runtime: &crate::wire::RetrievalRuntime) -> Value {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let v = response(
                st,
                runtime,
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_context","arguments":{"query":"mcp parity violet heron","k":2,"render":"v3","budget_bytes":2048}}}),
            );
            if v["result"]["isError"] != true {
                return v;
            }
            assert!(
                std::time::Instant::now() < end,
                "runtime never became ready: {v}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn tools_list_and_call_use_shared_context_runtime_and_legacy_tools_are_distinguished() {
        crate::acl::set_test_override(Some(false));
        crate::acl::reset();
        let (dir, st) = fixture("shared-runtime");
        {
            let mut store = st.lock().unwrap();
            let n = Node::new(
                1,
                "parity fixture",
                "mcp parity violet heron shared retrieval",
                "project/mcp-parity",
                node::Class::Memory,
                "fixture",
                unix_now(),
            );
            store.put_node(&n).unwrap();
            store.commit().unwrap();
        }
        let runtime = crate::wire::RetrievalRuntime::new(Arc::clone(&st));
        let listed = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        );
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 15);
        let legacy = tools.iter().find(|t| t["name"] == "memory_query").unwrap();
        assert!(legacy["description"]
            .as_str()
            .unwrap()
            .contains("not equivalent"));
        let invalid_budget = runtime.context(&json!({"query":"violet heron","budget_bytes":511}));
        assert_eq!(
            invalid_budget.0, 400,
            "out-of-schema budgets must not be silently clamped"
        );
        let invalid_k = runtime.context(&json!({"query":"violet heron","k":33}));
        assert_eq!(invalid_k.0, 400, "out-of-schema k must be refused");
        let v = wait_context(&st, &runtime);
        let body = &v["result"]["structuredContent"];
        assert_eq!(body["ids"], json!([1]));
        assert_eq!(body["source_refs"][0]["id"], 1);
        assert!(body["context"]
            .as_str()
            .unwrap()
            .contains("mcp parity violet heron"));
        assert!(body["context_v3"]
            .as_str()
            .unwrap()
            .contains("mcp parity violet heron"));
        assert!(body["v3_delivery"]["rendered_bytes"].as_u64().unwrap() <= 2048);
        crate::acl::set_test_override(None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tools_list_advertises_four_boolean_hints_on_every_tool() {
        crate::acl::set_test_override(Some(false));
        crate::acl::reset();
        let (dir, st) = fixture("tool-hints");
        let runtime = crate::wire::RetrievalRuntime::new(Arc::clone(&st));
        let listed = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        );
        let tools = listed["result"]["tools"].as_array().unwrap();
        let expect = [
            ("memory_context", false, false, false, false),
            ("memory_open", true, false, true, false),
            ("memory_query", true, false, true, false),
            ("memory_save", false, false, false, false),
            ("memory_bootstrap", true, false, true, false),
            ("memory_decide", false, false, false, false),
            ("memory_pin", false, false, true, false),
            ("memory_board", true, false, true, false),
            ("memory_upkeep", false, false, true, false),
            ("memory_dm", false, false, false, false),
            ("memory_handoff", false, false, false, false),
            ("memory_rate", false, false, false, false),
            ("memory_sync_repo", false, false, true, false),
            ("scripted_tools_list", true, false, true, false),
            ("scripted_tools_run", true, false, true, false),
        ];
        assert_eq!(tools.len(), expect.len());
        for (name, read_only, destructive, idempotent, open_world) in expect {
            let tool = tools
                .iter()
                .find(|t| t["name"] == name)
                .unwrap_or_else(|| panic!("missing tool {name}"));
            let hints = &tool["annotations"];
            for key in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(
                    hints[key].is_boolean(),
                    "{name}.{key} must be a boolean, got {}",
                    hints[key]
                );
            }
            assert_eq!(hints["readOnlyHint"], read_only, "{name} readOnlyHint");
            assert_eq!(
                hints["destructiveHint"], destructive,
                "{name} destructiveHint"
            );
            assert_eq!(hints["idempotentHint"], idempotent, "{name} idempotentHint");
            assert_eq!(hints["openWorldHint"], open_world, "{name} openWorldHint");
        }
        crate::acl::set_test_override(None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tool_annotations_are_literal_objects_beside_each_tool() {
        let src = include_str!("mcp.rs");
        let cases = [
            (
                "\"name\":\"memory_context\"",
                "\"name\":\"memory_query\"",
                [
                    "\"readOnlyHint\":false",
                    "\"destructiveHint\":false",
                    "\"idempotentHint\":false",
                    "\"openWorldHint\":false",
                ],
            ),
            (
                "\"name\":\"memory_query\"",
                "\"name\":\"memory_save\"",
                [
                    "\"readOnlyHint\":true",
                    "\"destructiveHint\":false",
                    "\"idempotentHint\":true",
                    "\"openWorldHint\":false",
                ],
            ),
            (
                "\"name\":\"memory_save\"",
                "fn configured_augvault_socket",
                [
                    "\"readOnlyHint\":false",
                    "\"destructiveHint\":false",
                    "\"idempotentHint\":false",
                    "\"openWorldHint\":false",
                ],
            ),
        ];
        for (start, end, keys) in cases {
            let i = src.find(start).unwrap_or_else(|| panic!("missing {start}"));
            let rest = &src[i + start.len()..];
            let j = rest.find(end).unwrap_or_else(|| panic!("missing {end}"));
            let body: String = rest[..j].chars().filter(|c| !c.is_whitespace()).collect();
            let at = body
                .find("\"annotations\":{")
                .unwrap_or_else(|| panic!("{start} has no annotations object"));
            let annotations = &body[at..];
            for key in keys {
                assert!(
                    annotations.contains(key),
                    "{start} annotations missing {key}"
                );
            }
        }
    }

    #[test]
    fn tools_call_enforces_advertised_schema_without_changing_legacy_dispatch() {
        crate::acl::set_test_override(Some(false));
        crate::acl::reset();
        let (dir, st) = fixture("tool-schema");
        let runtime = crate::wire::RetrievalRuntime::new(Arc::clone(&st));
        let cases = [
            ("memory_query", json!({"query":"schema check","limit":0})),
            ("memory_query", json!({"query":"schema check","limit":101})),
            (
                "memory_query",
                json!({"query":"schema check","p_floor":"0.5"}),
            ),
            (
                "memory_query",
                json!({"query":"schema check","surprise":true}),
            ),
            ("memory_query", json!({"query":42})),
            (
                "memory_save",
                json!({"namespace":"project/schema","content":"valid text","importance":1.1}),
            ),
            (
                "memory_save",
                json!({"namespace":"project/schema","content":"valid text","acl_read":["*"]}),
            ),
            (
                "memory_save",
                json!({"namespace":"project/schema","content":false}),
            ),
        ];
        for (index, (name, arguments)) in cases.into_iter().enumerate() {
            let response = response(
                &st,
                &runtime,
                json!({"jsonrpc":"2.0","id":index,"method":"tools/call","params":{"name":name,"arguments":arguments}}),
            );
            assert_eq!(
                response["error"]["code"], INVALID_PARAMS,
                "tool {name} accepted invalid arguments: {response}"
            );
        }
        let direct_legacy = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":20,"method":"memory_query","params":{"query":"schema check","limit":101}}),
        );
        assert!(
            direct_legacy["error"].is_null(),
            "legacy direct method keeps its historical upper clamp: {direct_legacy}"
        );
        crate::acl::set_test_override(None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn acl_member_is_transport_bound_filters_legacy_query_and_cannot_spoof_operator() {
        crate::acl::set_test_override(Some(true));
        let (dir, st) = fixture("acl-scope");
        {
            let mut store = st.lock().unwrap();
            let mut a = Node::new(
                1,
                "alpha",
                "shared mcp scoped violet",
                "project/alpha",
                node::Class::Memory,
                "fixture",
                unix_now(),
            );
            a.owner_space = Some("alpha".into());
            let mut b = Node::new(
                2,
                "beta",
                "shared mcp scoped violet",
                "project/beta",
                node::Class::Memory,
                "fixture",
                unix_now(),
            );
            b.owner_space = Some("beta".into());
            store.put_node(&a).unwrap();
            store.put_node(&b).unwrap();
            store.commit().unwrap();
        }
        crate::acl::set_current(crate::acl::Ctx::Header(
            crate::acl::Requester::parse_header("space=alpha; sub=user:alice; role=member")
                .unwrap(),
        ));
        let runtime = crate::wire::RetrievalRuntime::new(Arc::clone(&st));
        let visible = tools_list().unwrap_or_else(|_| panic!("member tool list"));
        let tools = visible["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "memory_open"));
        assert!(!tools.iter().any(|t| t["name"] == "memory_sync_repo"));
        for id in [1, 2] {
            let page = response(
                &st,
                &runtime,
                json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_open","arguments":{"id":id}}}),
            );
            assert_eq!(
                page["result"]["structuredContent"]["id"].as_u64(),
                (id == 1).then_some(1),
                "{page}"
            );
        }
        let mut query = json!({"jsonrpc":"2.0","id":1,"method":"memory_query","params":{"query":"shared mcp scoped violet","limit":6}});
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let result = loop {
            let raw = handle_line_with_runtime(&st, &runtime, &query.to_string()).unwrap();
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["error"].is_null() {
                break v;
            }
            assert!(std::time::Instant::now() < end, "index unavailable: {v}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        for row in result["result"]["results"].as_array().unwrap() {
            assert_eq!(row["namespace"], "project/alpha");
        }
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let context = loop {
            let (status, body) = runtime.context(&json!({"query":"shared mcp scoped violet","k":6,"render":"v3","budget_bytes":2048}));
            if status == 200 {
                break body;
            }
            assert!(
                std::time::Instant::now() < end,
                "context runtime unavailable: {status} {body}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(!context["ids"].as_array().unwrap().contains(&json!(2)));
        assert!(context["ids"].as_array().unwrap().contains(&json!(1)));
        query["id"] = json!(2);
        query["method"] = json!("tools/call");
        query["params"] = json!({"name":"memory_context","arguments":{"query":"shared mcp scoped violet","owner":true}});
        let spoof = response(&st, &runtime, query);
        assert_eq!(spoof["error"]["code"], INVALID_PARAMS);
        let saved = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":5,"method":"memory_save","params":{"namespace":"project/alpha","content":"alpha scoped MCP write","importance":0.7}}),
        );
        assert!(
            saved["error"].is_null(),
            "member write should be stamped into its own space: {saved}"
        );
        let saved_id = saved["result"]["id"].as_u64().unwrap();
        let saved_node = st.lock().unwrap().get_node(saved_id).unwrap().unwrap();
        assert_eq!(saved_node.owner_space.as_deref(), Some("alpha"));
        assert_eq!(saved_node.actor, "user:alice");
        let rejected_save = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":6,"method":"memory_save","params":{"namespace":"project/alpha","content":"spoofed owner write","owner":true}}),
        );
        assert_eq!(rejected_save["error"]["code"], INVALID_PARAMS);
        let denied = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":3,"method":"eureka_pass","params":{}}),
        );
        assert_eq!(denied["error"]["code"], -32003);
        // Under AUGMEM_ACL=1, non-operator members MUST be blocked (-32003) from
        // store-wide governance, sync, scripted-tool execution, and vault tools.
        for (idx, (tool, args)) in [
            ("memory_bootstrap", json!({})),
            ("memory_decide", json!({"content": "cross-space write"})),
            ("memory_pin", json!({"content": "cross-space pin"})),
            ("memory_board", json!({})),
            ("memory_upkeep", json!({"dry_run": true})),
            ("memory_dm", json!({"action": "inbox", "to": "alpha"})),
            (
                "memory_handoff",
                json!({"topic": "x", "from": "alice", "summary": "s", "next_steps": "n"}),
            ),
            (
                "memory_rate",
                json!({"op": "rate", "record_id": 2, "verdict": "useful"}),
            ),
            ("memory_sync_repo", json!({"path": "/tmp"})),
            ("scripted_tools_run", json!({"op": "stats", "args": {}})),
        ]
        .into_iter()
        .enumerate()
        {
            let res = response(
                &st,
                &runtime,
                json!({"jsonrpc":"2.0","id":30 + idx,"method":"tools/call","params":{"name":tool,"arguments":args}}),
            );
            assert_eq!(
                res["error"]["code"], -32003,
                "non-operator ACL member must be denied {tool}: {res}"
            );
        }
        crate::acl::reset();
        let hidden_tools = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":7,"method":"tools/list"}),
        );
        assert_eq!(hidden_tools["result"]["tools"], json!([]));
        let no_principal = response(
            &st,
            &runtime,
            json!({"jsonrpc":"2.0","id":4,"method":"memory_query","params":{"query":"violet"}}),
        );
        assert_eq!(
            no_principal["error"]["code"], -32003,
            "ACL-on MCP must not inherit the HTTP headerless-owner default"
        );
        crate::acl::set_test_override(None);
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn lineage_commit(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let node_id = p
        .get("node_id")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_error(-32602, "lineage_commit: node_id (u64) required"))?;
    let branch = p
        .get("branch")
        .and_then(|v| v.as_str())
        .unwrap_or("main")
        .to_string();
    let summary = p
        .get("summary")
        .and_then(|v| v.as_str())
        .ok_or_else(|| rpc_error(-32602, "lineage_commit: summary required"))?
        .to_string();
    let author = p
        .get("author")
        .and_then(|v| v.as_str())
        .unwrap_or("agent:mcp")
        .to_string();
    let mut st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::lineage::commit(&mut st, node_id, &branch, &summary, &author, now_i64())
        .map(|id| json!({ "commit_id": id, "branch": branch }))
        .map_err(|e| rpc_error(-32000, format!("lineage_commit: {e}")))
}

fn lineage_log(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let branch = p
        .get("branch")
        .and_then(|v| v.as_str())
        .unwrap_or("main")
        .to_string();
    let limit = p.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
    let st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::lineage::log(&st, &branch, limit)
        .map(|log| {
            json!(log
                .iter()
                .map(|c| json!({
                    "id": c.id, "node_id": c.node_id, "summary": c.summary,
                    "branch": c.branch, "ts": c.ts,
                }))
                .collect::<Vec<_>>())
        })
        .map_err(|e| rpc_error(-32000, format!("lineage_log: {e}")))
}

fn lineage_survey(store: &Arc<Mutex<Store>>, _p: &Value) -> Result<Value, RpcError> {
    let st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::lineage::survey(&st, now_i64())
        .map(|s| serde_json::to_value(&s).unwrap_or(Value::Null))
        .map_err(|e| rpc_error(-32000, format!("lineage_survey: {e}")))
}

fn eureka_pass(store: &Arc<Mutex<Store>>, _p: &Value) -> Result<Value, RpcError> {
    let mut st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::eureka::pass(&mut st, now_i64())
        .map(|r| serde_json::to_value(&r).unwrap_or(Value::Null))
        .map_err(|e| rpc_error(-32000, format!("eureka_pass: {e}")))
}

fn sleep_cycle(store: &Arc<Mutex<Store>>, _p: &Value) -> Result<Value, RpcError> {
    let mut st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    let mut sched = crate::sleep::SleepScheduler::default();
    let r = sched
        .run_cycle(&mut st, now_i64())
        .map_err(|e| rpc_error(-32000, format!("sleep_cycle: {e}")))?;
    Ok(serde_json::to_value(&r).unwrap_or(Value::Null))
}

fn verify_battery(_store: &Arc<Mutex<Store>>, _p: &Value) -> Result<Value, RpcError> {
    // verify::run() exercises scratch stores end-to-end (corruption injection
    // included); it does not need the live handle.
    let r = crate::verify::run();
    Ok(json!({
        "ok": r.ok(),
        "passed": r.passed(),
        "total": r.checks.len(),
        "summary": r.summary(),
    }))
}

fn tag_add(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let node_id = p
        .get("node_id")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_error(-32602, "tag_add: node_id (u64) required"))?;
    let tag = p
        .get("tag")
        .and_then(|v| v.as_str())
        .ok_or_else(|| rpc_error(-32602, "tag_add: tag required"))?;
    let mut st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::tagsfiles::tag_node(&mut st, node_id, tag)
        .map(|ok| json!({ "ok": ok }))
        .map_err(|e| rpc_error(-32000, format!("tag_add: {e}")))
}

fn tag_members(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let tag = p
        .get("tag")
        .and_then(|v| v.as_str())
        .ok_or_else(|| rpc_error(-32602, "tag_members: tag required"))?;
    let st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::tagsfiles::nodes_with_tag(&st, tag)
        .map(|ids| json!({ "tag": tag, "nodes": ids }))
        .map_err(|e| rpc_error(-32000, format!("tag_members: {e}")))
}

fn tag_of(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let node_id = p
        .get("node_id")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_error(-32602, "tag_of: node_id (u64) required"))?;
    let st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::tagsfiles::tags_of_node(&st, node_id)
        .map(|t| json!({ "node_id": node_id, "tags": t }))
        .map_err(|e| rpc_error(-32000, format!("tag_of: {e}")))
}

fn file_ingest(store: &Arc<Mutex<Store>>, p: &Value) -> Result<Value, RpcError> {
    let path = p
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| rpc_error(-32602, "file_ingest: path required"))?;
    let mut st = store
        .lock()
        .map_err(|_| rpc_error(-32000, "store poisoned"))?;
    crate::tagsfiles::ingest_file_manifest(&mut st, std::path::Path::new(path), now_i64())
        .map(|id| json!({ "manifest_id": id }))
        .map_err(|e| rpc_error(-32000, format!("file_ingest: {e}")))
}
