//! 0013 — PROJECT CORE INITIAL SETUP (W1-P1.5).
//!
//! The missing seam: `block/propose` requires an already-existing core head,
//! so a scope with no core block has NO governed HTTP create. This module adds
//! exactly one additive route:
//!
//! ```text
//! POST /block/setup   (SUBSTRATE_BLOCKS=1 AND SUBSTRATE_BLOCK_SETUP=1; else 404)
//! ```
//!
//!   * actor is session/ACL-derived (`user:*` owner-mode only). Signed-mode
//!     (approver key configured) and non-owner principals are refused (403).
//!   * Creates the locked core head ONLY when none exists. An existing
//!     different core is NEVER overwritten or unlocked — the caller is told
//!     to use the existing curated propose/decide path (409 existing_core).
//!   * Normal Class::Memory + BlockMeta + LOCKS/blocks table + rev semantics
//!     via the existing `stage_head` (the same sealed-commit path the builder
//!     uses), so supersession/locks/readback are inherited, not reinvented.
//!   * scope must be `project/<stockProjectID>`; organization must carry the
//!     exact tenant UUID + project id; navigation is validated by the real
//!     `ProjectNavigation` parser (absolute /path or HTTPS only).
//!   * Writer metadata: the Console writer must be REGISTERED in the current
//!     fleet registry (verified against `registry.json` like build_agent);
//!     the server derives `source_agent` from that registry entry — never
//!     from the request. Provenance is the SERVER-supplied real owner
//!     statement reference; confidence is numeric 1.0 (owner-confirmed).
//!   * Required stable `idempotency_key` (1..128 bytes): retrying with the
//!     same key returns the SAME head id/rev/content hash — durably, even
//!     after other head changes. A same key with a DIFFERENT request hash is
//!     a 409 idempotency_conflict.
//!   * Budget: native hard budget (default 800 tokens, max 1000) — overflow
//!     is a 413 error, never a truncation.
//!   * Typed known sections only: northstar, components, roadmap,
//!     achievements, blockers, links. Empty optional sections are stored as
//!     EMPTY — completed facts are never invented.
//!
//! Flag-gated additivity: without the flags the route does not exist and the
//! router answers 404 exactly as before.

use serde_json::{json, Value};

use crate::acl;
use crate::node::BlockMeta;
use crate::organization;
use crate::store::Store;
use crate::supersede;

pub const SETUP_FLAG_ENV: &str = "SUBSTRATE_BLOCK_SETUP";
/// The idempotency ledger table (setup_key -> {head_id, request_hash}).
pub const SETUP_TABLE: &str = "block_setup_keys";
/// Console writer identity in the fleet registry (current registry, no
/// invented bot ids).
pub const CONSOLE_WRITER_BOT: &str = "console-wiki-setup";
/// Known setup section keys, in canonical order.
pub const SETUP_SECTIONS: [&str; 6] = [
    "northstar",
    "components",
    "roadmap",
    "achievements",
    "blockers",
    "links",
];

type Reply = (u16, Value);

fn err(code: u16, e: &str) -> Reply {
    (code, json!({ "error": e }))
}

pub fn enabled() -> bool {
    crate::block::enabled() && std::env::var(SETUP_FLAG_ENV).as_deref() == Ok("1")
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Deterministic request hash for idempotency (hex of a 256-bit digest).
/// Uses the store's own digest helper (blake3 via supersede) if available;
/// falls back to a length-prefixed stable encoding through blake3.
fn request_hash(body: &Value) -> String {
    let canon = body.to_string();
    let mut h = blake3::Hasher::new();
    h.update(canon.as_bytes());
    h.finalize().to_hex().to_string()
}

/// Validate the project's native BotRegistry node in the SAME store
/// transaction and return the registry-qualified Console writer.
///
/// Contract (Root's Go Live.TalkRegistry recordNode):
///   * exactly one live registry node at namespace
///     `agent-board/<SanitizeScope(project)>/registry`;
///   * organization.tenant_id == the trusted tenant UUID and
///     organization.project_id == the stock project id (gateway-supplied from
///     the owner session — the browser NEVER chooses identity);
///   * state live, no valid_to, no superseded_by;
///   * content JSON: {"bots": {<canonical>: {name, number>0, tombstone?}}}
///     with unique positive numbers and canonical names;
///   * the Console writer is the exact canonical name bound in the gateway
///     config (SUBSTRATE_BLOCK_SETUP_WRITER — exact match, never a request
///     field); non-tombstoned. Missing binding → fail closed.
fn console_writer_agent(
    s: &Store,
    _scope: &str,
    project_id: &str,
    tenant_id: &str,
    registry_node_id: u64,
    writer_binding: &str,
) -> Result<String, String> {
    // Go SanitizeScope canonical mapping: underscores become hyphens.
    let sanitized = project_id.to_lowercase().replace('_', "-");
    let namespace = format!("agent-board/{sanitized}/registry");
    // The selector is the EXPLICIT registry_node_id supplied ONLY by the
    // trusted gateway (no scanning for guessed current nodes — historical
    // snapshot nodes may remain live).
    let n = s
        .get_node(registry_node_id)
        .map_err(|e| format!("registry node lookup failed: {e}"))?
        .ok_or("registry node (selected id) not found")?;
    if n.namespace != namespace {
        return Err(
            "registry node namespace mismatch (not the project's registry namespace)".into(),
        );
    }
    if !n.is_live() {
        return Err("registry node not live".into());
    }
    let org = n
        .organization
        .as_ref()
        .ok_or("registry node without organization")?;
    let org_json = serde_json::to_value(org).map_err(|e| e.to_string())?;
    if org_json.get("tenant_id").and_then(|v| v.as_str()) != Some(tenant_id)
        || org_json.get("project_id").and_then(|v| v.as_str()) != Some(project_id)
    {
        return Err("registry node organization mismatch (tenant/project)".into());
    }
    if n.valid_to.is_some() || n.superseded_by.is_some() {
        return Err("registry node superseded or expired".into());
    }
    let content: Value =
        serde_json::from_str(&n.content).map_err(|e| format!("registry content parse: {e}"))?;
    let bots = content
        .get("bots")
        .and_then(|v| v.as_object())
        .ok_or("registry content missing bots map")?;
    // Validate ALL bot entries first (malformed later entries refuse the
    // whole registry — no early return skipping validation).
    let mut numbers: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut selected: Option<String> = None;
    for (canonical, entry) in bots {
        // Canonical Go bot names: lowercase [a-z0-9_-], 1..64, leading and
        // trailing separators refused.
        let name_ok = !canonical.is_empty()
            && canonical.len() <= 64
            && canonical
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && !canonical.starts_with(['_', '-'])
            && !canonical.ends_with(['_', '-']);
        if !name_ok {
            return Err(format!("registry bot {canonical}: non-canonical name"));
        }
        // entry.name must equal the map key (Go normalizes a missing name to
        // the key); any other value is malformed.
        let name = match entry.get("name") {
            None | Some(Value::Null) => canonical,
            Some(Value::String(v)) if v == canonical => canonical,
            Some(_) => {
                return Err(format!(
                    "registry bot {canonical}: entry.name must equal the map key"
                ))
            }
        };
        let _ = name;
        // tombstone must be a BOOLEAN when present (malformed types refused)
        if let Some(t) = entry.get("tombstone") {
            if !t.is_boolean() {
                return Err(format!(
                    "registry bot {canonical} tombstone must be boolean"
                ));
            }
        }
        let number = entry
            .get("number")
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0)
            .ok_or_else(|| format!("registry bot {canonical} without positive number"))?;
        if !numbers.insert(number) {
            return Err(format!("registry duplicate bot number {number}"));
        }
        let tombstoned = entry
            .get("tombstone")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !tombstoned && canonical == writer_binding {
            selected = Some(format!("{project_id}:bot:{number}"));
        }
    }
    selected.ok_or_else(|| format!(
        "registry_binding_required: console writer {writer_binding:?} not a live non-tombstoned registry bot"
    ))
}

pub fn setup(store: &std::sync::Arc<std::sync::Mutex<Store>>, body: &[u8]) -> Reply {
    setup_at(store, body, now_secs())
}

pub fn setup_at(store: &std::sync::Arc<std::sync::Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    // Gate: block machinery on AND explicit setup flag.
    if !enabled() {
        return err(404, "not_found");
    }
    // The ACL context is set by the wire layer from the authenticated principal header; a header-
    // less caller is the single owner operator (owner-mode). Signed-mode (approver key configured)
    // is refused: initial create is an owner-console act.
    let ctx = acl::current();
    // The mode enum is the existing authority: SUBSTRATE_APPROVAL_MODE=signed refuses initial
    // create (it is an owner-console act, never a signed-proposal act).
    if crate::owner::mode() != crate::owner::Mode::Owner {
        return err(403, "setup_requires_owner_mode");
    }
    let requester = match &ctx {
        acl::Ctx::Default => acl::Requester::default_owner(),
        acl::Ctx::Header(r) => r.clone(),
        _ => return err(403, "setup_requires_owner"),
    };
    if !requester.owner {
        return err(403, "setup_requires_owner");
    }

    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return err(400, "body must be a JSON object");
    };
    if !req.is_object() {
        return err(400, "body must be a JSON object");
    }
    // Unknown fields refused (typed contract, no silent ignores). The
    // trusted internal seams (registry_node_id/writer/actor) are gateway-supplied
    // on the private owner path; the browser schema rejects them.
    let allowed = [
        "scope",
        "project",
        "tenant_id",
        "sections",
        "navigation",
        "idempotency_key",
        "registry_node_id",
        "writer",
        "actor",
    ];
    if let Some(obj) = req.as_object() {
        for k in obj.keys() {
            if !allowed.contains(&k.as_str()) {
                return err(422, &format!("unknown_field {k}"));
            }
        }
    }
    // Trusted internal actor seam (private owner path): the gateway derives
    // `user:<tenantUUID>` from its authenticated tenant context; a request
    // without it falls back to the authenticated owner's own subject (the
    // exact authenticated owner receipt is preserved either way).
    let actor = req
        .get("actor")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|a| a.starts_with("user:") && a.len() > "user:".len())
        .map(str::to_owned)
        .unwrap_or_else(|| requester.subject.clone());
    if !actor.starts_with("user:") {
        return err(403, "setup_requires_user_actor");
    }
    let sf = |k: &str, max: usize| -> Option<String> {
        req.get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= max)
            .map(str::to_owned)
    };
    let Some(scope) = sf("scope", 200) else {
        return err(400, "scope required (project/<stockProjectID>)");
    };
    let Some(project_id) = sf("project", 128) else {
        return err(400, "project required (stock project id)");
    };
    let Some(tenant_id) = sf("tenant_id", 128) else {
        return err(400, "tenant_id required (organization UUID)");
    };
    let Some(key) = sf("idempotency_key", 128) else {
        return err(400, "idempotency_key required (stable 1..128 bytes)");
    };
    if !scope.starts_with("project/") || scope["project/".len()..] != project_id {
        return err(400, "scope must be exactly project/<project>");
    }
    // tenant_id must be a real UUID; project must be a stock project id
    // (proj_<identity>).
    let uuid_ok = is_uuid(&tenant_id);
    if !uuid_ok {
        return err(400, "tenant_id must be an organization UUID");
    }
    let project_ok = project_id.starts_with("proj_")
        && project_id.len() > "proj_".len()
        && project_id["proj_".len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !project_ok {
        return err(400, "project must be a stock project id (proj_<identity>)");
    }
    let org_scope = match organization::Scope::new(tenant_id.clone(), project_id.clone()) {
        Ok(sc) => sc,
        Err(e) => return err(400, &format!("invalid organization scope: {e}")),
    };
    // Validated navigation (absolute /path or HTTPS; wiki/northstar style
    // bare words are invalid by the real parser).
    let navigation = req.get("navigation").cloned();
    let parsed_navigation = match &navigation {
        Some(v) => {
            let nav =
                match serde_json::from_value::<crate::navigation::ProjectNavigation>(v.clone()) {
                    Ok(n) => n,
                    Err(e) => return err(400, &format!("invalid navigation: {e}")),
                };
            if nav.project() != project_id {
                return err(400, "navigation.project must equal the requested project");
            }
            Some(nav)
        }
        None => None,
    };
    // Typed known sections only; optional sections may be empty strings but
    // must be present-or-absent exactly as given (never invented completed
    // facts). At least northstar must carry text.
    let Some(sections) = req.get("sections").and_then(|v| v.as_object()) else {
        return err(400, "sections required (object of known section keys)");
    };
    for k in sections.keys() {
        if !SETUP_SECTIONS.contains(&k.as_str()) {
            return err(422, &format!("unknown_section {k}"));
        }
    }
    let mut doc = crate::block::Doc {
        schema: crate::block::SCHEMA.into(),
        scope: scope.clone(),
        label: "core".into(),
        rev: 1,
        sections: vec![],
    };
    for key in SETUP_SECTIONS {
        let text = match sections.get(key) {
            Some(Value::String(v)) => v.trim().to_owned(),
            // wrong types are refused, never silently coerced to empty
            Some(_) => return err(422, &format!("section {key} must be a string")),
            None => String::new(),
        };
        if text.len() > 16_384 {
            return err(400, "section text too large");
        }
        if key == "northstar" && text.is_empty() {
            return err(400, "northstar required (the confirmed goal)");
        }
        // ALL six sections are always present (empty string when unset) so
        // later proposals can fill them section-by-section.
        doc.sections.push(crate::block::Section {
            key: key.to_owned(),
            authority: "curated".into(),
            src_rev: "owner-setup".into(),
            text,
        });
    }

    // Idempotency hash covers the SEMANTIC owner request only — the trusted
    // seams (registry_node_id/writer/actor) are volatile pointers/identity
    // that MAY legitimately change between retries (registry pointer moves
    // with immutable snapshots; writer stays stable). The current authority
    // is validated on EVERY attempt regardless.
    let mut semantic = req.clone();
    if let Some(o) = semantic.as_object_mut() {
        o.remove("registry_node_id");
        o.remove("writer");
        o.remove("actor");
    }
    let hash = request_hash(&semantic);
    // Ledger key is scoped tenant/project/idempotency — the same key in
    // DIFFERENT projects is independent.
    let ledger_key = format!("{tenant_id}\u{1f}{project_id}\u{1f}{key}");
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }

    // CURRENT registry authority is validated BEFORE any replay/conflict
    // response — every attempt proves the pointed node is the project's live
    // registry and the bound Console writer exists non-tombstoned. A same-key
    // replay with a missing/tombstoned/wrong-project registry refuses (422).
    // Registered Console writer: validate the project's live registry node
    // IN THIS STORE TRANSACTION (fail-closed; gateway-supplied binding env only).
    // Trusted internal seams (private owner path): the gateway derives these
    // from its trusted context and supplies them PER REQUEST — same tenant
    // store can hold many projects, and immutable registry snapshots change
    // at runtime, so a global env singleton can never select different
    // projects' current pointers. The browser schema rejects these fields;
    // they never come from the browser.
    let registry_node_id = req
        .get("registry_node_id")
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            let _ = s.discard_staged();
            err(422, "registry_binding_required: trusted registry_node_id selector missing (gateway-supplied per request)")
        });
    let registry_node_id = match registry_node_id {
        Ok(v) => v,
        Err(e) => return e,
    };
    let writer_binding = match req
        .get("writer")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(v) => v.to_owned(),
        None => {
            let _ = s.discard_staged();
            return err(
                422,
                "registry_binding_required: trusted console writer name missing (gateway-supplied)",
            );
        }
    };
    let source_agent = match console_writer_agent(
        &s,
        &scope,
        &project_id,
        &tenant_id,
        registry_node_id,
        &writer_binding,
    ) {
        Ok(a) => a,
        Err(e) => {
            let _ = s.discard_staged();
            return err(422, &e);
        }
    };

    // Idempotent replay: same key => same answer, durably.
    if let Err(e) = s.ensure_table(SETUP_TABLE) {
        return err(500, &e.to_string());
    }
    if let Ok(Some(previous)) = s.get_raw(SETUP_TABLE, ledger_key.as_bytes()) {
        let Ok(prev) = serde_json::from_slice::<Value>(&previous) else {
            return err(500, "idempotency ledger corrupt");
        };
        let prev_hash = prev
            .get("request_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let head_id = prev.get("head_id").and_then(|v| v.as_u64());
        if prev_hash != hash {
            return (
                409,
                json!({"error": "idempotency_conflict", "head_id": head_id}),
            );
        }
        // Durable same-answer: the ORIGINAL receipt is returned verbatim;
        // the CURRENT head state is reported separately and only as
        // OBSERVED — the replay never asserts an unobserved current lock.
        let original = json!({
            "head_id": head_id,
            "rev": prev.get("rev").cloned().unwrap_or(json!(1)),
        });
        let current = match crate::block::head(&s, &scope, "core") {
            Ok(Some(h)) => {
                json!({"head_id": h.id, "rev": doc_of_rev(&h), "locked": supersede::is_locked(&s, h.id)})
            }
            Ok(None) => json!({"head_id": null, "note": "head no longer present"}),
            Err(_) => json!({"note": "current head state unavailable"}),
        };
        return (
            200,
            json!({
                "created": true, "replay": true, "scope": scope, "label": "core",
                "original_receipt": original, "current_state": current,
            }),
        );
    }

    // Budget: hard error, not truncation (native default 800, max 1000).
    let tokens_limit = crate::block::budget_tokens_for(&scope);
    let rendered = crate::block::render(&doc);
    let est = crate::block::estimate_tokens(&rendered);
    let limit_chars = tokens_limit * 4;
    if rendered.len() > limit_chars {
        return (
            413,
            json!({"error": "block_overflow", "tokens": est, "limit_tokens": tokens_limit}),
        );
    }
    // Existing different core is NEVER overwritten or unlocked.
    match crate::block::head(&s, &scope, "core") {
        Ok(Some(h)) => {
            return (
                409,
                json!({
                    "error": "existing_core",
                    "head_id": h.id,
                    "hint": "use POST /block/propose + owner decide to change an existing core",
                }),
            );
        }
        Ok(None) => {}
        Err(e) => return err(500, &e),
    }

    let meta = BlockMeta {
        label: "core".into(),
        limit_chars: limit_chars as u32,
        read_only: false,
        owner_scope: scope.clone(),
    };
    // Honest owner-input provenance: the durable receipt lives in the
    // block_setup_keys ledger row (actor + idempotency_key + created_at).
    // The provenance URI must anchor to a CONFIGURED console origin (set by
    // Root's owner process); absent origin = fail closed rather than an
    // invented or circular (node:self) reference.
    let origin = crate::encode::env_augmem_or_legacy("BLOCK_SETUP_ORIGIN")
        .filter(|o| o.starts_with("https://") && !o.trim().is_empty());
    let Some(origin) = origin else {
        let _ = s.discard_staged();
        return err(422, "setup_origin_required: configure AUGMEM_BLOCK_SETUP_ORIGIN (https) so the owner request receipt has a real anchor");
    };
    let memory_record = json!({
        "schema": crate::memory_record::SCHEMA,
        "category": "decision",
        "source_agent": source_agent,
        "confidence": 1.0,
        "provenance": [{
            // Actually implemented Console Wiki surface (stock GET
            // /api/console/settings/wiki) — no invented route.
            "uri": format!("{origin}/api/console/settings/wiki"),
            "locator": format!("owner request receipt: actor {actor}, writer {writer_binding}, idempotency_key {key}, at {now} (durable in block_setup_keys ledger)"),
        }],
    });
    let record = match crate::memory_record::parse(
        Some(&memory_record),
        crate::memory_record::category_type("decision").unwrap(),
        &rendered,
    ) {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = s.discard_staged();
            return err(500, "setup record unexpectedly absent");
        }
        Err(e) => {
            let _ = s.discard_staged();
            return err(400, e);
        }
    };
    let staged = match crate::block::stage_head_setup(
        &mut s,
        &doc,
        &meta,
        &actor,
        now,
        Some(record),
        Some(org_scope),
        parsed_navigation,
    ) {
        Ok(n) => n,
        Err(e) => {
            let _ = s.discard_staged();
            return err(500, &format!("setup create failed, nothing changed: {e}"));
        }
    };
    // Durable idempotency ledger row (same transaction frame).
    let row = json!({
        "head_id": staged.id,
        "rev": doc.rev,
        "request_hash": hash,
        "actor": actor,
        "created_at": now,
    });
    if let Err(e) = s.put_raw(
        SETUP_TABLE,
        ledger_key.as_bytes(),
        row.to_string().as_bytes(),
    ) {
        let _ = s.discard_staged();
        return err(500, &format!("idempotency ledger write failed: {e}"));
    }
    if let Err(e) = crate::block::commit_setup(&mut s) {
        let _ = s.discard_staged();
        return err(500, &format!("setup commit failed, nothing changed: {e}"));
    }
    (
        200,
        json!({
            "created": true, "replay": false, "scope": scope, "label": "core",
            "head_id": staged.id, "rev": doc.rev, "locked": true,
            "owner_scope": scope, "project": project_id, "tenant_id": tenant_id,
        }),
    )
}

/// Strict 8-4-4-4-12 lowercase/uppercase hex UUID check (no new deps).
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

fn doc_of_rev(n: &crate::node::Node) -> u64 {
    crate::block::doc_of(n).map(|d| d.rev).unwrap_or(1)
}
