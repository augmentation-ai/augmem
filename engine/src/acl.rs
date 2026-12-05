//! W6-P1 PER-RECORD ACL (groundwork for multi-tenant; NOT a public surface).
//!
//! Flag `SUBSTRATE_ACL=1` turns enforcement on. Unset / anything else: every
//! hook in this module answers "allowed" without touching the store, the
//! principal header is ignored, and responses are byte-identical to the
//! pre-ACL engine.
//!
//! Model
//! -----
//! * Every node lives in exactly one **owner space** (`Node::owner_space`).
//!   `None` = the single-tenant owner space [`OWNER_SPACE`] (every row that
//!   exists today). A space is a hard wall: nothing crosses it, in either
//!   direction, through any route — the owner space's operator included.
//! * Inside a space, `acl_read` / `acl_write` (`Vec<Principal>`) refine
//!   access. Empty `acl_read` = everyone in the space may read; empty
//!   `acl_write` = only the space owner may write. A writer may also read.
//! * `organization` (tenant/project scope) is now a **claim** check: a
//!   non-owner requester can only reach a node carrying an organization if
//!   the gateway-injected principal carries a matching `org` claim.
//!
//! Principal
//! ---------
//! The gateway injects one header (the engine itself still binds loopback
//! only; the header is trusted exactly as far as the loopback wire is):
//!
//! `X-Augmem-Principal: space=<id>; sub=<kind>:<id>[; role=owner|member][; org=<tenant>[/<project>]]`
//!
//! No header = the single owner of the owner space (the operator), i.e. every
//! current caller keeps seeing exactly what it saw before. A malformed or
//! duplicated header is a 400 (fail closed), never a silent fallback.
//! `~` (home) resolves only for a principal that arrived in that header
//! (`authenticated`); the header-less default operator gets 401 for `~`.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const FLAG: &str = "SUBSTRATE_ACL";
pub const HEADER: &str = "x-augmem-principal";
/// The single-tenant space every pre-ACL row belongs to.
pub const OWNER_SPACE: &str = "owner";

type Reply = (u16, Value);

thread_local! {
    static TEST_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static CURRENT: std::cell::RefCell<Ctx> = const { std::cell::RefCell::new(Ctx::Default) };
}

/// Flag check. The env is read once per process (it is on every request
/// path); a thread-local override exists for in-process tests only.
pub fn enabled() -> bool {
    if let Some(v) = TEST_OVERRIDE.with(|c| c.get()) {
        return v;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var(FLAG).map(|v| v == "1").unwrap_or(false))
}

pub fn set_test_override(v: Option<bool>) {
    TEST_OVERRIDE.with(|c| c.set(v));
}

fn ident_ok(s: &str, max: usize, extra: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b) || extra.contains(&b))
}

/// An organization claim: tenant, optionally narrowed to one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgClaim {
    pub tenant: String,
    pub project: Option<String>,
}

impl OrgClaim {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let (t, p) = match s.split_once('/') {
            Some((t, p)) => (t, Some(p)),
            None => (s, None),
        };
        if !ident_ok(t, 128, b"") || p.is_some_and(|p| !ident_ok(p, 128, b"")) {
            return Err("org must be <tenant>[/<project>]");
        }
        Ok(Self {
            tenant: t.to_owned(),
            project: p.map(str::to_owned),
        })
    }
    fn covers(&self, s: &crate::organization::Scope) -> bool {
        self.tenant == s.tenant_id()
            && self
                .project
                .as_deref()
                .map_or(true, |p| p == s.project_id())
    }
}

/// One ACL entry on a record. Stored as a plain string:
/// `*` | `user:<id>` | `agent:<id>` | `service:<id>` | `org:<tenant>[/<project>]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Principal(String);

impl Principal {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let ok = s == "*"
            || match s.split_once(':') {
                Some(("user" | "agent" | "service", id)) => ident_ok(id, 128, b"@"),
                Some(("org", o)) => OrgClaim::parse(o).is_ok(),
                _ => false,
            };
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(format!("invalid principal {s:?}: expected * | user:<id> | agent:<id> | service:<id> | org:<tenant>[/<project>]"))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Does this entry name the requester? (Space is checked separately.)
    pub fn matches(&self, r: &Requester) -> bool {
        if self.0 == "*" {
            return true;
        }
        if let Some(o) = self.0.strip_prefix("org:") {
            let Ok(want) = OrgClaim::parse(o) else {
                return false;
            };
            return r.org.as_ref().is_some_and(|have| {
                have.tenant == want.tenant
                    && match (&want.project, &have.project) {
                        (None, _) => true,
                        (Some(w), Some(h)) => w == h,
                        (Some(_), None) => false,
                    }
            });
        }
        self.0 == r.subject
    }
}

impl TryFrom<String> for Principal {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Principal::parse(&s)
    }
}
impl From<Principal> for String {
    fn from(p: Principal) -> String {
        p.0
    }
}

/// Who is asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    pub space: String,
    pub subject: String,
    pub owner: bool,
    pub org: Option<OrgClaim>,
    /// Arrived in the gateway header (vs. the header-less default operator).
    pub authenticated: bool,
}

impl Requester {
    /// The header-less caller: the single owner of the owner space.
    pub fn default_owner() -> Self {
        Self {
            space: OWNER_SPACE.into(),
            subject: "user:owner".into(),
            owner: true,
            org: None,
            authenticated: false,
        }
    }
    pub fn is_operator(&self) -> bool {
        self.owner && self.space == OWNER_SPACE
    }
    /// Parse the header value. Strict: unknown keys, duplicates, missing
    /// `space`/`sub` and bad identifiers are all errors.
    pub fn parse_header(v: &str) -> Result<Self, &'static str> {
        let (mut space, mut sub, mut role, mut org) = (None, None, None, None);
        for part in v.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (k, val) = part
                .split_once('=')
                .ok_or("principal parts are key=value")?;
            let (k, val) = (k.trim(), val.trim());
            let slot = match k {
                "space" => &mut space,
                "sub" => &mut sub,
                "role" => &mut role,
                "org" => &mut org,
                _ => return Err("unknown principal key"),
            };
            if slot.replace(val.to_owned()).is_some() {
                return Err("duplicate principal key");
            }
        }
        let space = space.ok_or("principal space required")?;
        if !ident_ok(&space, 64, b"") {
            return Err("invalid space");
        }
        let sub = sub.ok_or("principal sub required")?;
        match Principal::parse(&sub) {
            Ok(p) if !p.0.starts_with("org:") && p.0 != "*" => {}
            _ => return Err("sub must be user:|agent:|service:<id>"),
        }
        let owner = match role.as_deref() {
            None | Some("member") => false,
            Some("owner") => true,
            Some(_) => return Err("role must be owner|member"),
        };
        let org = match org {
            Some(o) => Some(OrgClaim::parse(&o)?),
            None => None,
        };
        Ok(Self {
            space,
            subject: sub,
            owner,
            org,
            authenticated: true,
        })
    }
}

/// Per-request principal state (thread-local; set by the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ctx {
    Default,
    Header(Requester),
    Bad(&'static str),
}

pub fn reset() {
    CURRENT.with(|c| *c.borrow_mut() = Ctx::Default);
}
pub fn current() -> Ctx {
    CURRENT.with(|c| c.borrow().clone())
}
pub fn set_current(ctx: Ctx) {
    CURRENT.with(|c| *c.borrow_mut() = ctx);
}
/// Called by the header drains for each header line. A second principal
/// header, or a malformed one, poisons the request (400 when the flag is on).
pub fn note_header(name: &str, value: &str) {
    if !name.trim().eq_ignore_ascii_case(HEADER) {
        return;
    }
    CURRENT.with(|c| {
        let mut c = c.borrow_mut();
        *c = match &*c {
            Ctx::Default => match Requester::parse_header(value) {
                Ok(r) => Ctx::Header(r),
                Err(e) => Ctx::Bad(e),
            },
            Ctx::Header(_) | Ctx::Bad(_) => Ctx::Bad("duplicate principal header"),
        };
    });
}
/// Scan a raw header block (drain_headers_keep / source API).
pub fn note_headers_block(block: &str) {
    for l in block.lines() {
        if let Some((k, v)) = l.split_once(':') {
            note_header(k, v);
        }
    }
}

/// The requester for the current request, or None when the flag is off.
/// A poisoned header yields a requester with no rights (routes are gated to
/// 400 before this matters; this is defence in depth).
pub fn active() -> Option<Requester> {
    if !enabled() {
        return None;
    }
    Some(match current() {
        Ctx::Default => Requester::default_owner(),
        Ctx::Header(r) => r,
        Ctx::Bad(_) => Requester {
            space: "\u{0}invalid".into(),
            subject: String::new(),
            owner: false,
            org: None,
            authenticated: false,
        },
    })
}

// ------------------------------------------------------------------ checks

pub fn space_of(n: &crate::node::Node) -> &str {
    n.owner_space.as_deref().unwrap_or(OWNER_SPACE)
}

fn org_ok(r: &Requester, n: &crate::node::Node) -> bool {
    match &n.organization {
        None => true,
        Some(s) => r.org.as_ref().is_some_and(|o| o.covers(s)),
    }
}

/// May `r` see project-level material (e.g. operator registry navigation)
/// for `scope` on a node in `space`? The space owner sees its own space;
/// anyone else needs an org claim covering exactly that tenant/project.
pub fn project_readable(r: &Requester, space: &str, scope: &crate::organization::Scope) -> bool {
    space == r.space && (r.owner || r.org.as_ref().is_some_and(|o| o.covers(scope)))
}

pub fn can_read(r: &Requester, n: &crate::node::Node) -> bool {
    if space_of(n) != r.space {
        return false;
    }
    if r.owner {
        return true;
    }
    org_ok(r, n)
        && (n.acl_read.is_empty()
            || n.acl_read.iter().any(|p| p.matches(r))
            || n.acl_write.iter().any(|p| p.matches(r)))
}

pub fn can_write(r: &Requester, n: &crate::node::Node) -> bool {
    if space_of(n) != r.space {
        return false;
    }
    if r.owner {
        return true;
    }
    org_ok(r, n) && n.acl_write.iter().any(|p| p.matches(r))
}

/// A chunk is readable only if its parent is too.
pub fn can_read_in(s: &crate::store::Store, r: &Requester, n: &crate::node::Node) -> bool {
    if !can_read(r, n) {
        return false;
    }
    match n.parent {
        Some(p) if p != n.id => match s.get_node(p) {
            Ok(Some(parent)) => can_read(r, &parent),
            Ok(None) => true,
            Err(_) => false,
        },
        _ => true,
    }
}

/// Is node `id` readable by `r`? Missing nodes are "not readable".
pub fn readable_id(s: &crate::store::Store, r: &Requester, id: u64) -> bool {
    matches!(s.get_node(id), Ok(Some(n)) if can_read_in(s, r, &n))
}

/// Keep only hits the current requester may read. Flag off: identity.
pub fn retain_hits(s: &crate::store::Store, hits: Vec<(u64, f64)>) -> Vec<(u64, f64)> {
    match active() {
        None => hits,
        Some(r) => hits
            .into_iter()
            .filter(|(id, _)| readable_id(s, &r, *id))
            .collect(),
    }
}

/// The same "absent" reply a missing node gets, so a hidden node is
/// indistinguishable from a nonexistent one.
pub fn hidden(id: u64) -> Reply {
    (404, json!({"error": "no such node", "id": id}))
}

pub fn denied(why: &str) -> Reply {
    (403, json!({"error": "acl_denied", "why": why}))
}

/// Routes a non-operator principal may use: record-scoped ones, each of
/// which enforces per-record ACL. Everything else (ingest, channels,
/// census, embed, blocks, planner, relations) is operator-only under ACL.
fn record_scoped(bare: &str) -> bool {
    matches!(
        bare,
        "/alive"
            | "/version"
            | "/query"
            | "/context"
            | "/save"
            | "/supersede/propose"
            | "/supersede/decide"
            | "/supersede/proposals"
            | "/lock"
            | "/lock/preview"
            | "/locks"
            | "/supersede/apply"
            | "/retire"
            | "/prune"
            | "/drift"
            | "/drift/revert"
    ) || bare.starts_with("/node/")
        || bare.starts_with("/why/")
        || bare.starts_with("/neighbors/")
        || crate::paths::is_route(bare)
}

/// Route gate, first thing in route(). None = proceed.
pub fn route_gate(bare: &str) -> Option<Reply> {
    if !enabled() {
        return None;
    }
    match current() {
        Ctx::Bad(e) => Some((400, json!({"error": "acl_bad_principal", "detail": e}))),
        Ctx::Default => None,
        Ctx::Header(r) if r.is_operator() || record_scoped(bare) => None,
        Ctx::Header(_) => Some((
            403,
            json!({"error": "acl_route_not_permitted", "route": bare,
            "why": "engine-wide route; only the owner-space operator may use it under SUBSTRATE_ACL=1"}),
        )),
    }
}

/// Gate for the dispatches that happen before route() (ingest, channels):
/// operator only.
pub fn operator_gate(bare: &str) -> Option<Reply> {
    if !enabled() {
        return None;
    }
    match current() {
        Ctx::Bad(e) => Some((400, json!({"error": "acl_bad_principal", "detail": e}))),
        Ctx::Default => None,
        Ctx::Header(r) if r.is_operator() => None,
        Ctx::Header(_) => Some((
            403,
            json!({"error": "acl_route_not_permitted", "route": bare}),
        )),
    }
}

// ------------------------------------------------------------------ writes

/// /save: stamp a new node with the requester's space, organization claim
/// and (optionally) ACL lists from the body. Flag off: no-op, body fields
/// `acl_read`/`acl_write` ignored exactly as unknown fields always were.
pub fn stamp_new_node(n: &mut crate::node::Node, req: &Value) -> Result<(), Reply> {
    let Some(r) = active() else { return Ok(()) };
    if r.space != OWNER_SPACE {
        n.owner_space = Some(r.space.clone());
    }
    // organization is a claim: a non-owner may only file under an
    // organization its principal holds; with no body organization the claim
    // (when it names one project) is stamped.
    if let Some(claim) = &r.org {
        match &n.organization {
            Some(s) if !claim.covers(s) => {
                return Err(denied("organization not covered by principal org claim"))
            }
            Some(_) => {}
            None => {
                if let Some(p) = &claim.project {
                    n.organization =
                        crate::organization::Scope::new(claim.tenant.clone(), p.clone()).ok();
                }
            }
        }
    } else if n.organization.is_some() && !r.owner {
        return Err(denied(
            "organization requires a matching principal org claim",
        ));
    }
    for (field, slot) in [
        ("acl_read", &mut n.acl_read),
        ("acl_write", &mut n.acl_write),
    ] {
        match req.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::Array(xs)) if xs.len() <= 64 => {
                let mut out = Vec::with_capacity(xs.len());
                for x in xs {
                    let Some(s) = x.as_str() else {
                        return Err((
                            400,
                            json!({"error": format!("{field} entries must be strings")}),
                        ));
                    };
                    match Principal::parse(s) {
                        Ok(p) => out.push(p),
                        Err(e) => {
                            return Err((400, json!({"error": format!("invalid {field}: {e}")})))
                        }
                    }
                }
                *slot = out;
            }
            Some(_) => {
                return Err((
                    400,
                    json!({"error": format!("{field} must be an array of at most 64 principals")}),
                ))
            }
        }
    }
    // A member who restricts writes must keep itself able to write, or the
    // record is orphaned to the space owner (allowed, but say so plainly).
    Ok(())
}

/// Idempotency keys are per space (a tenant cannot probe another space's receipts).
pub fn idem_scope() -> Option<String> {
    active().filter(|r| r.space != OWNER_SPACE).map(|r| r.space)
}

/// Authorise the node ids a record-scoped POST touches, BEFORE the handler
/// runs. Missing ids pass through (the handler answers its own 404/400);
/// unreadable = the 404 a missing node gets; readable-but-not-writable = 403.
pub fn authorize_post(s: &crate::store::Store, bare: &str, body: &[u8]) -> Result<(), Reply> {
    let Some(r) = active() else { return Ok(()) };
    let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let id = |k: &str| {
        req.get(k).and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|x| x.trim().parse().ok()))
        })
    };
    let mut ids: Vec<u64> = vec![];
    match bare {
        "/supersede/propose" | "/supersede/apply" => {
            ids.extend([id("old_id"), id("new_id")].into_iter().flatten())
        }
        "/retire" | "/prune" => ids.extend(id("node_id")),
        "/supersede/decide" => {
            if let Some(pid) = req.get("proposal_id").and_then(|v| v.as_str()) {
                match crate::supersede::load_proposal(s, pid) {
                    Ok(Some(p)) => ids.extend([p.old_id, p.new_id]),
                    Ok(None) => {}
                    Err(_) => return Err((500, json!({"error": "proposal read failed"}))),
                }
            }
        }
        "/drift/revert" => {
            if let Some(aid) = id("audit_id") {
                let rows = crate::owner::all_audit(s).map_err(|e| (500, json!({"error": e})))?;
                if let Some(row) = rows.iter().find(|x| x.id == aid) {
                    if row.node_id.is_none() && row.new_id.is_none() && !r.is_operator() {
                        return Err((404, json!({"error": "no_such_audit_row"})));
                    }
                    if !row_visible(s, &r, row) {
                        return Err((404, json!({"error": "no_such_audit_row"})));
                    }
                    ids.extend([row.node_id, row.new_id].into_iter().flatten());
                }
            }
        }
        "/lock" => {
            let target = match req.get("target") {
                Some(t) => crate::owner::resolve_target(t).ok().map(|x| x.0),
                None => id("node_id").map(crate::owner::Target::Node),
            };
            match target {
                Some(crate::owner::Target::Node(n)) => ids.push(n),
                Some(crate::owner::Target::Ns(_)) if !r.is_operator() => {
                    return Err(denied(
                        "namespace locks span every record in the namespace; operator only",
                    ))
                }
                _ => {}
            }
        }
        _ => {}
    }
    for nid in ids {
        match s.get_node(nid) {
            Ok(Some(n)) => {
                if !can_read_in(s, &r, &n) {
                    return Err(hidden(nid));
                }
                if !can_write(&r, &n) {
                    return Err(denied("principal may not write this record"));
                }
            }
            Ok(None) => {}
            Err(e) => return Err((500, json!({"error": e.to_string()}))),
        }
    }
    Ok(())
}

/// Audit-row visibility (GET /drift, revert): every node the row names must
/// be readable; a row naming no node (namespace lock) is operator-only.
pub fn row_visible(s: &crate::store::Store, r: &Requester, row: &crate::owner::AuditRow) -> bool {
    let named: Vec<u64> = [row.node_id, row.new_id].into_iter().flatten().collect();
    if named.is_empty() {
        return r.is_operator();
    }
    named.into_iter().all(|id| match s.get_node(id) {
        Ok(Some(n)) => can_read_in(s, r, &n),
        // A row about a node that no longer resolves: operator only.
        _ => r.is_operator(),
    })
}

// ------------------------------------------------------------------ paths

/// The address scope a requester owns. Tenant spaces file under `@<space>`;
/// the owner space owns every scope that does not start with `@`.
pub fn owns_scope(r: &Requester, scope: &str) -> bool {
    if r.space == OWNER_SPACE {
        !scope.starts_with('@')
    } else {
        scope.strip_prefix('@') == Some(r.space.as_str())
    }
}

/// `mx://~/...` -> the requester's home scope. Only for an authenticated
/// principal (header present); the header-less default gets 401.
pub fn resolve_home(uri: &str) -> Result<String, Reply> {
    let Some(rest) = uri.strip_prefix("mx://~/") else {
        return Ok(uri.to_owned());
    };
    let Some(r) = active() else {
        return Ok(uri.to_owned());
    };
    if !r.authenticated {
        return Err((
            401,
            json!({"error": "home_requires_authenticated_principal",
            "why": "~ resolves only for a gateway-authenticated principal"}),
        ));
    }
    let home = if r.space == OWNER_SPACE {
        crate::paths::LOCAL_SCOPE.to_owned()
    } else {
        format!("@{}", r.space)
    };
    Ok(format!("mx://{home}/{rest}"))
}

/// Scope segment of an mx:// uri.
pub fn uri_scope(uri: &str) -> Option<&str> {
    uri.strip_prefix(crate::paths::SCHEME)?.split('/').next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Class, Node};

    fn node(space: Option<&str>) -> Node {
        let mut n = Node::new(1, "t", "c", "p/q", Class::Memory, "test", 1);
        n.owner_space = space.map(str::to_owned);
        n
    }
    fn who(h: &str) -> Requester {
        Requester::parse_header(h).unwrap()
    }

    #[test]
    fn header_grammar_is_strict() {
        let r = who("space=acme; sub=user:alice; role=member; org=acme/p1");
        assert_eq!(
            (r.space.as_str(), r.subject.as_str(), r.owner),
            ("acme", "user:alice", false)
        );
        assert_eq!(
            r.org,
            Some(OrgClaim {
                tenant: "acme".into(),
                project: Some("p1".into())
            })
        );
        for bad in [
            "",
            "space=acme",
            "sub=user:a",
            "space=acme; sub=user:a; sub=user:b",
            "space=a b; sub=user:a",
            "space=acme; sub=org:acme",
            "space=acme; sub=*",
            "space=acme; sub=user:a; role=god",
            "space=acme; sub=user:a; x=1",
            "space=..; sub=user:a",
            "space=acme; sub=user:a; org=a/b/c",
        ] {
            assert!(Requester::parse_header(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn note_header_duplicate_poisons() {
        reset();
        note_header("X-Augmem-Principal", " space=acme; sub=user:a");
        assert!(matches!(current(), Ctx::Header(_)));
        note_header("x-augmem-principal", "space=acme; sub=user:a");
        assert!(matches!(current(), Ctx::Bad(_)));
        reset();
        note_header("X-Other", "x");
        assert_eq!(current(), Ctx::Default);
    }

    #[test]
    fn spaces_are_walls_and_defaults_match_single_tenant() {
        let op = Requester::default_owner();
        let a = who("space=acme; sub=user:a; role=owner");
        let legacy = node(None);
        assert!(can_read(&op, &legacy) && can_write(&op, &legacy));
        assert!(!can_read(&a, &legacy) && !can_write(&a, &legacy));
        let t = node(Some("acme"));
        assert!(can_read(&a, &t) && can_write(&a, &t));
        assert!(
            !can_read(&op, &t) && !can_write(&op, &t),
            "operator does not cross into a tenant space"
        );
        let b = who("space=beta; sub=user:a; role=owner");
        assert!(!can_read(&b, &t), "same subject name, other space");
    }

    #[test]
    fn acl_lists_refine_inside_a_space() {
        let mut n = node(Some("acme"));
        let m = who("space=acme; sub=user:m");
        let k = who("space=acme; sub=user:k; org=acme");
        assert!(can_read(&m, &n), "empty acl_read = everyone in the space");
        assert!(!can_write(&m, &n), "empty acl_write = owner only");
        n.acl_read = vec![Principal::parse("user:k").unwrap()];
        assert!(!can_read(&m, &n) && can_read(&k, &n));
        n.acl_write = vec![Principal::parse("user:m").unwrap()];
        assert!(can_read(&m, &n) && can_write(&m, &n), "a writer may read");
        n.acl_read = vec![Principal::parse("org:acme").unwrap()];
        n.acl_write.clear();
        assert!(can_read(&k, &n) && !can_read(&m, &n));
    }

    #[test]
    fn organization_is_a_claim() {
        let mut n = node(Some("acme"));
        n.organization = Some(crate::organization::Scope::new("acme", "p1").unwrap());
        let none = who("space=acme; sub=user:a");
        let p1 = who("space=acme; sub=user:a; org=acme/p1");
        let p2 = who("space=acme; sub=user:a; org=acme/p2");
        let any = who("space=acme; sub=user:a; org=acme");
        assert!(
            !can_read(&none, &n) && can_read(&p1, &n) && !can_read(&p2, &n) && can_read(&any, &n)
        );
        let own = who("space=acme; sub=user:o; role=owner");
        assert!(can_read(&own, &n), "space owner is not narrowed by org");
    }

    #[test]
    fn principal_entries_validate_and_roundtrip() {
        for ok in [
            "*",
            "user:owner",
            "agent:agent1",
            "service:gw",
            "org:acme",
            "org:acme/p1",
            "user:a@b.c",
        ] {
            let p = Principal::parse(ok).unwrap();
            let j = serde_json::to_string(&p).unwrap();
            assert_eq!(serde_json::from_str::<Principal>(&j).unwrap(), p);
        }
        for bad in ["", "user:", "root", "user:a b", "org:a/b/c", "group:x"] {
            assert!(Principal::parse(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<Principal>("\"bogus\"").is_err());
    }

    #[test]
    fn node_bytes_unchanged_without_acl_fields() {
        let n = node(None);
        let v = serde_json::to_value(&n).unwrap();
        for k in ["owner_space", "acl_read", "acl_write"] {
            assert!(v.get(k).is_none(), "{k} must not serialize when default");
        }
        let back: Node = serde_json::from_value(v).unwrap();
        assert!(
            back.owner_space.is_none() && back.acl_read.is_empty() && back.acl_write.is_empty()
        );
    }

    #[test]
    fn flag_off_means_no_requester_and_no_gate() {
        set_test_override(Some(false));
        reset();
        note_header("x-augmem-principal", "garbage");
        assert!(active().is_none());
        assert!(route_gate("/census").is_none());
        set_test_override(Some(true));
        assert_eq!(route_gate("/census").unwrap().0, 400);
        reset();
        note_header("x-augmem-principal", "space=acme; sub=user:a");
        assert_eq!(route_gate("/census").unwrap().0, 403);
        assert!(route_gate("/context").is_none() && route_gate("/node/5").is_none());
        reset();
        assert!(route_gate("/census").is_none(), "header-less = operator");
        set_test_override(None);
    }
}
