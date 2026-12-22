//! RM3 (RECALL-3) corrections to the RM2 remedies. Default OFF: nothing here runs unless an RM2 candidate-lane flag is armed
//! (`armed()`); with every flag unset the /context handler never enters this module and the pool is byte-identical to 79d.
//!
//!   D1  `DiagCtx`: request-local diagnostics. The handler creates one per request and passes it down explicitly. There is no
//!       process-wide queue and nothing is keyed by query text, so a request can never receive another request's records.
//!   D3  `Scope`: the route's candidate scope is explicit. The global and exclude_ns routes apply the lanes (every candidate is
//!       filtered through the route's scope). Scoped probes filter before their depth budget and require a known, eligible
//!       parent namespace. Explicit exclusions also constrain scoped additions; the original base pool remains unchanged.
//!   D5  (lane_variant::merge_tail) additive only: base candidates are never displaced.
//!   Bounded: `Gate` = per-stage wall-clock budget (default 120 ms, never more than a quarter of what the request has left) plus the
//!       request's cancellation flag. It is checked before every probe and after every probe; a stage that is stopped contributes
//!       NOTHING (all-or-nothing, the base pool is returned). One probe already in flight cannot be interrupted: the worst case is
//!       the stage budget plus the duration of one call of the existing lexical ranker.
use crate::{lane_clause, lane_variant};
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const STAGE_MS_ENV: &str = "SUBSTRATE_RM3_STAGE_MS";
pub const DEFAULT_STAGE_MS: u64 = 120;
pub const MAX_STAGE_MS: u64 = 2000;
pub const MAX_RECORDS: usize = 8;
// The wire runs at most two expansions (DUALQ), each with variant <=16 and clause <=8.
pub const MAX_ADMISSIONS: usize = 2 * (lane_variant::MAX_CAP + 8);

/// True when a candidate lane is armed (variant lane on, or clause mode measure/lane).
pub fn armed() -> bool {
    lane_variant::enabled() || lane_clause::enabled()
}

// ------------------------------------------------------------------------------------------------ D1 request-local diagnostics
#[derive(Debug, Default)]
pub struct DiagCtx {
    recs: Mutex<Vec<(String, Value)>>,
    // Retrieval state, independent of diagnostic suppression/draining.
    admissions: Mutex<HashSet<u64>>,
}

impl DiagCtx {
    pub fn new() -> DiagCtx {
        DiagCtx::default()
    }

    fn remember_additions(&self, additions: &[(u64, f64)]) {
        let mut ids = self.admissions.lock().unwrap_or_else(|p| p.into_inner());
        for &(id, _) in additions {
            if ids.len() >= MAX_ADMISSIONS {
                break;
            }
            ids.insert(id);
        }
    }

    pub fn admitted_ids(&self) -> HashSet<u64> {
        self.admissions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Record one stage. A second record for the same lane (DUALQ runs the route twice) is kept as `lane@2`, `lane@3`, ...
    /// Bounded: at MAX_RECORDS further records are dropped.
    pub fn put(&self, lane: &str, v: Value) {
        let mut g = self.recs.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() >= MAX_RECORDS {
            return;
        }
        let n = g
            .iter()
            .filter(|(k, _)| k == lane || k.starts_with(&format!("{lane}@")))
            .count();
        let key = if n == 0 {
            lane.to_string()
        } else {
            format!("{lane}@{}", n + 1)
        };
        g.push((key, v));
    }

    /// Drain everything this request recorded; Null when nothing was.
    pub fn take(&self) -> Value {
        let mut g = self.recs.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_empty() {
            return Value::Null;
        }
        let mut m = serde_json::Map::new();
        for (k, v) in g.drain(..) {
            m.insert(k, v);
        }
        Value::Object(m)
    }

    /// Probe diagnostics precede ACL hydration and may name rows that the final response omits. Authenticated serving
    /// therefore suppresses the diagnostic payload entirely; draining it never changes retrieval or delivered evidence.
    pub fn take_for_request(&self, allow_probe_details: bool) -> Value {
        let v = self.take();
        if allow_probe_details || v.is_null() {
            v
        } else {
            json!({"status":"probe_details_suppressed_for_acl"})
        }
    }
}

// ------------------------------------------------------------------------------------------------ bounded stage gate
pub struct Gate<'a> {
    start: Instant,
    limit: Duration,
    cancelled: &'a dyn Fn() -> bool,
}

impl<'a> Gate<'a> {
    /// `stage` = the stage budget; `request_remaining` = what the request has left (None = unknown): the stage may use at most a
    /// quarter of it. `cancelled` = the request's cancellation flag.
    pub fn new(
        stage: Duration,
        request_remaining: Option<Duration>,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Gate<'a> {
        let limit = match request_remaining {
            Some(r) => stage.min(r / 4),
            None => stage,
        };
        Gate {
            start: Instant::now(),
            limit,
            cancelled,
        }
    }

    /// Some(reason) when the stage must stop now.
    pub fn stop(&self) -> Option<&'static str> {
        if (self.cancelled)() {
            Some("cancelled")
        } else if self.start.elapsed() >= self.limit {
            Some("deadline")
        } else {
            None
        }
    }
}

/// Stage budget from SUBSTRATE_RM3_STAGE_MS (1..=MAX_STAGE_MS ms; unset or bad = DEFAULT_STAGE_MS).
pub fn stage_budget(v: Option<&str>) -> Duration {
    let ms = v
        .and_then(|s| {
            let t = s.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .filter(|m| *m >= 1)
        .map(|m| m.min(MAX_STAGE_MS))
        .unwrap_or(DEFAULT_STAGE_MS);
    Duration::from_millis(ms)
}

// ------------------------------------------------------------------------------------------------ D3 explicit route scope
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Global,
    Excluding(Vec<String>),
    Prefix(String),
    Multi(Vec<String>),
    WithExclusions {
        scope: Box<Scope>,
        excluded: Vec<String>,
    },
}

impl Scope {
    /// Same precedence as the 79d `hybrid_for` closure: ns_multi, then ns, then (global route) exclude_ns.
    pub fn from_request(ns: &str, ns_multi: &[String], exclude_ns: &[String]) -> Scope {
        let scope = if !ns_multi.is_empty() {
            Scope::Multi(ns_multi.to_vec())
        } else if !ns.is_empty() {
            Scope::Prefix(ns.to_string())
        } else if !exclude_ns.is_empty() {
            Scope::Excluding(exclude_ns.to_vec())
        } else {
            Scope::Global
        };
        if !exclude_ns.is_empty() && matches!(scope, Scope::Prefix(_) | Scope::Multi(_)) {
            Scope::WithExclusions {
                scope: Box::new(scope),
                excluded: exclude_ns.to_vec(),
            }
        } else {
            scope
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Scope::Global => "global",
            Scope::Excluding(_) => "exclude_ns",
            Scope::Prefix(_) => "ns",
            Scope::Multi(_) => "ns_multi",
            Scope::WithExclusions { scope, .. } => scope.label(),
        }
    }

    /// Inclusion is a namespace subtree; exclusions retain the existing wire's plain-prefix semantics.
    pub fn allows_namespace(&self, namespace: &str) -> bool {
        let under = |p: &str| {
            p.is_empty()
                || namespace == p
                || namespace
                    .strip_prefix(p)
                    .is_some_and(|tail| tail.starts_with('/'))
        };
        match self {
            Scope::Global => true,
            Scope::Excluding(excluded) => !excluded.iter().any(|p| namespace.starts_with(p)),
            Scope::Prefix(p) => under(p),
            Scope::Multi(prefixes) => prefixes.iter().any(|p| under(p)),
            Scope::WithExclusions { scope, excluded } => {
                scope.allows_namespace(namespace)
                    && !excluded.iter().any(|p| namespace.starts_with(p))
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ the one entry the engine calls
/// What the engine provides to the lanes. Implemented by the Index glue (index_rm2.rs) and by the test fakes.
pub trait Deps {
    fn has_term(&self, term: &str) -> bool;
    /// Ids of the existing lexical ranker, best first, at most `depth`. Apply the scope BEFORE the depth cutoff.
    fn rank(&self, query: &str, depth: usize) -> Vec<u64>;
    fn sidecar(&self) -> Option<&lane_clause::Sidecar>;
    fn live(&self) -> &dyn lane_clause::Live;
}

fn mode_label(m: lane_clause::Mode) -> &'static str {
    match m {
        lane_clause::Mode::Off => "off",
        lane_clause::Mode::Measure => "measure",
        lane_clause::Mode::Lane => "lane",
    }
}

/// Run the armed candidate lanes on `base` (the route's final fused pool). Additive only: the returned pool starts with `base`
/// unchanged and may be longer by the admitted candidates (variant cap + clause cap at most). Flags off: `base` is returned and
/// nothing is recorded. Stopped stages return their input pool untouched and say so in `ctx`.
pub fn expand(
    q: &str,
    qvec: &[f32],
    base: Vec<(u64, f64)>,
    budget: usize,
    scope: &Scope,
    kv: lane_variant::Knobs,
    kc: lane_clause::Knobs,
    deps: &dyn Deps,
    ctx: &DiagCtx,
    gate: &Gate,
) -> Vec<(u64, f64)> {
    let clause_on = kc.mode != lane_clause::Mode::Off;
    if !kv.on && !clause_on {
        return base;
    }
    ctx.put(
        "rm3_scope",
        json!({"scope": scope.label(), "status": "applied"}),
    );
    let mut pool = base;
    if kv.on {
        let stopped: Cell<Option<&'static str>> = Cell::new(None);
        let rank = |pq: &str, depth: usize| -> Vec<u64> {
            if stopped.get().is_some() {
                return Vec::new();
            }
            if let Some(s) = gate.stop() {
                stopped.set(Some(s));
                return Vec::new();
            }
            let r = deps.live().scope_keep(deps.rank(pq, depth));
            if let Some(s) = gate.stop() {
                stopped.set(Some(s));
                return Vec::new();
            }
            r
        };
        let (out, mut d) =
            lane_variant::run_lane(q, pool.clone(), budget, kv, &|t| deps.has_term(t), &rank);
        match stopped.get() {
            Some(s) => {
                d.status = s;
                d.admitted.clear();
                d.dropped.clear();
                d.pool_after = pool.len();
            }
            None => {
                ctx.remember_additions(&out[pool.len()..]);
                pool = out;
            }
        }
        ctx.put("lex_variant", d.to_json());
    }
    if clause_on {
        match gate.stop() {
            Some(s) => {
                let d = lane_clause::Diag {
                    status: s,
                    mode: mode_label(kc.mode),
                    ..Default::default()
                };
                ctx.put("clause_repr", d.to_json());
            }
            None => {
                let (out, mut d) =
                    lane_clause::run_lane(pool.clone(), qvec, deps.sidecar(), deps.live(), kc);
                match gate.stop() {
                    Some(s) => {
                        d.status = s;
                        d.admitted.clear();
                        d.dropped.clear();
                    }
                    None => {
                        ctx.remember_additions(&out[pool.len()..]);
                        pool = out;
                    }
                }
                ctx.put("clause_repr", d.to_json());
            }
        }
    }
    pool
}

#[cfg(test)]
#[path = "rm3_repro_tests.rs"]
mod repro_tests;
#[cfg(test)]
#[path = "rm3_ctx_tests.rs"]
mod tests;
