//! WRITER PROVENANCE: which nodes may count as FACTUAL support.
//!
//! PROBLEM (recovered-gold r5 abst-zephyr). The harness compaction flush saves through the ordinary `/save` path
//! (harness comp_wire.rs: namespace `agent/compaction-proposals`, actor `agent:<bot>`, source `compaction-flush:<session>`).
//! `/save` honours only class `reference|telemetry` (wire.rs), so an unreviewed proposal, or a self-test note ABOUT a probe,
//! is stored as `Class::Memory`: it ranks, and it SUPPORTS, exactly like a lived fact. A probe note that merely NAMES an
//! invented entity then defeats entity abstention (`context::abstain_missing_terms` counts a substring hit in any candidate).
//!
//! DESIGN (narrow, read-time, non-destructive).
//! * The kind is COMPUTED from metadata every node already carries: the writer-declared `source` tag first, then `namespace`.
//!   Nothing is stored, rewritten, deleted or re-classed, so every existing node is covered with no backfill, and the mapping can
//!   be edited or switched off without touching the store. Content text is NEVER inspected: a fact that merely quotes the words
//!   "unreviewed proposal" stays factual.
//! * `Class::Derived` is deliberately NOT used: ingest.rs keeps `DERIVED_PREFIXES` empty by decision and forbids inferring
//!   Derived from a namespace. This module neither stores nor alters class.
//! * Default scope is factual support only. Non-factual nodes stay in the candidate pool (they are demoted behind factual ones,
//!   never dropped) and count as support again when the request explicitly asks for them: `?provenance=proposals|probes|all|history`,
//!   or an `ns=` that names a non-factual namespace.
//! * Kill switch: SUBSTRATE_PROVENANCE_GATE=0 restores the previous behaviour exactly.
//!
//! The mapping below is deliberately small and evidence-backed. Additional writer tags can be added without a rebuild with
//! SUBSTRATE_NONFACTUAL_NS / SUBSTRATE_NONFACTUAL_SOURCE (comma separated, case-insensitive prefixes, additive, kind = Probe).

use crate::node::Node;

/// What kind of writer produced a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Everything no rule below claims. Counts as factual support exactly as before.
    Factual,
    /// Output of a compaction flush: an unreviewed proposal, not a settled fact.
    Proposal,
    /// Self-test / probe / test-namespace writer: a note about the system's own checks.
    Probe,
}

impl Provenance {
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Provenance::Factual => "factual",
            Provenance::Proposal => "proposal",
            Provenance::Probe => "probe",
        }
    }
    pub fn is_factual(self) -> bool {
        self == Provenance::Factual
    }
}

/// Writer-declared source tags: the harness compaction flush stamps `compaction-flush:<session>` (comp_wire.rs).
const PROPOSAL_SOURCE_PREFIXES: &[&str] = &["compaction-flush:"];
/// Default flush namespace of the harness compaction writer (comp_wire.rs `flush_namespace`).
const PROPOSAL_NS_PREFIXES: &[&str] = &["agent/compaction-proposals"];
/// Documented test namespace convention (`test/...`).
const PROBE_NS_PREFIXES: &[&str] = &["test/"];

fn env_prefixes(var: &str) -> Vec<String> {
    std::env::var(var)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn has_prefix(hay: &str, fixed: &[&str], extra: &[String]) -> bool {
    !hay.is_empty()
        && (fixed.iter().any(|p| hay.starts_with(*p))
            || extra.iter().any(|p| hay.starts_with(p.as_str())))
}

/// SUBSTRATE_PROVENANCE_GATE: default ON, `0` is the kill switch.
pub fn gate_enabled() -> bool {
    std::env::var("SUBSTRATE_PROVENANCE_GATE")
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
}

/// SUBSTRATE_NAME_SUPPORT=1: multi-word names need ONE candidate carrying the whole name (see context.rs). Default OFF.
pub fn name_support_enabled() -> bool {
    std::env::var("SUBSTRATE_NAME_SUPPORT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Pure classification from writer metadata. `source` is `Node::source`.
pub fn classify(namespace: &str, source: Option<&str>) -> Provenance {
    let ns = namespace.trim_start_matches('/').to_ascii_lowercase();
    let src = source.unwrap_or("").trim().to_ascii_lowercase();
    if has_prefix(&src, PROPOSAL_SOURCE_PREFIXES, &[]) || has_prefix(&ns, PROPOSAL_NS_PREFIXES, &[])
    {
        return Provenance::Proposal;
    }
    if has_prefix(
        &ns,
        PROBE_NS_PREFIXES,
        &env_prefixes("SUBSTRATE_NONFACTUAL_NS"),
    ) || has_prefix(&src, &[], &env_prefixes("SUBSTRATE_NONFACTUAL_SOURCE"))
    {
        return Provenance::Probe;
    }
    Provenance::Factual
}

pub fn of(n: &Node) -> Provenance {
    classify(&n.namespace, n.source.as_deref())
}

/// Which provenance kinds may count as support for this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenanceScope {
    all: bool,
}

impl ProvenanceScope {
    pub fn factual_only() -> Self {
        ProvenanceScope { all: false }
    }
    pub fn all() -> Self {
        ProvenanceScope { all: true }
    }
    /// From the /context request: `provenance` query parameter and the raw `ns` parameter.
    pub fn from_request(provenance_param: &str, ns: &str) -> Self {
        Self::resolve(gate_enabled(), provenance_param, ns)
    }
    /// Deterministic core of `from_request` (the gate is passed in so tests do not depend on the environment).
    pub fn resolve(gate: bool, provenance_param: &str, ns: &str) -> Self {
        if !gate {
            return Self::all();
        }
        let p = provenance_param.trim().to_ascii_lowercase();
        if matches!(
            p.as_str(),
            "all"
                | "any"
                | "history"
                | "proposal"
                | "proposals"
                | "probe"
                | "probes"
                | "nonfactual"
        ) {
            return Self::all();
        }
        let names_nonfactual = ns
            .split(',')
            .map(str::trim)
            .any(|s| !s.is_empty() && !classify(s, None).is_factual());
        if names_nonfactual {
            Self::all()
        } else {
            Self::factual_only()
        }
    }
    pub fn admits(self, n: &Node) -> bool {
        self.all || of(n).is_factual()
    }
}

/// Stable partition: factual rows first, non-factual rows after, relative order inside each group unchanged. Lossless
/// (nothing is dropped) and a no-op under an explicit scope or when the pool is uniform.
pub fn demote_nonfactual(nodes: &mut Vec<(Node, f64)>, scope: ProvenanceScope) {
    if scope.all || nodes.iter().all(|(n, _)| of(n).is_factual()) {
        return;
    }
    let taken = std::mem::take(nodes);
    let (mut factual, rest): (Vec<(Node, f64)>, Vec<(Node, f64)>) =
        taken.into_iter().partition(|(n, _)| of(n).is_factual());
    factual.extend(rest);
    *nodes = factual;
}

/// How many candidates the scope refuses to count as support (observability on abstained responses).
pub fn ignored_count(nodes: &[(Node, f64)], scope: ProvenanceScope) -> usize {
    nodes.iter().filter(|(n, _)| !scope.admits(n)).count()
}

#[cfg(test)]
#[path = "provenance_tests.rs"]
mod provenance_tests;
