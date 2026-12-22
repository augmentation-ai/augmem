//! Source-bound context, not inferred coreference. See .
use crate::{
    node::Node,
    scoped::{scope_key, ScopeKey},
    store::Store,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const MAX_ANCHORS: usize = 50;
pub const MAX_ADDITIONS: usize = 8;
pub const MAX_SOURCE_COMPANIONS: usize = 8;
pub const MAX_CHARS: usize = 1500;
const OFFSETS: [i64; 4] = [-1, 1, -2, 2];

/// Supplied by the capture writer; never reconstructed from text or row IDs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub stream: String,
    pub sequence: u64,
    pub speaker: String,
    /// Raw source sequence of the immediately previous semantic message for
    /// versioned capture streams. `sequence` remains the source's original
    /// monotonic row sequence; this pointer avoids treating filtered tool rows
    /// as conversation gaps. Missing on all legacy records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sequence: Option<u64>,
}
impl Position {
    pub fn validate(&self) -> Result<(), String> {
        for (name, text, cap) in [
            ("stream", &self.stream, 256),
            ("speaker", &self.speaker, 128),
        ] {
            if text.trim().is_empty() || text.len() > cap || text.chars().any(char::is_control) {
                return Err(format!("invalid conversation {name}"));
            }
        }
        if self
            .previous_sequence
            .is_some_and(|previous| previous >= self.sequence)
        {
            return Err("invalid conversation predecessor".into());
        }
        Ok(())
    }
}
pub fn parse(value: Option<&serde_json::Value>) -> Result<Option<Position>, String> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => {
            let p: Position = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
            p.validate()?;
            Ok(Some(p))
        }
    }
}
pub fn candidates_enabled() -> bool {
    std::env::var("SUBSTRATE_TURN_CANDIDATES").as_deref() == Ok("1")
}
pub fn scoring_enabled() -> bool {
    std::env::var("SUBSTRATE_TURN_CONTEXT").as_deref() == Ok("1")
}
/// Append read-only source companions to `/context`; disabled unless explicitly armed.
pub fn companions_enabled() -> bool {
    std::env::var("SUBSTRATE_CONTEXT_COMPANIONS").as_deref() == Ok("1")
}

#[derive(Clone, Debug)]
struct Entry {
    position: Position,
    scope: ScopeKey,
    hash: [u8; 32],
}
#[derive(Clone, Default)]
pub struct Graph {
    entries: HashMap<u64, Entry>,
    positions: BTreeMap<(ScopeKey, String, u64), Option<u64>>,
    /// Unique reverse index for explicit predecessor edges. Ambiguous
    /// successors fail closed just like duplicate source positions.
    followers: HashMap<(ScopeKey, String, u64), Option<u64>>,
}
impl Graph {
    pub fn insert(&mut self, n: &Node) {
        let Some(p) = &n.conversation else {
            return;
        };
        if p.validate().is_err()
            || !eligible(n, i64::MAX)
            || n.parent.is_some()
            || n.block.is_some()
        {
            return;
        }
        let scope = scope_key(n);
        let key = (scope.clone(), p.stream.clone(), p.sequence);
        self.positions
            .entry(key)
            .and_modify(|id| {
                if *id != Some(n.id) {
                    *id = None;
                }
            })
            .or_insert(Some(n.id));
        if p.stream.starts_with("native-edge-v1:") {
            if let Some(previous) = p.previous_sequence {
                let parent = (scope.clone(), p.stream.clone(), previous);
                self.followers
                    .entry(parent)
                    .and_modify(|id| {
                        if *id != Some(n.id) {
                            *id = None;
                        }
                    })
                    .or_insert(Some(n.id));
            }
        }
        self.entries.insert(
            n.id,
            Entry {
                position: p.clone(),
                scope,
                hash: n.content_hash,
            },
        );
    }
    fn entry(&self, id: u64) -> Option<&Entry> {
        let e = self.entries.get(&id)?;
        (self.positions.get(&(
            e.scope.clone(),
            e.position.stream.clone(),
            e.position.sequence,
        )) == Some(&Some(id)))
        .then_some(e)
    }
    pub fn neighbors(&self, id: u64) -> Vec<(u64, i64)> {
        let Some(e) = self.entry(id) else {
            return vec![];
        };
        if e.position.stream.starts_with("native-edge-v1:") {
            let direct = self.explicit_neighbors(id);
            let mut out = direct.clone();
            for (middle, offset) in direct {
                for (target, next_offset) in self.explicit_neighbors(middle) {
                    if next_offset.signum() == offset.signum() && target != id {
                        out.push((target, offset.signum() * 2));
                    }
                }
            }
            out.sort_by_key(|(_, offset)| match *offset {
                -1 => 0,
                1 => 1,
                -2 => 2,
                2 => 3,
                _ => 4,
            });
            out.dedup_by_key(|(target, _)| *target);
            return out;
        }
        OFFSETS
            .iter()
            .filter_map(|&d| {
                let seq = e.position.sequence.checked_add_signed(d)?;
                if d.unsigned_abs() == 2 {
                    let middle = e.position.sequence.checked_add_signed(d.signum())?;
                    let middle_id = self
                        .positions
                        .get(&(e.scope.clone(), e.position.stream.clone(), middle))?
                        .as_ref()?;
                    self.entry(*middle_id)?;
                }
                let other = self
                    .positions
                    .get(&(e.scope.clone(), e.position.stream.clone(), seq))?
                    .as_ref()?;
                self.entry(*other)?;
                Some((*other, d))
            })
            .collect()
    }
    fn explicit_neighbors(&self, id: u64) -> Vec<(u64, i64)> {
        let Some(e) = self.entry(id) else {
            return vec![];
        };
        let mut out = Vec::with_capacity(2);
        let key = |sequence| (e.scope.clone(), e.position.stream.clone(), sequence);
        if let Some(previous) = e.position.previous_sequence {
            if let Some(Some(parent)) = self.positions.get(&key(previous)) {
                if self.entry(*parent).is_some() {
                    out.push((*parent, -1));
                }
            }
        }
        if let Some(Some(child)) = self.followers.get(&key(e.position.sequence)) {
            if self.entry(*child).is_some() {
                out.push((*child, 1));
            }
        }
        out
    }
    fn matches(&self, n: &Node) -> bool {
        self.entry(n.id).is_some_and(|e| {
            n.conversation.as_ref() == Some(&e.position)
                && scope_key(n) == e.scope
                && n.content_hash == e.hash
        })
    }
}
fn eligible(n: &Node, now: i64) -> bool {
    n.is_live()
        && n.superseded_by.is_none()
        && n.valid_from <= now
        && n.class == crate::node::Class::Memory
        && n.reach == crate::node::Reach::Ambient
        && crate::evidence::validate_source_integrity(n).is_ok()
}
#[derive(Clone, Default, Serialize)]
pub struct Report {
    pub outcome: String,
    pub anchors: usize,
    pub source_reads: usize,
    pub admitted_ids: Vec<u64>,
    /// True only while prepared additions are retained in the reranker candidate pool.
    pub candidate_additions_applied: bool,
    /// Number of prepared additions removed before delivery or scoring.
    pub candidate_additions_dropped: usize,
    pub scoring_context: BTreeMap<u64, Vec<u64>>,
    pub scoring_characters: usize,
    /// Context-bearing candidate IDs after the final route permutation, aligned with model_texts.
    pub scoring_context_candidate_ids: Vec<u64>,
    /// Context-bearing IDs selected for scorer evaluation (including exact-cache lookup).
    pub scoring_context_scored_ids: Vec<u64>,
    /// Context-bearing IDs in fresh backend score batches that returned valid margins.
    pub scoring_context_forwarded_ids: Vec<u64>,
    /// Prepared context is not evidence that the scorer used it; this records exact ID disposition.
    pub scoring_context_status: String,
    pub scoring_rerank_outcome: String,
    pub scoring_forwards: usize,
    /// Opt-in Experiment-C aggregate telemetry. Never serialized with the
    /// ordinary report because it can reveal filtered-corpus shape.
    #[serde(skip)]
    pub stage_counts: CandidateStageCounts,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CandidateStageCounts {
    pub complete: bool,
    /// This bounded resimulation classifies the same neighborhood after normal
    /// preparation; it is not an exact trace of the original pass decisions.
    pub method: &'static str,
    pub anchors_seen: usize,
    pub anchor_missing_node: usize,
    pub anchor_missing_position: usize,
    pub anchor_invalid_position: usize,
    pub anchor_ineligible: usize,
    pub anchor_integrity_invalid_observed: usize,
    pub anchor_request_scope_rejected: usize,
    pub anchor_acl_rejected: usize,
    pub anchor_graph_mismatch: usize,
    pub anchor_lookup_id_mismatch: usize,
    pub neighbor_edges_seen: usize,
    pub neighbor_already_primary: usize,
    pub neighbor_duplicate_proposal: usize,
    pub candidates_seen: usize,
    pub candidates_eligible: usize,
    pub candidate_missing_node: usize,
    pub candidate_missing_position: usize,
    pub candidate_invalid_position: usize,
    pub candidate_ineligible: usize,
    pub candidate_integrity_invalid_observed: usize,
    pub candidate_request_scope_rejected: usize,
    pub candidate_acl_rejected: usize,
    pub candidate_graph_mismatch: usize,
    pub candidate_lookup_id_mismatch: usize,
    pub candidates_positive_score: usize,
    pub candidates_dropped_count_cap: usize,
}
pub struct Prepared {
    pub hits: Vec<(u64, f64)>,
    pub texts: HashMap<u64, String>,
    pub report: Report,
    versions: HashMap<u64, Node>,
}

/// A source turn adjacent to a ranked center. This is not a ranked retrieval hit.
#[derive(Clone, Debug)]
pub struct Companion {
    pub anchor_id: u64,
    pub offset: i64,
    pub node: Node,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CompanionReport {
    pub outcome: String,
    pub anchors_considered: usize,
    pub candidates: usize,
    pub delivered: usize,
    pub skipped_for_budget: usize,
    pub skipped_for_count_limit: usize,
    pub companion_ids: Vec<u64>,
    /// ID-free stage counts used only by the explicit Experiment-C diagnostic
    /// response. Kept out of the ordinary serialized report.
    #[serde(skip)]
    pub stage_counts: CompanionStageCounts,
}

/// Bounded, ID-free counts for the source-companion candidate path. These are
/// deliberately not serialized with normal serving reports; the wire adapter
/// exposes them only under the lab debug-pool gate and suppresses them when ACL
/// enforcement is active.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CompanionStageCounts {
    pub complete: bool,
    pub anchors_seen: usize,
    pub anchor_missing_node: usize,
    pub anchor_missing_position: usize,
    pub anchor_invalid_position: usize,
    pub anchor_ineligible: usize,
    pub anchor_integrity_invalid_observed: usize,
    pub anchor_request_scope_rejected: usize,
    pub anchor_acl_rejected: usize,
    pub anchor_graph_mismatch: usize,
    pub anchor_lookup_id_mismatch: usize,
    pub neighbor_edges_seen: usize,
    pub neighbor_already_primary: usize,
    pub neighbor_duplicate_proposal: usize,
    pub candidate_missing_node: usize,
    pub candidate_missing_position: usize,
    pub candidate_invalid_position: usize,
    pub candidate_ineligible: usize,
    pub candidate_integrity_invalid_observed: usize,
    pub candidate_request_scope_rejected: usize,
    pub candidate_acl_rejected: usize,
    pub candidate_graph_mismatch: usize,
    pub candidate_lookup_id_mismatch: usize,
    pub candidate_missing_intermediate: usize,
    pub candidates_eligible_before_cap: usize,
    pub candidates_dropped_count_cap: usize,
}

/// Read at most four neighbors for each of the first five actually rendered
/// centers. Read-time validation applies graph identity, source integrity,
/// liveness, validity, ACL, and request filters. The opt-in diagnostic pass
/// separately records integrity failures without changing eligibility.
pub fn companions_store(
    graph: &Graph,
    store: &Store,
    anchors: &[u64],
    primary_ids: &[u64],
    now: i64,
    allowed_node: impl Fn(&Node) -> bool,
    stopped: impl FnMut() -> bool,
) -> (Vec<Companion>, CompanionReport) {
    companions_store_inner(
        graph,
        store,
        anchors,
        primary_ids,
        now,
        allowed_node,
        stopped,
        false,
    )
}

pub fn companions_store_with_diagnostics(
    graph: &Graph,
    store: &Store,
    anchors: &[u64],
    primary_ids: &[u64],
    now: i64,
    diagnostics: bool,
    allowed_node: impl Fn(&Node) -> bool,
    stopped: impl FnMut() -> bool,
) -> (Vec<Companion>, CompanionReport) {
    companions_store_inner(
        graph,
        store,
        anchors,
        primary_ids,
        now,
        allowed_node,
        stopped,
        diagnostics,
    )
}

fn companions_store_inner(
    graph: &Graph,
    store: &Store,
    anchors: &[u64],
    primary_ids: &[u64],
    now: i64,
    allowed_node: impl Fn(&Node) -> bool,
    mut stopped: impl FnMut() -> bool,
    diagnostics: bool,
) -> (Vec<Companion>, CompanionReport) {
    let who = crate::acl::active();
    let primary: HashSet<u64> = primary_ids.iter().copied().collect();
    let mut report = CompanionReport {
        outcome: "prepared".into(),
        ..CompanionReport::default()
    };
    macro_rules! count_stage {
        ($field:ident) => {
            if diagnostics {
                report.stage_counts.$field += 1;
            }
        };
    }
    let mut seen = primary;
    let mut rows = HashMap::<u64, Node>::new();
    let mut proposals = BTreeMap::<u64, (usize, i64)>::new();
    for (rank, &id) in anchors.iter().take(5).enumerate() {
        if stopped() {
            report.outcome = "cancelled".into();
            return (vec![], report);
        }
        count_stage!(anchors_seen);
        let Some(anchor) = store.get_node(id).ok().flatten() else {
            count_stage!(anchor_missing_node);
            continue;
        };
        if anchor.id != id {
            count_stage!(anchor_lookup_id_mismatch);
            continue;
        }
        if who
            .as_ref()
            .is_some_and(|r| !crate::acl::can_read_in(store, r, &anchor))
        {
            count_stage!(anchor_acl_rejected);
            continue;
        }
        let Some(position) = anchor.conversation.as_ref() else {
            count_stage!(anchor_missing_position);
            continue;
        };
        if position.validate().is_err() {
            count_stage!(anchor_invalid_position);
            continue;
        }
        // Record integrity separately; eligible() below already enforces it.
        // Diagnostics must not introduce an additional selection decision.
        if diagnostics && crate::evidence::validate_source_integrity(&anchor).is_err() {
            count_stage!(anchor_integrity_invalid_observed);
        }
        if !eligible(&anchor, now) {
            count_stage!(anchor_ineligible);
            continue;
        }
        if !graph.matches(&anchor) {
            count_stage!(anchor_graph_mismatch);
            continue;
        }
        if !allowed_node(&anchor) {
            count_stage!(anchor_request_scope_rejected);
            continue;
        }
        rows.insert(id, anchor);
        report.anchors_considered += 1;
        for (other, offset) in graph.neighbors(id) {
            count_stage!(neighbor_edges_seen);
            if seen.contains(&other) {
                count_stage!(neighbor_already_primary);
                continue;
            }
            if let Some(old) = proposals.get_mut(&other) {
                count_stage!(neighbor_duplicate_proposal);
                if (rank, offset.unsigned_abs(), offset) < (old.0, old.1.unsigned_abs(), old.1) {
                    *old = (rank, offset);
                }
            } else {
                proposals.insert(other, (rank, offset));
            }
        }
    }
    // Read each proposed source once, plus any immediate positions needed to
    // prove a two-hop edge. The graph's neighbor list is already bounded.
    let mut required = BTreeSet::new();
    for (&id, &(rank, offset)) in &proposals {
        required.insert(id);
        if offset.unsigned_abs() == 2 {
            if let Some((middle, _)) = graph
                .neighbors(anchors[rank])
                .into_iter()
                .find(|(_, d)| d.unsigned_abs() == 1 && d.signum() == offset.signum())
            {
                required.insert(middle);
            }
        }
    }
    for id in required {
        if stopped() {
            report.outcome = "cancelled".into();
            return (vec![], report);
        }
        if rows.contains_key(&id) {
            continue;
        }
        let is_candidate = proposals.contains_key(&id);
        let Some(n) = store.get_node(id).ok().flatten() else {
            if is_candidate {
                count_stage!(candidate_missing_node);
            }
            continue;
        };
        if n.id != id {
            if is_candidate {
                count_stage!(candidate_lookup_id_mismatch);
            }
            continue;
        }
        if who
            .as_ref()
            .is_some_and(|r| !crate::acl::can_read_in(store, r, &n))
        {
            if is_candidate {
                count_stage!(candidate_acl_rejected);
            }
            continue;
        }
        let Some(position) = n.conversation.as_ref() else {
            if is_candidate {
                count_stage!(candidate_missing_position);
            }
            continue;
        };
        if position.validate().is_err() {
            if is_candidate {
                count_stage!(candidate_invalid_position);
            }
            continue;
        }
        if diagnostics && crate::evidence::validate_source_integrity(&n).is_err() && is_candidate {
            count_stage!(candidate_integrity_invalid_observed);
        }
        if !eligible(&n, now) {
            if is_candidate {
                count_stage!(candidate_ineligible);
            }
            continue;
        }
        if !graph.matches(&n) {
            if is_candidate {
                count_stage!(candidate_graph_mismatch);
            }
            continue;
        }
        if !allowed_node(&n) {
            if is_candidate {
                count_stage!(candidate_request_scope_rejected);
            }
            continue;
        }
        rows.insert(id, n);
    }
    let mut ordered: Vec<_> = proposals
        .into_iter()
        .filter_map(|(id, (rank, offset))| rows.get(&id).map(|n| (rank, offset, id, n.clone())))
        .collect();
    ordered.sort_by_key(|(rank, offset, id, _)| (*rank, offset.unsigned_abs(), *id));
    let mut out = Vec::new();
    for (rank, offset, id, node) in ordered {
        let anchor_id = anchors[rank];
        // For a two-hop source the intermediate position must also survive
        // read-time checks; otherwise the adjacency relation is incomplete.
        if offset.unsigned_abs() == 2 {
            let mid = graph
                .neighbors(anchor_id)
                .into_iter()
                .find(|(_, d)| d.unsigned_abs() == 1 && d.signum() == offset.signum())
                .map(|(id, _)| id);
            if !mid.is_some_and(|mid| rows.contains_key(&mid)) {
                count_stage!(candidate_missing_intermediate);
                continue;
            }
        }
        if seen.insert(id) {
            count_stage!(candidates_eligible_before_cap);
            out.push(Companion {
                anchor_id,
                offset,
                node,
            });
        }
    }
    if diagnostics {
        report.stage_counts.candidates_dropped_count_cap =
            out.len().saturating_sub(MAX_SOURCE_COMPANIONS);
    }
    out.truncate(MAX_SOURCE_COMPANIONS);
    report.candidates = out.len();
    if diagnostics {
        report.stage_counts.complete = true;
    }
    (out, report)
}
fn unchanged(hits: &[(u64, f64)], outcome: &str) -> Prepared {
    Prepared {
        hits: hits.to_vec(),
        texts: HashMap::new(),
        versions: HashMap::new(),
        report: Report {
            outcome: outcome.into(),
            ..Report::default()
        },
    }
}

/// Work is bounded by 50 anchors, four proposals per anchor, then four context
/// reads per distinct candidate (at most 1250 reads). On cancellation, discard
/// the entire arm. Access checks precede text use, scoring and diagnostics.
pub fn prepare(
    graph: &Graph,
    hits: &[(u64, f64)],
    query_df: &[(String, usize)],
    n_units: usize,
    now: i64,
    add: bool,
    scoring: bool,
    mut get: impl FnMut(u64) -> Option<Node>,
    mut stopped: impl FnMut() -> bool,
) -> Prepared {
    if !add && !scoring {
        return unchanged(hits, "disabled");
    }
    if hits.len() > 128 || hits.iter().any(|(_, s)| !s.is_finite()) {
        return unchanged(hits, "pool_out_of_bounds");
    }
    let mut report = Report {
        outcome: "prepared".into(),
        ..Report::default()
    };
    let base: HashSet<_> = hits.iter().map(|(id, _)| *id).collect();
    let mut proposals = BTreeMap::<u64, (usize, u64)>::new();
    for (rank, &(id, _)) in hits.iter().take(MAX_ANCHORS).enumerate() {
        if stopped() {
            return unchanged(hits, "cancelled");
        }
        if graph.entry(id).is_none() {
            continue;
        }
        report.anchors += 1;
        if add {
            for (other, d) in graph.neighbors(id) {
                proposals
                    .entry(other)
                    .and_modify(|old| *old = (*old).min((rank, d.unsigned_abs())))
                    .or_insert((rank, d.unsigned_abs()));
            }
        }
    }
    let centers: BTreeSet<_> = hits
        .iter()
        .take(MAX_ANCHORS)
        .map(|(id, _)| *id)
        .chain(proposals.keys().copied())
        .collect();
    let ids: BTreeSet<_> = centers
        .iter()
        .copied()
        .chain(
            centers
                .iter()
                .flat_map(|id| graph.neighbors(*id).into_iter().map(|(id, _)| id)),
        )
        .collect();
    let mut nodes = HashMap::new();
    for id in ids {
        if stopped() {
            return unchanged(hits, "cancelled");
        }
        report.source_reads += 1;
        if let Some(n) = get(id).filter(|n| n.id == id && graph.matches(n) && eligible(n, now)) {
            nodes.insert(id, n);
        }
    }
    // Only anchors that still exist in the same source generation may fan out.
    proposals.clear();
    report.anchors = 0;
    for (rank, &(id, _)) in hits
        .iter()
        .take(MAX_ANCHORS)
        .enumerate()
        .filter(|(_, (id, _))| nodes.contains_key(id))
    {
        report.anchors += 1;
        if add {
            for (other, offset) in validated_neighbors(graph, id, &nodes) {
                report.stage_counts.neighbor_edges_seen += 1;
                if base.contains(&other) {
                    report.stage_counts.neighbor_already_primary += 1;
                    continue;
                }
                if let Some(order) = proposals.get_mut(&other) {
                    report.stage_counts.neighbor_duplicate_proposal += 1;
                    *order = (*order).min((rank, offset.unsigned_abs()));
                } else {
                    proposals.insert(other, (rank, offset.unsigned_abs()));
                }
            }
        }
    }
    let weights: HashMap<String, f64> = query_df
        .iter()
        .map(|(term, df)| {
            let df = (*df).min(n_units) as f64;
            (
                term.clone(),
                (1.0 + (n_units as f64 - df + 0.5) / (df + 0.5)).ln(),
            )
        })
        .collect();
    let own: HashMap<u64, f64> = nodes
        .values()
        .map(|n| {
            // Float accumulation order is observable at the cutoff. Randomized
            // HashSet iteration made identical requests swap near-tied candidates.
            let tokens: BTreeSet<_> = crate::index::tokenize(&n.content).into_iter().collect();
            (n.id, tokens.iter().filter_map(|t| weights.get(t)).sum())
        })
        .collect();
    let mut scored: Vec<_> = proposals
        .into_iter()
        .filter(|(id, _)| !base.contains(id) && nodes.contains_key(id))
        .map(|(id, order)| {
            let linked: f64 = validated_neighbors(graph, id, &nodes)
                .iter()
                .filter_map(|(other, _)| own.get(other))
                .sum();
            (id, own[&id] + 0.5 * linked, order)
        })
        .filter(|(_, score, _)| *score > 0.0)
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.2.cmp(&b.2)).then(a.0.cmp(&b.0)));
    report.stage_counts.candidates_positive_score = scored.len();
    report.stage_counts.candidates_dropped_count_cap = scored.len().saturating_sub(MAX_ADDITIONS);
    let mut result = unchanged(hits, "prepared");
    for (id, _, _) in scored.into_iter().take(MAX_ADDITIONS) {
        // This is a candidate admission, not a model confidence or fusion vote.
        result.hits.push((id, 0.0));
        report.admitted_ids.push(id);
    }
    if scoring {
        report.scoring_context_status = "prepared".into();
        for &(id, _) in &result.hits {
            if stopped() {
                return unchanged(hits, "cancelled");
            }
            let Some(center) = nodes.get(&id) else {
                continue;
            };
            let neighbors: Vec<_> = validated_neighbors(graph, id, &nodes)
                .into_iter()
                .filter_map(|(other, offset)| nodes.get(&other).map(|n| (n, offset)))
                .collect();
            if let Some((text, used)) = scoring_text(center, &neighbors) {
                report.scoring_characters += text.chars().count();
                report.scoring_context.insert(id, used);
                result.texts.insert(id, text);
            }
        }
    }
    if stopped() {
        return unchanged(hits, "cancelled");
    }
    result.report = report;
    result.versions = nodes;
    result
}

/// A two-turn dependency is usable only when its immediate turn also survived
/// read-time validation. This closes gaps caused by retired, stale, or refused
/// intermediate nodes as well as sequence numbers that were never captured.
fn validated_neighbors(graph: &Graph, id: u64, nodes: &HashMap<u64, Node>) -> Vec<(u64, i64)> {
    let neighbors = graph.neighbors(id);
    neighbors
        .iter()
        .copied()
        .filter(|(other, offset)| {
            nodes.contains_key(other)
                && (offset.unsigned_abs() != 2 || {
                    let adjacent = neighbors
                        .iter()
                        .find(|(_, d)| *d == offset.signum())
                        .map(|(mid, _)| *mid);
                    adjacent.is_some_and(|mid| nodes.contains_key(&mid))
                })
        })
        .collect()
}

fn scoring_text(center: &Node, neighbors: &[(&Node, i64)]) -> Option<(String, Vec<u64>)> {
    if neighbors.is_empty() || center.content.chars().count() > 1000 {
        return None;
    }
    let p = center.conversation.as_ref()?;
    let mut text = format!(
        "Target passage (speaker {}):\n{}\nContext only; each passage has its own speaker:\n",
        serde_json::to_string(&p.speaker).ok()?,
        center.content
    );
    let mut used = Vec::new();
    for (i, &(n, offset)) in neighbors.iter().enumerate() {
        let p = n.conversation.as_ref()?;
        let label = format!(
            "\nTurn {offset:+}, speaker {}: ",
            serde_json::to_string(&p.speaker).ok()?
        );
        let remaining = MAX_CHARS.saturating_sub(text.chars().count());
        let share = remaining / (neighbors.len() - i);
        let body_cap = share.saturating_sub(label.chars().count() + 1);
        if body_cap < 24 {
            continue;
        }
        text.push_str(&label);
        text.extend(n.content.chars().take(body_cap));
        if n.content.chars().count() > body_cap {
            text.push('…');
        }
        used.push(n.id);
    }
    if used.is_empty() {
        None
    } else {
        Some((text, used))
    }
}

pub fn prepare_store(
    graph: &Graph,
    store: &Store,
    hits: &[(u64, f64)],
    query_df: &[(String, usize)],
    n_units: usize,
    now: i64,
    add: bool,
    scoring: bool,
    allowed_node: impl Fn(&Node) -> bool,
    stopped: impl FnMut() -> bool,
) -> Prepared {
    prepare_store_with_diagnostics(
        graph,
        store,
        hits,
        query_df,
        n_units,
        now,
        add,
        scoring,
        false,
        allowed_node,
        stopped,
    )
}

/// Same production preparation path with an opt-in bounded second-pass
/// classification receipt. Only callers explicitly requesting diagnostics pay
/// for the extra store reads; output/ranking remain identical.
pub fn prepare_store_with_diagnostics(
    graph: &Graph,
    store: &Store,
    hits: &[(u64, f64)],
    query_df: &[(String, usize)],
    n_units: usize,
    now: i64,
    add: bool,
    scoring: bool,
    diagnostics: bool,
    allowed_node: impl Fn(&Node) -> bool,
    mut stopped: impl FnMut() -> bool,
) -> Prepared {
    let who = crate::acl::active();
    let mut prepared = prepare(
        graph,
        hits,
        query_df,
        n_units,
        now,
        add,
        scoring,
        |id| {
            store.get_node(id).ok().flatten().filter(|n| {
                allowed_node(n)
                    && who
                        .as_ref()
                        .is_none_or(|r| crate::acl::can_read_in(store, r, n))
            })
        },
        &mut stopped,
    );
    if diagnostics && (add || scoring) && prepared.report.outcome != "cancelled" {
        let traced = candidate_stage_counts(graph, store, hits, now, &allowed_node, &mut stopped);
        prepared.report.stage_counts.method = traced.method;
        prepared.report.stage_counts.anchor_missing_node += traced.anchor_missing_node;
        prepared.report.stage_counts.anchor_missing_position += traced.anchor_missing_position;
        prepared.report.stage_counts.anchor_invalid_position += traced.anchor_invalid_position;
        prepared.report.stage_counts.anchor_ineligible += traced.anchor_ineligible;
        prepared
            .report
            .stage_counts
            .anchor_integrity_invalid_observed += traced.anchor_integrity_invalid_observed;
        prepared.report.stage_counts.anchor_request_scope_rejected +=
            traced.anchor_request_scope_rejected;
        prepared.report.stage_counts.anchor_acl_rejected += traced.anchor_acl_rejected;
        prepared.report.stage_counts.anchor_graph_mismatch += traced.anchor_graph_mismatch;
        prepared.report.stage_counts.anchor_lookup_id_mismatch += traced.anchor_lookup_id_mismatch;
        prepared.report.stage_counts.candidates_seen += traced.candidates_seen;
        prepared.report.stage_counts.candidates_eligible += traced.candidates_eligible;
        prepared.report.stage_counts.candidate_missing_node += traced.candidate_missing_node;
        prepared.report.stage_counts.candidate_missing_position +=
            traced.candidate_missing_position;
        prepared.report.stage_counts.candidate_invalid_position +=
            traced.candidate_invalid_position;
        prepared.report.stage_counts.candidate_ineligible += traced.candidate_ineligible;
        prepared
            .report
            .stage_counts
            .candidate_integrity_invalid_observed += traced.candidate_integrity_invalid_observed;
        prepared
            .report
            .stage_counts
            .candidate_request_scope_rejected += traced.candidate_request_scope_rejected;
        prepared.report.stage_counts.candidate_acl_rejected += traced.candidate_acl_rejected;
        prepared.report.stage_counts.candidate_graph_mismatch += traced.candidate_graph_mismatch;
        prepared.report.stage_counts.candidate_lookup_id_mismatch +=
            traced.candidate_lookup_id_mismatch;
        prepared.report.stage_counts.anchors_seen = traced.anchors_seen;
        prepared.report.stage_counts.complete = traced.complete;
    }
    prepared
}

fn candidate_stage_counts(
    graph: &Graph,
    store: &Store,
    hits: &[(u64, f64)],
    now: i64,
    allowed_node: &impl Fn(&Node) -> bool,
    stopped: &mut impl FnMut() -> bool,
) -> CandidateStageCounts {
    let who = crate::acl::active();
    let primary: HashSet<u64> = hits.iter().map(|(id, _)| *id).collect();
    let mut counts = CandidateStageCounts::default();
    counts.method = "bounded_resimulation_with_actual_scoring_counts";
    let mut proposals = BTreeMap::<u64, (usize, u64)>::new();
    for (rank, &(id, _)) in hits.iter().take(MAX_ANCHORS).enumerate() {
        if stopped() {
            return counts;
        }
        counts.anchors_seen += 1;
        let Some(node) = store.get_node(id).ok().flatten() else {
            counts.anchor_missing_node += 1;
            continue;
        };
        if node.id != id {
            counts.anchor_lookup_id_mismatch += 1;
            continue;
        }
        if who
            .as_ref()
            .is_some_and(|r| !crate::acl::can_read_in(store, r, &node))
        {
            counts.anchor_acl_rejected += 1;
            continue;
        }
        let Some(position) = node.conversation.as_ref() else {
            counts.anchor_missing_position += 1;
            continue;
        };
        if position.validate().is_err() {
            counts.anchor_invalid_position += 1;
            continue;
        }
        if crate::evidence::validate_source_integrity(&node).is_err() {
            counts.anchor_integrity_invalid_observed += 1;
        }
        if !eligible(&node, now) {
            counts.anchor_ineligible += 1;
            continue;
        }
        if !graph.matches(&node) {
            counts.anchor_graph_mismatch += 1;
            continue;
        }
        if !allowed_node(&node) {
            counts.anchor_request_scope_rejected += 1;
            continue;
        }
        for (other, distance) in graph.neighbors(id) {
            if primary.contains(&other) {
                continue;
            }
            proposals
                .entry(other)
                .and_modify(|old| *old = (*old).min((rank, distance.unsigned_abs())))
                .or_insert((rank, distance.unsigned_abs()));
        }
    }
    for id in proposals.keys().copied() {
        if stopped() {
            return counts;
        }
        counts.candidates_seen += 1;
        let Some(node) = store.get_node(id).ok().flatten() else {
            counts.candidate_missing_node += 1;
            continue;
        };
        if node.id != id {
            counts.candidate_lookup_id_mismatch += 1;
            continue;
        }
        if who
            .as_ref()
            .is_some_and(|r| !crate::acl::can_read_in(store, r, &node))
        {
            counts.candidate_acl_rejected += 1;
            continue;
        }
        let Some(position) = node.conversation.as_ref() else {
            counts.candidate_missing_position += 1;
            continue;
        };
        if position.validate().is_err() {
            counts.candidate_invalid_position += 1;
            continue;
        }
        if crate::evidence::validate_source_integrity(&node).is_err() {
            counts.candidate_integrity_invalid_observed += 1;
        }
        if !eligible(&node, now) {
            counts.candidate_ineligible += 1;
            continue;
        }
        if !graph.matches(&node) {
            counts.candidate_graph_mismatch += 1;
            continue;
        }
        if !allowed_node(&node) {
            counts.candidate_request_scope_rejected += 1;
        } else {
            counts.candidates_eligible += 1;
        }
    }
    counts.complete = true;
    counts
}

impl Prepared {
    /// Remove speculative context before it can reach a scorer or response.
    /// `admitted_ids` stays as preparation evidence; the applied/dropped fields
    /// describe what happened to those ids.
    pub fn discard_unapplied(
        &mut self,
        hits: &mut Vec<(u64, f64)>,
        outcome: &str,
        status: &str,
    ) -> usize {
        let admitted: HashSet<u64> = self.report.admitted_ids.iter().copied().collect();
        let before = hits.len();
        hits.retain(|(id, _)| !admitted.contains(id));
        let dropped = before - hits.len();
        self.report.candidate_additions_applied = false;
        self.report.candidate_additions_dropped += dropped;
        self.report.outcome = outcome.to_owned();
        self.report.scoring_context_status = status.to_owned();
        self.report.scoring_rerank_outcome.clear();
        self.report.scoring_forwards = 0;
        self.texts.clear();
        self.versions.clear();
        dropped
    }

    /// Record context-bearing IDs supplied, policy-selected, and present in successful fresh
    /// score batches. Global scorer outcome alone cannot establish this.
    pub fn record_scoring_result(
        &mut self,
        outcome: &str,
        context_candidate_ids: &[u64],
        scored_ids: &[u64],
        forwarded_ids: &[u64],
    ) {
        self.report.scoring_rerank_outcome = outcome.to_owned();
        self.report.scoring_forwards = forwarded_ids.len();
        let prepared: HashSet<u64> = self.report.scoring_context.keys().copied().collect();
        self.report.scoring_context_candidate_ids = context_candidate_ids
            .iter()
            .copied()
            .filter(|id| prepared.contains(id))
            .collect();
        let candidates: HashSet<u64> = self
            .report
            .scoring_context_candidate_ids
            .iter()
            .copied()
            .collect();
        self.report.scoring_context_scored_ids = scored_ids
            .iter()
            .copied()
            .filter(|id| candidates.contains(id))
            .collect();
        self.report.scoring_context_forwarded_ids = forwarded_ids
            .iter()
            .copied()
            .filter(|id| candidates.contains(id))
            .collect();
        let forwarded_context: HashSet<u64> = self
            .report
            .scoring_context_forwarded_ids
            .iter()
            .copied()
            .collect();
        self.report.scoring_context_status = if self.report.scoring_context.is_empty() {
            "no_context_prepared".into()
        } else if self.report.scoring_context_candidate_ids.is_empty() {
            "context_not_in_model_candidates".into()
        } else if matches!(outcome, "model" | "model_partial")
            && !self.report.scoring_context_forwarded_ids.is_empty()
        {
            if outcome == "model" && candidates.is_subset(&forwarded_context) {
                "forwarded_all_context_candidates".into()
            } else {
                "forwarded_some_context_candidates".into()
            }
        } else if outcome == "model_cache" && !self.report.scoring_context_scored_ids.is_empty() {
            "context_scored_from_cache".into()
        } else {
            if !self.report.scoring_context_forwarded_ids.is_empty() {
                "context_forwarded_but_rerank_outcome_unused".into()
            } else {
                "prepared_not_forwarded".into()
            }
        };
        self.report.outcome = match self.report.scoring_context_status.as_str() {
            "forwarded_all_context_candidates" => "scoring_forwarded_all_context_candidates".into(),
            "forwarded_some_context_candidates" => {
                "scoring_forwarded_some_context_candidates".into()
            }
            "context_scored_from_cache" => "scoring_context_cache_hit".into(),
            "context_forwarded_but_rerank_outcome_unused" => {
                "scoring_forwarded_context_outcome_unused".into()
            }
            "prepared_not_forwarded" => format!("scoring_context_not_forwarded_{outcome}"),
            _ => "prepared_context_not_forwarded".into(),
        };
    }

    /// Revalidate the entire source dependency set immediately before scoring.
    /// A write between candidate preparation and hydration cannot mix generations.
    pub fn still_current(&self, store: &Store, now: i64) -> bool {
        let who = crate::acl::active();
        self.versions.values().all(|old| {
            store.get_node(old.id).ok().flatten().is_some_and(|n| {
                eligible(&n, now)
                    && n.content_hash == old.content_hash
                    && n.conversation == old.conversation
                    && scope_key(&n) == scope_key(old)
                    && n.valid_from == old.valid_from
                    && who
                        .as_ref()
                        .is_none_or(|r| crate::acl::can_read_in(store, r, &n))
            })
        })
    }
}

#[cfg(test)]
#[path = "turn_context_tests.rs"]
mod tests;

/// Repeated content from separate captured turns is not duplicate evidence.
pub fn evidence_key(n: &Node) -> [u8; 32] {
    if n.conversation.is_some() {
        crate::index::conversation_content_key(
            &n.namespace,
            &n.content_hash,
            n.conversation.as_ref(),
        )
    } else {
        n.content_hash
    }
}
