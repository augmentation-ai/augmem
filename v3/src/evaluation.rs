//! Frozen-suite evaluator and measured-outcome bridge to the existing SRS.
//! This module cannot open a store, perform network IO, or change serving knobs.
use crate::srs::{Grade, Memory, Params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA: &str = "augmem.evaluation/1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIdentity {
    pub source_revision: String,
    pub binary_sha256: String,
    pub store_sha256: String,
    pub encoder_era: String,
    pub assets_sha256: BTreeMap<String, String>,
    pub policy_sha256: String,
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn label(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}
impl RuntimeIdentity {
    fn validate(&self) -> Result<(), String> {
        if !hex(&self.source_revision, 40)
            || !hex(&self.binary_sha256, 64)
            || !hex(&self.store_sha256, 64)
            || !hex(&self.encoder_era, 16)
            || !hex(&self.policy_sha256, 64)
            || self.assets_sha256.is_empty()
            || self
                .assets_sha256
                .iter()
                .any(|(k, v)| !label(k) || !hex(v, 64))
        {
            return Err("invalid runtime identity; source, binary, store, era, assets and policy are required".into());
        }
        Ok(())
    }
}

/// IDs are never compared outside their namespace and pinned content version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub namespace: String,
    pub id: u64,
    pub content_blake3: String,
}
impl Source {
    fn validate(&self) -> Result<(), String> {
        if !label(&self.namespace) || self.id == 0 || !hex(&self.content_blake3, 64) {
            Err("invalid source binding".into())
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Development,
    HeldOut,
    Diagnostic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub category: String,
    pub split: Split,
    /// Each group is required; any source within a group satisfies it.
    /// None means unresolved gold, retained as a miss in the denominator.
    pub gold: Option<Vec<Vec<Source>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub run_id: String,
    pub suite: String,
    pub suite_version: String,
    pub query_set_sha256: String,
    pub source_catalog_blake3: String,
    pub expected_cases: usize,
    pub emit_width: usize,
    pub runtime: RuntimeIdentity,
    pub cases: Vec<Case>,
}
impl Manifest {
    pub fn validate(&self) -> Result<(), String> {
        self.runtime.validate()?;
        if self.schema != SCHEMA
            || !label(&self.run_id)
            || !label(&self.suite)
            || !label(&self.suite_version)
            || !hex(&self.query_set_sha256, 64)
            || !hex(&self.source_catalog_blake3, 64)
            || self.expected_cases == 0
            || self.expected_cases != self.cases.len()
            || !(1..=64).contains(&self.emit_width)
        {
            return Err("invalid manifest or denominator".into());
        }
        let mut ids = BTreeSet::new();
        for c in &self.cases {
            if !label(&c.id) || !label(&c.category) || !ids.insert(&c.id) {
                return Err("invalid or duplicate case id/category".into());
            }
            if let Some(groups) = &c.gold {
                if groups.is_empty() {
                    return Err("empty gold is not unresolved gold; use null".into());
                }
                let mut seen = BTreeSet::new();
                for group in groups {
                    if group.is_empty() {
                        return Err("empty gold alternative group".into());
                    }
                    for s in group {
                        s.validate()?;
                        if !seen.insert((&s.namespace, s.id)) {
                            return Err(
                                "gold source identity repeated across alternatives/groups".into()
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }
    /// Label identity is independent of runtime so a paired policy comparison
    /// can change only its explicitly recorded runtime, never its denominator.
    pub fn suite_digest(&self) -> String {
        let value = (
            &self.schema,
            &self.suite,
            &self.suite_version,
            &self.query_set_sha256,
            &self.source_catalog_blake3,
            self.expected_cases,
            self.emit_width,
            &self.cases,
        );
        blake3::hash(&serde_json::to_vec(&value).expect("serializable suite"))
            .to_hex()
            .to_string()
    }
}

/// Frozen source bodies are scorer-private, never sent with a serving query.
/// Pinning the catalog proves byte/source consistency, not external factual truth.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusSource {
    pub source: Source,
    pub text: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCatalog {
    pub sources: Vec<CorpusSource>,
}
impl SourceCatalog {
    pub fn digest(&self) -> String {
        blake3::hash(&serde_json::to_vec(self).expect("serializable source catalog"))
            .to_hex()
            .to_string()
    }
    fn bind<'a>(&'a self, m: &Manifest) -> Result<BTreeMap<Source, &'a str>, String> {
        if self.digest() != m.source_catalog_blake3 {
            return Err("source catalog digest mismatch".into());
        }
        let mut map = BTreeMap::new();
        let mut identities = BTreeSet::new();
        for item in &self.sources {
            item.source.validate()?;
            if blake3::hash(item.text.as_bytes()).to_hex().as_str() != item.source.content_blake3
                || !identities.insert((&item.source.namespace, item.source.id))
            {
                return Err("source catalog has a hash mismatch or ambiguous identity".into());
            }
            map.insert(item.source.clone(), item.text.as_str());
        }
        for c in &m.cases {
            if let Some(gold) = &c.gold {
                if gold.iter().flatten().any(|s| !map.contains_key(s)) {
                    return Err(format!("gold source absent from frozen catalog: {}", c.id));
                }
            }
        }
        Ok(map)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Complete,
    Timeout,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivered {
    pub source: Source,
    /// Actual rendered bytes, never regenerated from the source store by the scorer.
    pub text: String,
    /// Present only when a non-literal V3 rendering was reconstructed from one
    /// exact contiguous source span and the pinned renderer transforms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<ExcerptBinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExcerptBasis {
    Raw,
    V3Compact1,
}

/// Versioned, source-relative byte span used only to verify a transformed
/// excerpt. Offsets are UTF-8 byte offsets into the declared basis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExcerptBinding {
    pub schema: String,
    pub basis: ExcerptBasis,
    pub start_utf8: usize,
    pub end_utf8: usize,
    pub prefix_ellipsis: bool,
    pub suffix_ellipsis: bool,
}

/// Maintained-runner input to the separate binding command. Captured bytes and
/// proof are retained verbatim; the ordinary Observation wire format is not
/// extended with binder-only capture material.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindObservation {
    pub observation: Observation,
    pub capture: Option<BindCapture>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindCapture {
    pub schema: String,
    pub namespace: String,
    pub requested_budget_bytes: usize,
    pub context_v3: String,
    pub receipt: serde_json::Value,
    pub capture_runner_sha256: String,
    pub capture_helper_sha256: String,
    pub context_v3_sha256: String,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub case_id: String,
    pub runtime: RuntimeIdentity,
    pub outcome: Outcome,
    pub ranked: Vec<Source>,
    pub referenced: Vec<Source>,
    pub delivered: Vec<Delivered>,
    /// False when a historical runner retained identities but not rendered bytes.
    /// Missing field retains the original /1 contract: complete delivery capture.
    #[serde(default = "observed_by_contract", skip_serializing_if = "is_true")]
    pub delivery_observed: bool,
}
fn observed_by_contract() -> bool {
    true
}
fn is_true(value: &bool) -> bool {
    *value
}
fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub any: bool,
    pub all: bool,
}
fn coverage(gold: &Option<Vec<Vec<Source>>>, sources: &[&Source]) -> Coverage {
    let Some(groups) = gold else {
        return Coverage::default();
    };
    let hits = groups
        .iter()
        .filter(|g| g.iter().any(|s| sources.contains(&s)))
        .count();
    Coverage {
        any: hits > 0,
        all: hits == groups.len(),
    }
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    pub ranked: Coverage,
    pub referenced: Coverage,
    pub delivered: Coverage,
    pub exact_source: Coverage,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseResult {
    pub id: String,
    pub category: String,
    pub split: Split,
    pub outcome: Outcome,
    pub unresolved: bool,
    #[serde(default = "observed_by_contract", skip_serializing_if = "is_true")]
    pub delivery_observed: bool,
    pub metrics: Metrics,
    /// Report-only unless development + complete + resolvable. No node IDs or text.
    pub development_reviews: Vec<Review>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Review {
    pub group: usize,
    pub grade: Grade,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub any: usize,
    pub all: usize,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub cases: usize,
    pub errors: usize,
    pub unresolved: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub delivery_unobserved: usize,
    pub ranked: Counts,
    pub referenced: Counts,
    pub delivered: Counts,
    pub exact_source: Counts,
}
impl Summary {
    fn add(&mut self, r: &CaseResult) {
        self.cases += 1;
        self.errors += usize::from(r.outcome != Outcome::Complete);
        self.unresolved += usize::from(r.unresolved);
        self.delivery_unobserved += usize::from(!r.delivery_observed);
        for (counter, metric) in [
            (&mut self.ranked, r.metrics.ranked),
            (&mut self.referenced, r.metrics.referenced),
            (&mut self.delivered, r.metrics.delivered),
            (&mut self.exact_source, r.metrics.exact_source),
        ] {
            counter.any += usize::from(metric.any);
            counter.all += usize::from(metric.all);
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub run_id: String,
    pub suite_digest: String,
    pub manifest_blake3: String,
    pub runtime: RuntimeIdentity,
    /// Artifact identities are declarations from the runner; the pure scorer
    /// checks consistency and source bytes, not executable/build attestation.
    pub provenance_validation: String,
    pub primary: Summary,
    pub diagnostic: Summary,
    pub by_split_category: BTreeMap<String, Summary>,
    pub cases: Vec<CaseResult>,
}

fn validate_observation(
    o: &Observation,
    m: &Manifest,
    catalog: &BTreeMap<Source, &str>,
) -> Result<(), String> {
    if o.runtime != m.runtime {
        return Err(format!("runtime identity mismatch: {}", o.case_id));
    }
    if !o.delivery_observed && !o.delivered.is_empty() {
        return Err("unobserved delivery cannot carry claimed delivered bytes".into());
    }
    if o.ranked.len() > m.emit_width || o.referenced.len() > 128 || o.delivered.len() > 128 {
        return Err(format!("observation exceeds frozen limits: {}", o.case_id));
    }
    if o.outcome != Outcome::Complete
        && (!o.ranked.is_empty() || !o.referenced.is_empty() || !o.delivered.is_empty())
    {
        return Err(format!(
            "failed observation carries scored evidence: {}",
            o.case_id
        ));
    }
    for list in [
        o.ranked.iter().collect::<Vec<_>>(),
        o.referenced.iter().collect(),
        o.delivered.iter().map(|d| &d.source).collect(),
    ] {
        let mut seen = BTreeSet::new();
        for s in list {
            s.validate()?;
            if !catalog.contains_key(s) {
                return Err("observed source absent from frozen catalog".into());
            }
            if !seen.insert((&s.namespace, s.id)) {
                return Err("duplicate source identity in stage".into());
            }
        }
    }
    for s in &o.ranked {
        if !o.referenced.contains(s) {
            return Err("ranked source absent from reference bindings".into());
        }
    }
    for d in &o.delivered {
        if !o.referenced.contains(&d.source) || d.text.trim().is_empty() || d.text.len() > 1_048_576
        {
            return Err("invalid or unreferenced delivery".into());
        }
        // Initial contract accepts literal excerpts only. Escaping, joined
        // spans and rewritten summaries need a separately verified adapter.
        match &d.binding {
            None if !catalog[&d.source].contains(d.text.as_str()) => {
                return Err(
                    "delivered bytes are not a literal excerpt of the referenced source".into(),
                );
            }
            Some(binding) => validate_excerpt_binding(binding, &d.text, catalog[&d.source])?,
            _ => {}
        }
    }
    Ok(())
}

pub const EXCERPT_BINDING_SCHEMA: &str = "augmentation-ai.v3-excerpt-binding/1";
/// Byte clamp in the renderer revision producing augmem.v3-delivery/1.
pub const V3_DELIVERY_BUDGET_MAX: usize = 4200;

fn render_bound_span(binding: &ExcerptBinding, source: &str) -> Result<String, String> {
    if binding.schema != EXCERPT_BINDING_SCHEMA || binding.start_utf8 >= binding.end_utf8 {
        return Err("invalid or empty transformed excerpt binding".into());
    }
    let basis = match binding.basis {
        ExcerptBasis::Raw => source.to_owned(),
        ExcerptBasis::V3Compact1 => crate::context::v3_compact(source.trim()),
    };
    if binding.end_utf8 > basis.len()
        || !basis.is_char_boundary(binding.start_utf8)
        || !basis.is_char_boundary(binding.end_utf8)
    {
        return Err("transformed excerpt offsets are outside UTF-8 boundaries".into());
    }
    let span = &basis[binding.start_utf8..binding.end_utf8];
    if span.trim().is_empty() {
        return Err("empty transformed excerpt span".into());
    }
    let mut rendered = String::with_capacity(span.len() + 6);
    if binding.prefix_ellipsis {
        rendered.push_str("...");
    }
    rendered.push_str(span);
    if binding.suffix_ellipsis {
        rendered.push_str("...");
    }
    Ok(crate::context::v3_body(&rendered))
}

fn validate_excerpt_binding(
    binding: &ExcerptBinding,
    actual: &str,
    source: &str,
) -> Result<(), String> {
    let expected = render_bound_span(binding, source)?;
    if expected != actual {
        return Err("transformed excerpt does not match its exact source span and renderer".into());
    }
    Ok(())
}

/// Resolve only exact contiguous spans under the two explicitly supported
/// bases and the renderer's literal ellipsis/escaping rules. No fuzzy matching.
pub fn bind_transformed_excerpt(
    source: &str,
    actual: &str,
) -> Result<Option<ExcerptBinding>, String> {
    if actual.is_empty() || actual.len() > 1_048_576 {
        return Err("invalid rendered excerpt size".into());
    }
    if source.contains(actual) {
        return Ok(None);
    }
    let bases = [
        (ExcerptBasis::Raw, source.to_owned()),
        (
            ExcerptBasis::V3Compact1,
            crate::context::v3_compact(source.trim()),
        ),
    ];
    // Reverse only the renderer's known, deterministic escaping. Every
    // candidate is forward-rendered again before acceptance.
    let mut reversed = vec![actual.to_owned()];
    reversed.push(actual.replace("\\u003c", "<").replace("\\u003e", ">"));
    for candidate in [
        actual.to_owned(),
        actual.replace("\\u003c", "<").replace("\\u003e", ">"),
    ] {
        if candidate.contains("\n [m") {
            reversed.push(candidate.replace("\n [m", "\n[m"));
        }
    }
    reversed.sort();
    reversed.dedup();
    for (basis, text) in bases {
        for candidate in &reversed {
            for prefix in [false, true] {
                for suffix in [false, true] {
                    let mut core = candidate.as_str();
                    if prefix {
                        let Some(rest) = core.strip_prefix("...") else {
                            continue;
                        };
                        core = rest;
                    }
                    if suffix {
                        let Some(rest) = core.strip_suffix("...") else {
                            continue;
                        };
                        core = rest;
                    }
                    if core.is_empty() || core.trim().is_empty() {
                        continue;
                    }
                    for (start, _) in text.match_indices(core).take(257) {
                        let end = start + core.len();
                        if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
                            continue;
                        }
                        let binding = ExcerptBinding {
                            schema: EXCERPT_BINDING_SCHEMA.into(),
                            basis,
                            start_utf8: start,
                            end_utf8: end,
                            prefix_ellipsis: prefix,
                            suffix_ellipsis: suffix,
                        };
                        if validate_excerpt_binding(&binding, actual, source).is_ok() {
                            // Basis order (raw before compact), candidate
                            // order, marker booleans and match_indices order
                            // define a stable first exact source span.
                            return Ok(Some(binding));
                        }
                    }
                }
            }
        }
    }
    Ok(None)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    // sha2 0.11's digest output no longer implements LowerHex; format the bytes.
    let digest = Sha256::digest(bytes);
    digest
        .as_slice()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn capture_blocks(document: &str) -> Result<(Vec<u64>, BTreeMap<u64, String>), String> {
    if !document.starts_with("<memory ")
        || !document.ends_with("</memory>")
        || document.contains('\r')
        || document.matches("<memory ").count() != 1
        || document.matches("</memory>").count() != 1
    {
        return Err("captured V3 context has an invalid memory fence".into());
    }
    let mut order = Vec::new();
    let mut blocks: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    let mut current: Option<u64> = None;
    let mut closed = false;
    for raw in document.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line == "</memory>" {
            closed = true;
            break;
        }
        if let Some(rest) = line.strip_prefix("[m") {
            if let Some((id, _)) = rest.split_once("] ") {
                if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) {
                    let node_id: u64 = id.parse().map_err(|_| "invalid V3 source header id")?;
                    if node_id == 0 || blocks.contains_key(&node_id) {
                        return Err("duplicate or invalid V3 source header".into());
                    }
                    order.push(node_id);
                    blocks.insert(node_id, Vec::new());
                    current = Some(node_id);
                    continue;
                }
            }
        }
        if let Some(id) = current {
            blocks
                .get_mut(&id)
                .expect("current block exists")
                .push(line);
        }
    }
    if !closed {
        return Err("captured V3 context has no closing fence line".into());
    }
    let bodies = blocks
        .into_iter()
        .filter_map(|(id, lines)| {
            let joined = lines.join("\n");
            let body = joined.trim_end_matches('\n').to_owned();
            joined
                .chars()
                .any(|ch| !ch.is_whitespace() && ch != '.' && ch != '…')
                .then_some((id, body))
        })
        .collect();
    Ok((order, bodies))
}

/// Convert retained, proven V3 capture to observations. Unsupported renderer
/// transformations stay explicitly unobserved; the frozen source catalog is
/// used only to verify the captured bytes, never to populate them.
pub fn bind_captured_observations(
    inputs: &[BindObservation],
    manifest: &Manifest,
    sources: &SourceCatalog,
    expected_runner_sha256: &str,
    expected_helper_sha256: &str,
) -> Result<(Vec<Observation>, Value), String> {
    manifest.validate()?;
    let catalog = sources.bind(manifest)?;
    if !hex(expected_runner_sha256, 64) || !hex(expected_helper_sha256, 64) {
        return Err("expected capture runner/helper pins must be SHA-256 hex".into());
    }
    let mut output = Vec::with_capacity(inputs.len());
    let mut summaries = Vec::with_capacity(inputs.len());
    for input in inputs {
        let mut observation = input.observation.clone();
        if observation.runtime != manifest.runtime {
            return Err(format!("runtime mismatch: {}", observation.case_id));
        }
        let Some(capture) = &input.capture else {
            observation.delivery_observed = false;
            observation.delivered.clear();
            output.push(observation.clone());
            summaries.push(serde_json::json!({"case_id": observation.case_id, "status": "unobserved", "reason": "capture_absent"}));
            continue;
        };
        if capture.schema != "augmentation-ai.v3-delivery-capture/1"
            || capture.capture_runner_sha256 != expected_runner_sha256
            || capture.capture_helper_sha256 != expected_helper_sha256
            || capture.requested_budget_bytes < 512
            || capture.requested_budget_bytes > 32768
        {
            return Err(format!(
                "invalid capture identity/budget: {}",
                observation.case_id
            ));
        }
        if capture.receipt.get("schema").and_then(Value::as_str) != Some("augmem.v3-delivery/1") {
            return Err(format!(
                "unsupported captured delivery receipt schema: {}",
                observation.case_id
            ));
        }
        let context_bytes = capture.context_v3.as_bytes();
        let receipt_bytes = serde_json::to_vec(&capture.receipt).map_err(|e| e.to_string())?;
        if sha256_hex(context_bytes) != capture.context_v3_sha256
            || sha256_hex(&receipt_bytes) != capture.receipt_sha256
        {
            return Err(format!(
                "captured context/receipt digest mismatch: {}",
                observation.case_id
            ));
        }
        let effective = capture
            .receipt
            .get("budget_bytes")
            .and_then(Value::as_u64)
            .ok_or("receipt missing effective budget")? as usize;
        let rendered = capture
            .receipt
            .get("rendered_bytes")
            .and_then(Value::as_u64)
            .ok_or("receipt missing rendered byte count")? as usize;
        let expected_effective = capture.requested_budget_bytes.min(V3_DELIVERY_BUDGET_MAX);
        if effective != expected_effective
            || !(512..=V3_DELIVERY_BUDGET_MAX).contains(&effective)
            || context_bytes.len() > effective
            || rendered != context_bytes.len()
        {
            return Err(format!(
                "captured V3 budget/size mismatch: {}",
                observation.case_id
            ));
        }
        let (order, bodies) = capture_blocks(&capture.context_v3)?;
        let receipt_refs = capture
            .receipt
            .get("source_refs")
            .and_then(Value::as_array)
            .ok_or("receipt source_refs missing")?;
        let header_ids: Vec<u64> = capture
            .receipt
            .get("header_ids")
            .and_then(Value::as_array)
            .ok_or("receipt header_ids missing")?
            .iter()
            .map(|v| v.as_u64().ok_or("invalid receipt header id"))
            .collect::<Result<_, _>>()?;
        if order != header_ids {
            return Err(format!(
                "captured headers differ from receipt: {}",
                observation.case_id
            ));
        }
        if !observation.delivery_observed && !observation.delivered.is_empty() {
            return Err("unobserved bind input carries delivered bytes".into());
        }
        if !observation.delivery_observed {
            output.push(observation.clone());
            summaries.push(serde_json::json!({"case_id": observation.case_id, "status": "unobserved", "reason": "runner_capture_unobserved"}));
            continue;
        }
        let body_order: Vec<u64> = order
            .iter()
            .copied()
            .filter(|id| bodies.contains_key(id))
            .collect();
        if receipt_refs.len() != observation.delivered.len()
            || receipt_refs.len() != body_order.len()
        {
            return Err(format!(
                "captured refs/excerpts do not align: {}",
                observation.case_id
            ));
        }
        let mut verified = Vec::with_capacity(receipt_refs.len());
        let mut unsupported = false;
        for (i, value) in receipt_refs.iter().enumerate() {
            let id = value
                .get("id")
                .and_then(Value::as_u64)
                .ok_or("invalid receipt source id")?;
            let namespace = value
                .get("namespace")
                .and_then(Value::as_str)
                .ok_or("invalid receipt source namespace")?;
            let content_hash = value
                .get("content_blake3")
                .and_then(Value::as_str)
                .ok_or("invalid receipt source hash")?;
            let excerpt_hash = value
                .get("rendered_excerpt_blake3")
                .and_then(Value::as_str)
                .ok_or("invalid receipt excerpt hash")?;
            let excerpt_bytes = value
                .get("rendered_excerpt_bytes")
                .and_then(Value::as_u64)
                .ok_or("invalid receipt excerpt size")? as usize;
            let source = &observation.delivered[i].source;
            let text = &observation.delivered[i].text;
            if body_order[i] != id
                || namespace != capture.namespace
                || source.id != id
                || source.namespace != namespace
                || source.content_blake3 != content_hash
                || !observation.referenced.contains(source)
                || !catalog.contains_key(source)
                || bodies.get(&id).map(String::as_str) != Some(text.as_str())
                || blake3::hash(text.as_bytes()).to_hex().as_str() != excerpt_hash
                || text.len() != excerpt_bytes
            {
                return Err(format!(
                    "captured source/body does not match receipt or source catalog: {}",
                    observation.case_id
                ));
            }
            let source_text = catalog[source];
            let binding = match bind_transformed_excerpt(source_text, text) {
                Ok(binding) => binding,
                Err(_) => {
                    unsupported = true;
                    None
                }
            };
            if binding.is_none() && !source_text.contains(text.as_str()) {
                unsupported = true;
            }
            let mut item = observation.delivered[i].clone();
            item.binding = binding;
            verified.push(item);
        }
        if unsupported {
            observation.delivery_observed = false;
            observation.delivered.clear();
            summaries.push(serde_json::json!({"case_id": observation.case_id, "status": "unobserved", "reason": "unsupported_or_ambiguous_transform"}));
        } else {
            observation.delivered = verified;
            observation.delivery_observed = true;
            summaries.push(serde_json::json!({"case_id": observation.case_id, "status": "bound", "excerpt_count": observation.delivered.len()}));
        }
        output.push(observation);
    }
    Ok((
        output,
        serde_json::json!({"schema":"augmentation-ai.v3-binding-receipt/1", "rows":summaries,
        "scope":"exact_source_span_and_renderer_round_trip; not semantic entailment or independent runtime attestation"}),
    ))
}

/// Exactly one observation per frozen case, including explicit failures.
/// The report never contains gold/source texts and never claims answer accuracy.
pub fn evaluate(
    m: &Manifest,
    observations: &[Observation],
    sources: &SourceCatalog,
) -> Result<Report, String> {
    m.validate()?;
    let catalog = sources.bind(m)?;
    if observations.len() != m.expected_cases {
        return Err("missing/extra observation; run incomplete".into());
    }
    let mut by_id = BTreeMap::new();
    for o in observations {
        validate_observation(o, m, &catalog)?;
        if by_id.insert(o.case_id.as_str(), o).is_some() {
            return Err("duplicate observation".into());
        }
    }
    let mut report = Report {
        schema: SCHEMA.into(), run_id: m.run_id.clone(), suite_digest: m.suite_digest(),
        manifest_blake3: blake3::hash(&serde_json::to_vec(m).map_err(|e|e.to_string())?).to_hex().to_string(),
        runtime: m.runtime.clone(), primary: Summary::default(), diagnostic: Summary::default(),
        provenance_validation: "input_identity_consistency_and_literal_or_verified_v3_span_binding; binding_proves_renderer_round_trip_not_semantic_entailment; runtime_artifacts_require_external_runner_attestation".into(),
        by_split_category: BTreeMap::new(), cases: Vec::new(),
    };
    for c in &m.cases {
        let o = by_id
            .remove(c.id.as_str())
            .ok_or_else(|| format!("missing observation: {}", c.id))?;
        let delivered: Vec<_> = o.delivered.iter().map(|d| &d.source).collect();
        let exact: Vec<_> = o
            .delivered
            .iter()
            .filter(|d| {
                blake3::hash(d.text.as_bytes()).to_hex().as_str() == d.source.content_blake3
            })
            .map(|d| &d.source)
            .collect();
        let metrics = Metrics {
            ranked: coverage(&c.gold, &o.ranked.iter().collect::<Vec<_>>()),
            referenced: coverage(&c.gold, &o.referenced.iter().collect::<Vec<_>>()),
            delivered: coverage(&c.gold, &delivered),
            exact_source: coverage(&c.gold, &exact),
        };
        let mut reviews = Vec::new();
        if c.split == Split::Development && o.outcome == Outcome::Complete && o.delivery_observed {
            if let Some(groups) = &c.gold {
                for (group, alternatives) in groups.iter().enumerate() {
                    // Companion delivery counts as Hard, not reranker rank-one success.
                    let rank = o
                        .ranked
                        .iter()
                        .position(|s| alternatives.contains(s) && delivered.contains(&s))
                        .map(|i| i + 1);
                    let delivered_companion = alternatives.iter().any(|s| delivered.contains(&s));
                    let grade = if rank.is_none() && delivered_companion {
                        Grade::Hard
                    } else {
                        Grade::from_outcome(rank, m.emit_width)
                    };
                    reviews.push(Review { group, grade });
                }
            }
        }
        let r = CaseResult {
            id: c.id.clone(),
            category: c.category.clone(),
            split: c.split,
            outcome: o.outcome,
            unresolved: c.gold.is_none(),
            delivery_observed: o.delivery_observed,
            metrics,
            development_reviews: reviews,
        };
        if c.split == Split::Diagnostic {
            report.diagnostic.add(&r);
        } else {
            report.primary.add(&r);
        }
        let key = format!("{:?}/{}", c.split, c.category);
        report.by_split_category.entry(key).or_default().add(&r);
        report.cases.push(r);
    }
    if !by_id.is_empty() {
        return Err("unexpected observation".into());
    }
    Ok(report)
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    pub gains: usize,
    pub losses: usize,
    /// Cases stay in the denominator, but missing capture is not a measured miss.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unobserved_pairs: usize,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedSummary {
    pub cases: usize,
    pub metrics: BTreeMap<String, Changes>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedReport {
    pub suite_digest: String,
    pub baseline: Report,
    pub candidate: Report,
    pub primary: PairedSummary,
    pub diagnostic: PairedSummary,
    pub changed_cases: Vec<String>,
}
fn measurements(m: &Metrics) -> [(&'static str, bool); 8] {
    [
        ("ranked_any", m.ranked.any),
        ("ranked_all", m.ranked.all),
        ("referenced_any", m.referenced.any),
        ("referenced_all", m.referenced.all),
        ("delivered_any", m.delivered.any),
        ("delivered_all", m.delivered.all),
        ("exact_source_any", m.exact_source.any),
        ("exact_source_all", m.exact_source.all),
    ]
}
/// A ranking-policy comparison. Store, encoder and assets are fixed; source,
/// binary and policy may change. Representation/model experiments need their
/// own preregistration and are deliberately not accepted by this comparator.
pub fn compare(
    baseline: (&Manifest, &[Observation]),
    candidate: (&Manifest, &[Observation]),
    sources: &SourceCatalog,
) -> Result<PairedReport, String> {
    let (a, b) = (baseline.0, candidate.0);
    if a.suite_digest() != b.suite_digest()
        || a.run_id == b.run_id
        || a.runtime.store_sha256 != b.runtime.store_sha256
        || a.runtime.encoder_era != b.runtime.encoder_era
        || a.runtime.assets_sha256 != b.runtime.assets_sha256
    {
        return Err("paired runs must share frozen suite/store/representation/assets and have distinct run ids".into());
    }
    let baseline = evaluate(a, baseline.1, sources)?;
    let candidate = evaluate(b, candidate.1, sources)?;
    let mut primary = PairedSummary::default();
    let mut diagnostic = PairedSummary::default();
    let mut changed_cases = Vec::new();
    for (old, new) in baseline.cases.iter().zip(&candidate.cases) {
        if old.id != new.id {
            return Err("paired case order mismatch".into());
        }
        let summary = if old.split == Split::Diagnostic {
            &mut diagnostic
        } else {
            &mut primary
        };
        summary.cases += 1;
        for ((key, prior), (_, after)) in measurements(&old.metrics)
            .into_iter()
            .zip(measurements(&new.metrics))
        {
            let delta = summary.metrics.entry(key.into()).or_default();
            let needs_delivery = key.starts_with("delivered_") || key.starts_with("exact_source_");
            if needs_delivery && (!old.delivery_observed || !new.delivery_observed) {
                delta.unobserved_pairs += 1;
                continue;
            }
            delta.gains += usize::from(!prior && after);
            delta.losses += usize::from(prior && !after);
        }
        if old.metrics != new.metrics
            || old.outcome != new.outcome
            || old.delivery_observed != new.delivery_observed
        {
            changed_cases.push(old.id.clone());
        }
    }
    Ok(PairedReport {
        suite_digest: a.suite_digest(),
        baseline,
        candidate,
        primary,
        diagnostic,
        changed_cases,
    })
}

/// A suite/case/evidence-group state, deliberately not a live node FSRS row.
/// Run digests make duplicate fold attempts idempotent; held-out has no reviews.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct EvaluationMemory {
    applied: BTreeMap<String, String>,
    memory: BTreeMap<String, Memory>,
    last_at: Option<i64>,
    /// Measurement/adjudication work, separate from relevance grades and FSRS.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending: BTreeMap<String, Retest>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestReason {
    InvalidObservation,
    DeliveryUnobserved,
    GoldUnresolved,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retest {
    pub case_id: String,
    pub run_id: String,
    pub reason: RetestReason,
    pub recorded_at: i64,
}
/// Read-only scheduling output. `key` is opaque and contains no source text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DueReview {
    pub key: String,
    pub due_at: i64,
    pub retrievability: f64,
    pub overdue: bool,
}
impl EvaluationMemory {
    pub fn len(&self) -> usize {
        self.memory.len()
    }
    pub fn is_empty(&self) -> bool {
        self.memory.is_empty()
    }
    pub(crate) fn applied_run_count(&self) -> usize {
        self.applied.len()
    }
    pub fn pending_retests(&self) -> Vec<Retest> {
        self.pending.values().cloned().collect()
    }
    /// Project only due development reviews without changing their state.
    /// This schedules measurement; it neither supplies a grade nor tunes serving.
    pub fn schedule(&self, at: i64, target: f64) -> Result<Vec<DueReview>, String> {
        if at < 0 || self.last_at.is_some_and(|prior| at < prior) {
            return Err("evaluation clock moved backwards".into());
        }
        if !target.is_finite() || !(0.000_001..=0.999_999).contains(&target) {
            return Err("target retention must be finite and within [0.000001, 0.999999]".into());
        }
        let params = Params::default();
        let mut due = Vec::new();
        for (key, state) in &self.memory {
            if state.last_review_at < 0
                || state.last_review_at > at
                || !state.stability.is_finite()
                || state.stability <= 0.0
                || !state.difficulty.is_finite()
                || !(1.0..=10.0).contains(&state.difficulty)
            {
                return Err("invalid persisted evaluation scheduling state".into());
            }
            let seconds = (state.interval_days(target, &params) * crate::srs::SECS_PER_DAY).ceil();
            if !seconds.is_finite() || seconds < 0.0 || seconds >= i64::MAX as f64 {
                return Err("evaluation due interval is not representable".into());
            }
            let due_at = state
                .last_review_at
                .checked_add(seconds as i64)
                .ok_or("evaluation due timestamp overflow")?;
            if due_at <= at {
                due.push(DueReview {
                    key: key.clone(),
                    due_at,
                    retrievability: state.retrievability(at),
                    overdue: due_at < at,
                });
            }
        }
        due.sort_by(|a, b| a.due_at.cmp(&b.due_at).then(a.key.cmp(&b.key)));
        Ok(due)
    }
    pub(crate) fn has_run(&self, run: &str, digest: &str) -> bool {
        self.applied.get(run).is_some_and(|stored| stored == digest)
    }
    /// Recompute the report from validated inputs; never trust a caller-supplied grade.
    pub fn review(
        &mut self,
        m: &Manifest,
        observations: &[Observation],
        sources: &SourceCatalog,
        at: i64,
    ) -> Result<usize, String> {
        if at < 0 || self.last_at.is_some_and(|prior| at < prior) {
            return Err("evaluation clock moved backwards".into());
        }
        let r = evaluate(m, observations, sources)?;
        let run = blake3::hash(&serde_json::to_vec(&r).map_err(|e| e.to_string())?)
            .to_hex()
            .to_string();
        if let Some(prior) = self.applied.get(&r.run_id) {
            return if prior == &run {
                Ok(0)
            } else {
                Err("run id reused for different evidence".into())
            };
        }
        let p = Params::default();
        let mut count = 0;
        for c in &r.cases {
            if c.split == Split::Development {
                let key = format!("{}/{}", r.suite_digest, c.id);
                let reason = if c.outcome != Outcome::Complete {
                    Some(RetestReason::InvalidObservation)
                } else if c.unresolved {
                    Some(RetestReason::GoldUnresolved)
                } else if !c.delivery_observed {
                    Some(RetestReason::DeliveryUnobserved)
                } else {
                    None
                };
                if let Some(reason) = reason {
                    self.pending.insert(
                        key,
                        Retest {
                            case_id: c.id.clone(),
                            run_id: r.run_id.clone(),
                            reason,
                            recorded_at: at,
                        },
                    );
                } else {
                    self.pending.remove(&key);
                }
            }
            for review in &c.development_reviews {
                let key = format!("{}/{}/{}", r.suite_digest, c.id, review.group);
                let next = self
                    .memory
                    .get(&key)
                    .map(|old| old.review(review.grade, at, &p))
                    .unwrap_or_else(|| Memory::first(review.grade, at, &p));
                self.memory.insert(key, next);
                count += 1;
            }
        }
        self.applied.insert(r.run_id, run);
        self.last_at = Some(at);
        Ok(count)
    }
}

#[cfg(test)]
#[path = "evaluation_tests.rs"]
mod tests;
