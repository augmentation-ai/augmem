//! Wave 4 B3 + A10: Verified failure-lesson memory & procedural task-outcome store
//! (`lesson_memory.rs`) with a deterministic pre-call reader, FHRR similarity + concept
//! overlap retrieval, quarantine of unverified candidates, owner-space isolation, and
//! idempotent sleep-fold persistence.
//! Disjoint foundation module: exposes the clean storage and pre-call admission seam
//! (`LessonStore`, `LessonPersistenceSink`, `pre_call_admission_advice`) without modifying
//! serving or sleep runtime modules. Production endpoint integration is a pending
//! follow-on step requiring end-to-end admission/feedback server tests.

use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const LESSON_ENV: &str = "AUGMEM_LESSON_MEMORY";
pub const UOS_LESSON_ENV: &str = "UOS_LESSON_MEMORY";
pub const LESSON_TABLE: &str = "lessons_v1";

/// Minimum cosine / normalized FHRR similarity required for semantic task matching.
pub const MIN_FHRR_SIM: f32 = 0.45;
/// Minimum Jaccard concept overlap when semantic FHRR score falls below `MIN_FHRR_SIM`.
pub const MIN_CONCEPT_OVERLAP: f32 = 0.50;
/// Minimum count of shared non-stop concepts when activating via concept overlap.
pub const MIN_SHARED_CONCEPTS: usize = 2;
/// Projection dimension for deterministic signed FHRR / Rademacher unit vectors.
pub const FHRR_DIM: usize = 128;

pub fn env_enabled() -> bool {
    std::env::var(LESSON_ENV).as_deref() == Ok("1")
        || std::env::var(UOS_LESSON_ENV).as_deref() == Ok("1")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    Avoid,
    Prefer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Candidate,
    Verified,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LessonRecord {
    pub lesson_key: String,
    pub task_id: String,
    pub owner_space: String,
    pub task_text: String,
    pub fix_or_rule: String,
    pub outcome: OutcomeKind,
    pub verification: VerificationStatus,
    pub concepts: Vec<String>,
    pub fhrr_vec: Vec<f32>,
    pub digest_hex: String,
    pub cycle: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOutcome {
    pub task_id: String,
    pub owner_space: String,
    pub task_text: String,
    pub fix_or_rule: String,
    pub outcome: OutcomeKind,
    pub verification: VerificationStatus,
    pub concepts: Vec<String>,
    pub cycle: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LessonMatch {
    pub lesson: LessonRecord,
    pub similarity: f32,
    pub concept_overlap: f32,
    pub shared_concepts: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FoldSummary {
    pub folded_new: usize,
    pub skipped_duplicates: usize,
    pub skipped_stale: usize,
    pub same_cycle_conflicts: usize,
    pub persisted_written: usize,
    pub quarantined: usize,
}

/// Persistence sink abstraction implemented for `Store` (and testable fault-injection sinks).
pub trait LessonPersistenceSink {
    fn ensure_lesson_table(&mut self) -> Result<(), String>;
    fn get_lesson_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String>;
    fn put_lesson_raw(&mut self, key: &[u8], val: &[u8]) -> Result<(), String>;
}

impl LessonPersistenceSink for Store {
    fn ensure_lesson_table(&mut self) -> Result<(), String> {
        self.ensure_table(LESSON_TABLE)
            .map_err(|e| format!("ensure {LESSON_TABLE}: {e}"))
    }

    fn get_lesson_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        self.get_raw_strict(LESSON_TABLE, key)
            .map_err(|e| format!("read lesson: {e}"))
    }

    fn put_lesson_raw(&mut self, key: &[u8], val: &[u8]) -> Result<(), String> {
        self.put_raw(LESSON_TABLE, key, val)
            .map_err(|e| format!("put lesson: {e}"))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdmissionAdvice {
    pub enabled: bool,
    pub avoid_warnings: Vec<LessonMatch>,
    pub preferred_fixes: Vec<LessonMatch>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LessonPolicy {
    pub enabled: bool,
    pub min_fhrr_sim: f32,
    pub min_concept_overlap: f32,
    pub min_shared_concepts: usize,
}

impl Default for LessonPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_fhrr_sim: MIN_FHRR_SIM,
            min_concept_overlap: MIN_CONCEPT_OVERLAP,
            min_shared_concepts: MIN_SHARED_CONCEPTS,
        }
    }
}

impl LessonPolicy {
    pub fn enabled_default() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

fn is_stop(tok: &str) -> bool {
    matches!(
        tok,
        "a" | "an"
            | "the"
            | "and"
            | "or"
            | "with"
            | "for"
            | "from"
            | "on"
            | "in"
            | "to"
            | "of"
            | "at"
            | "by"
            | "when"
            | "that"
            | "this"
            | "is"
            | "are"
            | "as"
    )
}

fn stem_token(raw: &str) -> String {
    let mut s = raw.to_ascii_lowercase();
    for suffix in ["ing", "ed", "es", "s"] {
        if s.len() > suffix.len() + 2 && s.ends_with(suffix) {
            s.truncate(s.len() - suffix.len());
            break;
        }
    }
    s
}

/// Deterministic concept extraction for task descriptions + optional caller concepts.
pub fn extract_concepts(text: &str, extra: &[&str]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .chain(extra.iter().copied())
    {
        let clean = raw.trim().to_ascii_lowercase();
        if clean.len() < 2 || is_stop(&clean) {
            continue;
        }
        let st = stem_token(&clean);
        if st.len() >= 2 && !is_stop(&st) {
            set.insert(st);
        }
    }
    set.into_iter().collect()
}

/// Deterministic signed feature-projection FHRR vector (`FHRR_DIM`, L2-normalized).
pub fn embed_concepts_fhrr(concepts: &[String]) -> Vec<f32> {
    let mut acc = vec![0.0f32; FHRR_DIM];
    if concepts.is_empty() {
        return acc;
    }
    for tok in concepts {
        let mut xof = [0u8; FHRR_DIM];
        let mut hasher = blake3::Hasher::new();
        hasher.update(tok.as_bytes());
        hasher.finalize_xof().fill(&mut xof);
        for (idx, slot) in acc.iter_mut().enumerate() {
            let byte = xof[idx];
            let sign = if (byte & 1) == 1 { 1.0f32 } else { -1.0f32 };
            let weight = if ((byte >> 1) & 1) == 1 {
                1.0f32
            } else {
                0.5f32
            };
            *slot += sign * weight;
        }
    }
    let norm = acc.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 0.0 && norm.is_finite() {
        for v in &mut acc {
            *v /= norm;
        }
    }
    acc
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na <= 0.0 || nb <= 0.0 || !dot.is_finite() {
        0.0
    } else {
        (dot / (na * nb)).clamp(-1.0, 1.0)
    }
}

pub fn concept_overlap(a: &[String], b: &[String]) -> (f32, usize) {
    if a.is_empty() || b.is_empty() {
        return (0.0, 0);
    }
    let sa: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let sb: BTreeSet<&str> = b.iter().map(String::as_str).collect();
    let inter = sa.intersection(&sb).count();
    let union = sa.union(&sb).count();
    if union == 0 {
        (0.0, 0)
    } else {
        (inter as f32 / union as f32, inter)
    }
}

/// Validates non-empty trimmed identifiers without truncating long IDs or substituting
/// shared fallback defaults, preventing NUL delimiter forgery or prefix collapse.
fn validate_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.contains('\0') {
        None
    } else {
        Some(t.to_string())
    }
}

fn outcome_tag(o: OutcomeKind) -> &'static str {
    match o {
        OutcomeKind::Avoid => "avoid",
        OutcomeKind::Prefer => "prefer",
    }
}

fn lesson_key(owner_space: &str, task_id: &str, outcome: OutcomeKind) -> String {
    format!(
        "v2:{}:{}:{}:{}:{}",
        owner_space.len(),
        owner_space,
        task_id.len(),
        task_id,
        outcome_tag(outcome)
    )
}

fn compute_lesson_digest(rec: &LessonRecord) -> String {
    let raw = format!(
        "{}\u{0}{}\u{0}{}\u{0}{}",
        rec.lesson_key,
        rec.fix_or_rule,
        outcome_tag(rec.outcome),
        rec.task_text
    );
    blake3::hash(raw.as_bytes()).to_hex().to_string()
}

fn decode_verified_lesson(bytes: &[u8]) -> Option<LessonRecord> {
    let rec = serde_json::from_slice::<LessonRecord>(bytes).ok()?;
    if rec.verification == VerificationStatus::Verified
        && validate_id(&rec.owner_space).as_deref() == Some(rec.owner_space.as_str())
        && validate_id(&rec.task_id).as_deref() == Some(rec.task_id.as_str())
        && rec.lesson_key == lesson_key(&rec.owner_space, &rec.task_id, rec.outcome)
        && rec.digest_hex == compute_lesson_digest(&rec)
    {
        Some(rec)
    } else {
        None
    }
}

/// Separate additive lesson store: candidate outcomes remain quarantined until verified,
/// folded idempotently into per-owner-space active lessons, and read pre-call with zero
/// mutations when disabled. Tracks durable persistence state independently from in-memory
/// deduplication.
#[derive(Clone, Debug, Default)]
pub struct LessonStore {
    policy: LessonPolicy,
    pending: Vec<PendingOutcome>,
    lessons: BTreeMap<String, LessonRecord>,
    persisted: BTreeMap<String, (String, u64)>,
    hydration_conflicts: usize,
    pending_hydration_conflicts: usize,
}

impl LessonStore {
    pub fn new(policy: LessonPolicy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    pub fn policy(&self) -> &LessonPolicy {
        &self.policy
    }

    pub fn staged_count(&self) -> usize {
        self.pending.len()
    }

    pub fn active_count(&self) -> usize {
        self.lessons
            .values()
            .filter(|l| l.verification == VerificationStatus::Verified)
            .count()
    }

    pub fn hydration_conflicts(&self) -> usize {
        self.hydration_conflicts
    }

    pub fn quarantined_count(&self) -> usize {
        self.pending
            .iter()
            .filter(|p| p.verification == VerificationStatus::Candidate)
            .count()
            + self
                .lessons
                .values()
                .filter(|l| l.verification == VerificationStatus::Candidate)
                .count()
    }

    /// Stage a task outcome (avoidance rule or verified fix) keyed by its real `task_id`
    /// and `owner_space`. Rejects missing/empty/NUL identifiers and writes nothing when
    /// `policy.enabled == false`.
    pub fn record_outcome(&mut self, mut entry: PendingOutcome) -> bool {
        if !self.policy.enabled {
            return false;
        }
        let Some(tid) = validate_id(&entry.task_id) else {
            return false;
        };
        let Some(os) = validate_id(&entry.owner_space) else {
            return false;
        };
        entry.task_id = tid;
        entry.owner_space = os;
        if entry.concepts.is_empty() {
            entry.concepts = extract_concepts(&entry.task_text, &[]);
        } else {
            let mut merged = BTreeSet::new();
            for c in extract_concepts(&entry.task_text, &[]) {
                merged.insert(c);
            }
            for c in &entry.concepts {
                let s = stem_token(c);
                if !s.is_empty() {
                    merged.insert(s);
                }
            }
            entry.concepts = merged.into_iter().collect();
        }
        self.pending.push(entry);
        true
    }

    /// Stage an initial failed task encounter as quarantined `Candidate` (never activates
    /// until verified).
    pub fn record_failed_attempt(
        &mut self,
        owner_space: &str,
        task_id: &str,
        task_text: &str,
        failed_approach: &str,
        cycle: u64,
    ) -> bool {
        self.record_outcome(PendingOutcome {
            task_id: task_id.to_string(),
            owner_space: owner_space.to_string(),
            task_text: task_text.to_string(),
            fix_or_rule: failed_approach.to_string(),
            outcome: OutcomeKind::Avoid,
            verification: VerificationStatus::Candidate,
            concepts: Vec::new(),
            cycle,
        })
    }

    /// Stage a verified outcome (`Avoid` or `Prefer`) that may activate once folded.
    pub fn record_verified_lesson(
        &mut self,
        owner_space: &str,
        task_id: &str,
        task_text: &str,
        fix_or_rule: &str,
        outcome: OutcomeKind,
        cycle: u64,
    ) -> bool {
        self.record_outcome(PendingOutcome {
            task_id: task_id.to_string(),
            owner_space: owner_space.to_string(),
            task_text: task_text.to_string(),
            fix_or_rule: fix_or_rule.to_string(),
            outcome,
            verification: VerificationStatus::Verified,
            concepts: Vec::new(),
            cycle,
        })
    }

    /// Verify and promote a previously quarantined `Candidate` for `(owner_space, task_id)`
    /// into a verified lesson ready for sleep folding.
    pub fn verify_candidate(
        &mut self,
        owner_space: &str,
        task_id: &str,
        fix_or_rule: &str,
        outcome: OutcomeKind,
        cycle: u64,
    ) -> bool {
        if !self.policy.enabled {
            return false;
        }
        let Some(os) = validate_id(owner_space) else {
            return false;
        };
        let Some(tid) = validate_id(task_id) else {
            return false;
        };
        let mut promoted = false;
        for p in &mut self.pending {
            if p.verification == VerificationStatus::Candidate
                && p.owner_space == os
                && p.task_id == tid
            {
                p.verification = VerificationStatus::Verified;
                p.outcome = outcome;
                p.fix_or_rule = fix_or_rule.to_string();
                p.cycle = p.cycle.max(cycle);
                promoted = true;
            }
        }
        promoted
    }

    /// Sleep fold pass: idempotently folds verified outcomes into active in-memory index
    /// (and optionally persists into `Store` table `"lessons_v1"`). Unverified candidates stay
    /// quarantined and NEVER activate.
    pub fn fold_into_store(&mut self, store: Option<&mut Store>) -> Result<FoldSummary, String> {
        self.fold_into_sink(store.map(|s| s as &mut dyn LessonPersistenceSink))
    }

    fn reconcile_durable_into_maps(
        lessons: &mut BTreeMap<String, LessonRecord>,
        persisted: &mut BTreeMap<String, (String, u64)>,
        rec: LessonRecord,
    ) -> (bool, usize) {
        let dur_pair = (rec.digest_hex.clone(), rec.cycle);
        match lessons.get(&rec.lesson_key) {
            None => {
                persisted.insert(rec.lesson_key.clone(), dur_pair);
                lessons.insert(rec.lesson_key.clone(), rec);
                (true, 0)
            }
            Some(existing) if rec.cycle > existing.cycle => {
                persisted.insert(rec.lesson_key.clone(), dur_pair);
                lessons.insert(rec.lesson_key.clone(), rec);
                (true, 0)
            }
            Some(existing) if rec.cycle == existing.cycle => {
                persisted.insert(rec.lesson_key.clone(), dur_pair);
                if rec.digest_hex != existing.digest_hex {
                    lessons.insert(rec.lesson_key.clone(), rec);
                    (true, 1)
                } else {
                    (false, 0)
                }
            }
            Some(_newer_local) => {
                persisted.insert(rec.lesson_key.clone(), dur_pair);
                (false, 0)
            }
        }
    }

    /// Sleep fold pass targeting an abstract `LessonPersistenceSink` so durable persistence state
    /// stays separate from in-memory deduplication and pending writes survive I/O failures.
    pub fn fold_into_sink(
        &mut self,
        sink: Option<&mut dyn LessonPersistenceSink>,
    ) -> Result<FoldSummary, String> {
        if !self.policy.enabled {
            return Ok(FoldSummary::default());
        }
        let mut summary = FoldSummary::default();
        let mut remaining_candidates = Vec::new();
        let mut candidate_lessons = self.lessons.clone();
        let mut candidate_persisted = self.persisted.clone();
        let mut priming_conflicts = 0usize;

        // Prime every touched or currently dirty key once from durable storage BEFORE classifying
        // pending outcomes so multi-version batches yield identical counts cold vs preloaded.
        if let Some(st) = sink.as_deref() {
            let mut keys_to_prime = BTreeSet::new();
            for p in &self.pending {
                if p.verification == VerificationStatus::Verified {
                    if let (Some(os), Some(tid)) =
                        (validate_id(&p.owner_space), validate_id(&p.task_id))
                    {
                        keys_to_prime.insert(lesson_key(&os, &tid, p.outcome));
                    }
                }
            }
            for (k, rec) in &candidate_lessons {
                if rec.verification == VerificationStatus::Verified
                    && candidate_persisted.get(k) != Some(&(rec.digest_hex.clone(), rec.cycle))
                {
                    keys_to_prime.insert(k.clone());
                }
            }
            for key in keys_to_prime {
                if let Some(raw) = st.get_lesson_raw(key.as_bytes())? {
                    if let Some(durable) = decode_verified_lesson(&raw) {
                        let (_updated, conflicts) = Self::reconcile_durable_into_maps(
                            &mut candidate_lessons,
                            &mut candidate_persisted,
                            durable,
                        );
                        priming_conflicts += conflicts;
                    }
                }
            }
        }
        summary.same_cycle_conflicts += priming_conflicts;

        for p in &self.pending {
            if p.verification != VerificationStatus::Verified {
                summary.quarantined += 1;
                remaining_candidates.push(p.clone());
                continue;
            }
            let Some(os) = validate_id(&p.owner_space) else {
                continue;
            };
            let Some(tid) = validate_id(&p.task_id) else {
                continue;
            };
            let key = lesson_key(&os, &tid, p.outcome);
            let mut rec = LessonRecord {
                lesson_key: key.clone(),
                task_id: tid,
                owner_space: os,
                task_text: p.task_text.clone(),
                fix_or_rule: p.fix_or_rule.clone(),
                outcome: p.outcome,
                verification: VerificationStatus::Verified,
                concepts: p.concepts.clone(),
                fhrr_vec: embed_concepts_fhrr(&p.concepts),
                digest_hex: String::new(),
                cycle: p.cycle,
            };
            rec.digest_hex = compute_lesson_digest(&rec);

            if let Some(existing) = candidate_lessons.get(&key) {
                if rec.cycle < existing.cycle {
                    summary.skipped_stale += 1;
                    continue;
                }
                if rec.cycle == existing.cycle {
                    if existing.digest_hex == rec.digest_hex {
                        summary.skipped_duplicates += 1;
                    } else {
                        summary.same_cycle_conflicts += 1;
                    }
                    continue;
                }
            }
            candidate_lessons.insert(key, rec);
            summary.folded_new += 1;
        }

        if let Some(st) = sink {
            let dirty_keys: Vec<String> = candidate_lessons
                .iter()
                .filter(|(k, rec)| {
                    rec.verification == VerificationStatus::Verified
                        && candidate_persisted.get(*k) != Some(&(rec.digest_hex.clone(), rec.cycle))
                })
                .map(|(k, _)| k.clone())
                .collect();

            if !dirty_keys.is_empty() {
                st.ensure_lesson_table()?;
                let mut unpersisted_keys: BTreeSet<String> = dirty_keys.iter().cloned().collect();
                for key in &dirty_keys {
                    let rec = candidate_lessons[key].clone();
                    let bytes =
                        serde_json::to_vec(&rec).map_err(|e| format!("encode lesson: {e}"))?;
                    if let Err(err) = st.put_lesson_raw(key.as_bytes(), &bytes) {
                        let mut kept_pending = Vec::new();
                        for p in &self.pending {
                            if p.verification != VerificationStatus::Verified {
                                kept_pending.push(p.clone());
                                continue;
                            }
                            if let (Some(os), Some(tid)) =
                                (validate_id(&p.owner_space), validate_id(&p.task_id))
                            {
                                let pk = lesson_key(&os, &tid, p.outcome);
                                if unpersisted_keys.contains(&pk) {
                                    kept_pending.push(p.clone());
                                }
                            }
                        }
                        self.pending = kept_pending;
                        return Err(err);
                    }
                    candidate_persisted.insert(key.clone(), (rec.digest_hex.clone(), rec.cycle));
                    self.persisted
                        .insert(key.clone(), (rec.digest_hex.clone(), rec.cycle));
                    self.lessons.insert(key.clone(), rec.clone());
                    unpersisted_keys.remove(key);
                    summary.persisted_written += 1;
                }
            }
        }

        summary.same_cycle_conflicts += std::mem::take(&mut self.pending_hydration_conflicts);
        self.hydration_conflicts += priming_conflicts;
        self.persisted = candidate_persisted;
        self.lessons = candidate_lessons;
        self.pending = remaining_candidates;
        Ok(summary)
    }

    /// Rehydrate folded verified lessons from `Store` table `"lessons_v1"` cleanly,
    /// enforcing ID/digest validity, cycle high-water marks, and durable precedence on
    /// equal-cycle disagreement.
    pub fn load_from_store(&mut self, store: &Store) -> crate::store::Result<usize> {
        let mut loaded = 0usize;
        store.for_each_raw(LESSON_TABLE, &mut |_k, v| {
            if let Some(rec) = decode_verified_lesson(v) {
                let (was_loaded, conflicts) =
                    Self::reconcile_durable_into_maps(&mut self.lessons, &mut self.persisted, rec);
                if was_loaded {
                    loaded += 1;
                }
                if conflicts > 0 {
                    self.hydration_conflicts += conflicts;
                    self.pending_hydration_conflicts += conflicts;
                }
            }
            true
        })?;
        Ok(loaded)
    }

    /// Retrieve matching verified lessons strictly inside validated `owner_space`:
    /// rejects empty/NUL `owner_space` or `Some(invalid_task_id)`, and activates when
    /// exact `task_id` matches, OR normalized FHRR similarity >= `min_fhrr_sim` (0.45),
    /// OR concept overlap >= `min_concept_overlap` (0.50) with >= `min_shared_concepts` (2).
    pub fn retrieve_for_task(
        &self,
        owner_space: &str,
        task_id: Option<&str>,
        query_text: &str,
        extra_concepts: &[&str],
    ) -> Vec<LessonMatch> {
        if !self.policy.enabled {
            return Vec::new();
        }
        let Some(os) = validate_id(owner_space) else {
            return Vec::new();
        };
        let tid = match task_id {
            Some(raw) => match validate_id(raw) {
                Some(valid) => Some(valid),
                None => return Vec::new(),
            },
            None => None,
        };
        let q_concepts = extract_concepts(query_text, extra_concepts);
        let q_vec = embed_concepts_fhrr(&q_concepts);

        let mut matches = Vec::new();
        for rec in self.lessons.values() {
            if rec.owner_space != os || rec.verification != VerificationStatus::Verified {
                continue;
            }
            let exact_task = tid
                .as_deref()
                .is_some_and(|t| !t.is_empty() && t == rec.task_id);
            let sim = if exact_task {
                1.0
            } else {
                cosine_similarity(&q_vec, &rec.fhrr_vec)
            };
            let (overlap, shared) = concept_overlap(&q_concepts, &rec.concepts);
            let sim_ok = sim >= self.policy.min_fhrr_sim;
            let concept_ok = overlap >= self.policy.min_concept_overlap
                && shared >= self.policy.min_shared_concepts;

            if exact_task || sim_ok || concept_ok {
                matches.push(LessonMatch {
                    lesson: rec.clone(),
                    similarity: sim,
                    concept_overlap: overlap,
                    shared_concepts: shared,
                });
            }
        }
        matches.sort_by(|a, b| {
            b.similarity
                .total_cmp(&a.similarity)
                .then_with(|| a.lesson.lesson_key.cmp(&b.lesson.lesson_key))
        });
        matches
    }

    /// Stage-2 pre-call reader: consults verified folded lessons BEFORE invoking any model call,
    /// returning avoid warnings and preferred fixes strictly scoped to `owner_space`.
    pub fn pre_call_admission_advice(
        &self,
        owner_space: &str,
        task_id: Option<&str>,
        query_text: &str,
        extra_concepts: &[&str],
    ) -> AdmissionAdvice {
        if !self.policy.enabled {
            return AdmissionAdvice {
                enabled: false,
                avoid_warnings: Vec::new(),
                preferred_fixes: Vec::new(),
            };
        }
        let all = self.retrieve_for_task(owner_space, task_id, query_text, extra_concepts);
        let mut avoid_warnings = Vec::new();
        let mut preferred_fixes = Vec::new();
        for m in all {
            match m.lesson.outcome {
                OutcomeKind::Avoid => avoid_warnings.push(m),
                OutcomeKind::Prefer => preferred_fixes.push(m),
            }
        }
        AdmissionAdvice {
            enabled: true,
            avoid_warnings,
            preferred_fixes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lesson-mem-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn b3_avoid_lesson_retrieved_for_same_task_and_paraphrase_not_wrong_neighbor() {
        let mut ls = LessonStore::new(LessonPolicy::enabled_default());
        assert!(ls.record_verified_lesson(
            "owner",
            "csv-quoted-commas",
            "Parse CSV rows with quoted commas and trailing newline",
            "Avoid naive split on comma; use RFC 4180 quote-aware scanner",
            OutcomeKind::Avoid,
            10,
        ));
        let fold = ls.fold_into_store(None).unwrap();
        assert_eq!(fold.folded_new, 1);

        // (a) Exact task retrieves avoid warning
        let exact = ls.retrieve_for_task("owner", Some("csv-quoted-commas"), "parse csv", &[]);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].lesson.outcome, OutcomeKind::Avoid);

        // (b) Paraphrase retrieves via FHRR similarity >= 0.45 / concept overlap >= 0.50
        let para = ls.retrieve_for_task(
            "owner",
            None,
            "Parsing CSV row with quotes around commas with trailing newline",
            &[],
        );
        assert_eq!(para.len(), 1, "paraphrase should match: {para:?}");
        assert!(
            para[0].similarity >= MIN_FHRR_SIM,
            "sim={}",
            para[0].similarity
        );
        assert_eq!(para[0].lesson.outcome, OutcomeKind::Avoid);

        // (c) Near-neighbor WRONG task (weak positive FHRR overlap < 0.45, < 0.50 concepts) must NOT retrieve
        let wrong_q = "Parse binary header rows and fixed schema columns";
        let wrong = ls.retrieve_for_task("owner", None, wrong_q, &[]);
        assert!(wrong.is_empty(), "wrong task must not match: {wrong:?}");
        // Verify near-neighbor actually has weak nonnegative cosine (< MIN_FHRR_SIM) so lowering gate to 0.0 falsely admits it.
        let mut relaxed = LessonStore::new(LessonPolicy {
            enabled: true,
            min_fhrr_sim: 0.0,
            ..LessonPolicy::default()
        });
        relaxed.record_verified_lesson(
            "owner",
            "csv-quoted-commas",
            "Parse CSV rows with quoted commas and trailing newline",
            "Avoid naive split on comma",
            OutcomeKind::Avoid,
            10,
        );
        relaxed.fold_into_store(None).unwrap();
        let sim_check = relaxed.retrieve_for_task("owner", None, wrong_q, &[]);
        assert_eq!(
            sim_check.len(),
            1,
            "near-neighbor should clear >= 0.0: {sim_check:?}"
        );
        assert!(sim_check[0].similarity < MIN_FHRR_SIM);
    }

    #[test]
    fn b3_unverified_candidate_stays_quarantined_and_flag_off_is_empty() {
        let mut ls = LessonStore::new(LessonPolicy::enabled_default());
        assert!(ls.record_failed_attempt(
            "owner",
            "cand-task",
            "Restart TLS daemon on dynamic port",
            "Avoid blind SIGHUP reload",
            5,
        ));
        let fold = ls.fold_into_store(None).unwrap();
        assert_eq!(fold.folded_new, 0);
        assert_eq!(fold.quarantined, 1);
        assert_eq!(ls.active_count(), 0);
        assert!(
            ls.retrieve_for_task(
                "owner",
                Some("cand-task"),
                "Restart TLS daemon on dynamic port",
                &[]
            )
            .is_empty(),
            "unverified candidate must stay quarantined"
        );

        // Flag off writes nothing and surfaces nothing (byte-identical baseline behavior).
        let mut off = LessonStore::new(LessonPolicy::default());
        assert!(!off.record_verified_lesson(
            "owner",
            "off-task",
            "Some task",
            "Fix",
            OutcomeKind::Prefer,
            1,
        ));
        let advice = off.pre_call_admission_advice("owner", Some("off-task"), "Some task", &[]);
        assert!(!advice.enabled);
        assert!(advice.avoid_warnings.is_empty() && advice.preferred_fixes.is_empty());
    }

    #[test]
    fn a10_failed_then_succeeded_surfaces_pre_call_respects_owner_space_and_folds_idempotently() {
        let dir = scratch_dir("a10-store");
        let mut st = Store::open(&dir, 1).expect("open");
        let mut ls = LessonStore::new(LessonPolicy::enabled_default());

        // Task fails once (quarantined Avoid candidate), then succeeds and verifies.
        assert!(ls.record_failed_attempt(
            "tenant_alpha",
            "task-tls-bind",
            "Bind loopback TLS listener on dual-stack socket",
            "Avoid ::1-only bind when IPv4 clients connect",
            1,
        ));
        let _ = ls.fold_into_store(Some(&mut st)).unwrap();
        assert_eq!(ls.active_count(), 0);

        // Record verified Prefer fix for the real task_id (never a constant key!) + Distinct second task
        assert!(ls.record_verified_lesson(
            "tenant_alpha",
            "task-tls-bind",
            "Bind loopback TLS listener on dual-stack socket",
            "Prefer 127.0.0.1 explicit listener check before handshake",
            OutcomeKind::Prefer,
            2,
        ));
        assert!(ls.record_verified_lesson(
            "tenant_alpha",
            "task-sql-index",
            "Rebuild SQLite FTS5 index after bulk delete",
            "Prefer optimize pragma before compaction",
            OutcomeKind::Prefer,
            2,
        ));

        let f1 = ls.fold_into_store(Some(&mut st)).unwrap();
        assert_eq!(f1.folded_new, 2);

        // Replay / double-fold of identical verified outcome must be strictly idempotent (0 duplicates).
        assert!(ls.record_verified_lesson(
            "tenant_alpha",
            "task-tls-bind",
            "Bind loopback TLS listener on dual-stack socket",
            "Prefer 127.0.0.1 explicit listener check before handshake",
            OutcomeKind::Prefer,
            2,
        ));
        let f2 = ls.fold_into_store(Some(&mut st)).unwrap();
        assert_eq!(f2.folded_new, 0);
        assert_eq!(f2.skipped_duplicates, 1);

        st.commit().unwrap();

        // Reload from Store into a fresh LessonStore and consult pre-call reader BEFORE model call.
        let mut reloaded = LessonStore::new(LessonPolicy::enabled_default());
        assert_eq!(reloaded.load_from_store(&st).unwrap(), 2);

        let adv = reloaded.pre_call_admission_advice(
            "tenant_alpha",
            Some("task-tls-bind"),
            "Bind loopback TLS listener",
            &[],
        );
        assert!(adv.enabled);
        assert_eq!(adv.preferred_fixes.len(), 1);
        assert_eq!(adv.preferred_fixes[0].lesson.task_id, "task-tls-bind");

        // Owner-space boundary: tenant_beta must see ZERO lessons from tenant_alpha!
        let adv_beta = reloaded.pre_call_admission_advice(
            "tenant_beta",
            Some("task-tls-bind"),
            "Bind loopback TLS listener on dual-stack socket",
            &[],
        );
        assert!(
            adv_beta.preferred_fixes.is_empty() && adv_beta.avoid_warnings.is_empty(),
            "cross-owner lesson leak: {adv_beta:?}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn b3_a10_long_owner_and_task_ids_never_collapse_and_empty_ids_rejected() {
        let mut ls = LessonStore::new(LessonPolicy::enabled_default());
        let prefix = "x".repeat(128);
        let owner_a = format!("{prefix}A");
        let owner_b = format!("{prefix}B");
        let long_task_a = format!("{}alpha", "t".repeat(128));
        let long_task_b = format!("{}beta", "t".repeat(128));

        assert!(ls.record_verified_lesson(
            &owner_a,
            &long_task_a,
            "Rain forecast backoff",
            "Use long owner A fix",
            OutcomeKind::Prefer,
            1,
        ));
        assert!(ls.record_verified_lesson(
            &owner_a,
            &long_task_b,
            "Completely unrelated cache flush",
            "Use long task B fix",
            OutcomeKind::Prefer,
            1,
        ));
        assert!(ls.record_verified_lesson(
            "owner",
            "real-task",
            "Real owner task",
            "Do not leak to empty owner",
            OutcomeKind::Prefer,
            1,
        ));
        assert!(!ls.record_verified_lesson(
            "",
            "task",
            "Empty owner",
            "Bad",
            OutcomeKind::Prefer,
            1
        ));
        assert!(!ls.record_verified_lesson(
            "   ",
            "task",
            "Blank owner",
            "Bad",
            OutcomeKind::Prefer,
            1
        ));
        assert!(!ls.record_verified_lesson(
            "a\0b",
            "task",
            "Nul owner",
            "Bad",
            OutcomeKind::Prefer,
            1
        ));
        assert!(!ls.record_verified_lesson(
            &owner_a,
            "",
            "Empty task",
            "Bad",
            OutcomeKind::Prefer,
            1
        ));
        assert!(!ls.verify_candidate("", "task", "Fix", OutcomeKind::Prefer, 1));
        assert!(!ls.verify_candidate(&owner_a, "   ", "Fix", OutcomeKind::Prefer, 1));

        let fold = ls.fold_into_store(None).unwrap();
        assert_eq!(fold.folded_new, 3);

        let a_hits = ls.retrieve_for_task(&owner_a, Some(&long_task_a), "", &[]);
        assert_eq!(a_hits.len(), 1);
        assert_eq!(a_hits[0].lesson.owner_space, owner_a);
        assert_eq!(a_hits[0].lesson.task_id, long_task_a);

        // Long owner B with identical 128-char prefix must see ZERO lessons from owner A.
        assert!(ls
            .retrieve_for_task(&owner_b, Some(&long_task_a), "Rain forecast backoff", &[])
            .is_empty());

        // Missing/empty/NUL IDs must fail closed and never resolve against shared "owner".
        assert!(ls
            .retrieve_for_task("", Some("real-task"), "Real owner task", &[])
            .is_empty());
        assert!(ls
            .retrieve_for_task("   ", None, "Real owner task", &[])
            .is_empty());
        assert!(ls
            .retrieve_for_task("owner", Some(""), "Real owner task", &[])
            .is_empty());
        assert!(!ls
            .pre_call_admission_advice("", Some("real-task"), "Real owner task", &[])
            .preferred_fixes
            .iter()
            .any(|_| true));
    }

    #[test]
    fn a10_cycle_high_water_mark_and_same_cycle_conflict_across_both_orders_and_reload() {
        for (tag, order) in [
            (
                "high-then-low",
                [(9u64, "current fix"), (3u64, "stale fix")],
            ),
            (
                "low-then-high",
                [(3u64, "stale fix"), (9u64, "current fix")],
            ),
        ] {
            let dir = scratch_dir(&format!("hwm-{tag}"));
            let mut st = Store::open(&dir, 1).unwrap();
            let mut ls = LessonStore::new(LessonPolicy::enabled_default());

            for (cyc, fix) in order {
                assert!(ls.record_verified_lesson(
                    "tenant_hwm",
                    "task-hwm",
                    "Configure TLS listener",
                    fix,
                    OutcomeKind::Prefer,
                    cyc,
                ));
                ls.fold_into_store(Some(&mut st)).unwrap();
                st.commit().unwrap();
            }

            let mut reloaded = LessonStore::new(LessonPolicy::enabled_default());
            assert_eq!(reloaded.load_from_store(&st).unwrap(), 1);
            let hits = reloaded.retrieve_for_task("tenant_hwm", Some("task-hwm"), "", &[]);
            assert_eq!(hits.len(), 1, "{tag}");
            assert_eq!(hits[0].lesson.cycle, 9, "{tag}");
            assert_eq!(hits[0].lesson.fix_or_rule, "current fix", "{tag}");

            // Same-cycle conflict with differing content refuses overwrite in memory & on disk.
            assert!(reloaded.record_verified_lesson(
                "tenant_hwm",
                "task-hwm",
                "Configure TLS listener",
                "conflicting cycle 9 rewrite",
                OutcomeKind::Prefer,
                9,
            ));
            let conflict_fold = reloaded.fold_into_store(Some(&mut st)).unwrap();
            assert_eq!(conflict_fold.same_cycle_conflicts, 1);
            assert_eq!(conflict_fold.folded_new, 0);
            st.commit().unwrap();

            let mut reloaded2 = LessonStore::new(LessonPolicy::enabled_default());
            reloaded2.load_from_store(&st).unwrap();
            let hits2 = reloaded2.retrieve_for_task("tenant_hwm", Some("task-hwm"), "", &[]);
            assert_eq!(hits2[0].lesson.fix_or_rule, "current fix");

            // Higher cycle 10 cleanly supersedes cycle 9 across reload.
            assert!(reloaded2.record_verified_lesson(
                "tenant_hwm",
                "task-hwm",
                "Configure TLS listener",
                "cycle 10 upgrade",
                OutcomeKind::Prefer,
                10,
            ));
            reloaded2.fold_into_store(Some(&mut st)).unwrap();
            st.commit().unwrap();
            let mut reloaded3 = LessonStore::new(LessonPolicy::enabled_default());
            reloaded3.load_from_store(&st).unwrap();
            let hits3 = reloaded3.retrieve_for_task("tenant_hwm", Some("task-hwm"), "", &[]);
            assert_eq!(hits3[0].lesson.cycle, 10);
            assert_eq!(hits3[0].lesson.fix_or_rule, "cycle 10 upgrade");

            let _ = std::fs::remove_dir_all(dir);
        }

        // Memory-only fold HWM guard (without backing Store): cycle 3 must never overwrite cycle 9 in memory.
        let mut mem_hwm = LessonStore::new(LessonPolicy::enabled_default());
        assert!(mem_hwm.record_verified_lesson(
            "tenant_hwm",
            "task-mem-hwm",
            "Configure TLS listener",
            "current mem fix",
            OutcomeKind::Prefer,
            9,
        ));
        mem_hwm.fold_into_store(None).unwrap();
        assert!(mem_hwm.record_verified_lesson(
            "tenant_hwm",
            "task-mem-hwm",
            "Configure TLS listener",
            "stale mem fix",
            OutcomeKind::Prefer,
            3,
        ));
        let mem_stale = mem_hwm.fold_into_store(None).unwrap();
        assert_eq!(mem_stale.skipped_stale, 1);
        assert_eq!(
            mem_hwm.retrieve_for_task("tenant_hwm", Some("task-mem-hwm"), "", &[])[0]
                .lesson
                .cycle,
            9
        );
    }

    #[test]
    fn a10_persisted_state_tracked_independently_and_retained_on_persistence_error() {
        struct FailAtPutSink {
            fail_on_put_call: usize,
            puts: usize,
        }
        impl LessonPersistenceSink for FailAtPutSink {
            fn ensure_lesson_table(&mut self) -> Result<(), String> {
                if self.fail_on_put_call == 0 {
                    return Err("simulated ensure_table failure".into());
                }
                Ok(())
            }
            fn get_lesson_raw(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
            fn put_lesson_raw(&mut self, _key: &[u8], _val: &[u8]) -> Result<(), String> {
                self.puts += 1;
                if self.puts == self.fail_on_put_call {
                    return Err("simulated put_raw failure".into());
                }
                Ok(())
            }
        }

        // Case A: memory-only fold followed by restaged AND non-restaged Store fold persists once.
        let dir = scratch_dir("persist-after-mem");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut ls = LessonStore::new(LessonPolicy::enabled_default());
        assert!(ls.record_verified_lesson(
            "owner_p",
            "task-mem",
            "Warm rain forecast",
            "first",
            OutcomeKind::Prefer,
            1,
        ));
        assert!(ls.record_verified_lesson(
            "owner_p",
            "task-mem-norestaged",
            "Cold frost warning",
            "second",
            OutcomeKind::Avoid,
            1,
        ));
        let mem_fold = ls.fold_into_store(None).unwrap();
        assert_eq!(mem_fold.folded_new, 2);
        assert_eq!(mem_fold.persisted_written, 0);

        // Restaging identical verified lesson after memory-only fold must still persist once;
        // non-restaged memory-only lesson is also flushed cleanly to durable storage once.
        assert!(ls.record_verified_lesson(
            "owner_p",
            "task-mem",
            "Warm rain forecast",
            "first",
            OutcomeKind::Prefer,
            1,
        ));
        let store_fold = ls.fold_into_store(Some(&mut st)).unwrap();
        assert_eq!(store_fold.skipped_duplicates, 1);
        assert_eq!(store_fold.persisted_written, 2);
        st.commit().unwrap();

        // Subsequent replay against same store is already durably persisted (0 extra writes).
        let second_store_fold = ls.fold_into_store(Some(&mut st)).unwrap();
        assert_eq!(second_store_fold.persisted_written, 0);

        let mut reloaded = LessonStore::new(LessonPolicy::enabled_default());
        assert_eq!(reloaded.load_from_store(&st).unwrap(), 2);

        // Case B: persistence errors retain pending verified writes so retry recovers cleanly.
        let mut err_store = LessonStore::new(LessonPolicy::enabled_default());
        assert!(err_store.record_verified_lesson(
            "owner_e",
            "task-e1",
            "Task E1",
            "Fix E1",
            OutcomeKind::Prefer,
            1,
        ));
        assert!(err_store.record_verified_lesson(
            "owner_e",
            "task-e2",
            "Task E2",
            "Fix E2",
            OutcomeKind::Prefer,
            1,
        ));
        let mut table_fail = FailAtPutSink {
            fail_on_put_call: 0,
            puts: 0,
        };
        assert!(err_store.fold_into_sink(Some(&mut table_fail)).is_err());
        assert_eq!(err_store.staged_count(), 2);

        let mut mid_fail = FailAtPutSink {
            fail_on_put_call: 2,
            puts: 0,
        };
        assert!(err_store.fold_into_sink(Some(&mut mid_fail)).is_err());
        assert_eq!(
            err_store.staged_count(),
            1,
            "second failed item must remain staged"
        );

        let dir_rec = scratch_dir("persist-recover");
        let mut st_rec = Store::open(&dir_rec, 1).unwrap();
        let rec_fold = err_store.fold_into_store(Some(&mut st_rec)).unwrap();
        assert_eq!(err_store.staged_count(), 0);
        assert_eq!(rec_fold.persisted_written, 1);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir_rec);
    }

    #[test]
    fn a10_equal_cycle_hydration_and_unpreloaded_flush_prefer_durable_and_allow_newer_update() {
        for (tag, local_cycle, expect_conflicts, expect_stale) in [
            ("equal-local-cycle", 9u64, 1usize, 0usize),
            ("older-local-cycle", 3u64, 0usize, 0usize),
        ] {
            let dir = scratch_dir(&format!("rehydrate-{tag}"));
            let mut db = Store::open(&dir, 1).unwrap();
            let mut initial = LessonStore::new(LessonPolicy::enabled_default());
            assert!(initial.record_verified_lesson(
                "one",
                "task",
                "rain forecast",
                "committed",
                OutcomeKind::Prefer,
                9,
            ));
            initial.fold_into_store(Some(&mut db)).unwrap();
            db.commit().unwrap();

            let mut local = LessonStore::new(LessonPolicy::enabled_default());
            assert!(local.record_verified_lesson(
                "one",
                "task",
                "rain forecast",
                "different",
                OutcomeKind::Prefer,
                local_cycle,
            ));
            local.fold_into_store(None).unwrap();
            assert_eq!(local.load_from_store(&db).unwrap(), 1);
            assert_eq!(local.hydration_conflicts(), expect_conflicts);
            let after_fold = local.fold_into_store(Some(&mut db)).unwrap();
            assert_eq!(after_fold.persisted_written, 0, "{tag}");
            assert_eq!(after_fold.same_cycle_conflicts, expect_conflicts, "{tag}");
            assert_eq!(after_fold.skipped_stale, expect_stale, "{tag}");
            db.commit().unwrap();

            let mut verify = LessonStore::new(LessonPolicy::enabled_default());
            verify.load_from_store(&db).unwrap();
            let hits = verify.retrieve_for_task("one", Some("task"), "", &[]);
            assert_eq!(hits[0].lesson.fix_or_rule, "committed", "{tag}");
            assert_eq!(hits[0].lesson.cycle, 9, "{tag}");

            let _ = std::fs::remove_dir_all(dir);
        }

        // Unpreloaded writer case: writer NEVER calls load_from_store before flushing dirty keys.
        let dir2 = scratch_dir("unpreloaded-hwm");
        let mut db2 = Store::open(&dir2, 1).unwrap();
        let mut s1 = LessonStore::new(LessonPolicy::enabled_default());
        assert!(s1.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "committed",
            OutcomeKind::Prefer,
            9,
        ));
        s1.fold_into_store(Some(&mut db2)).unwrap();
        db2.commit().unwrap();

        let mut writer = LessonStore::new(LessonPolicy::enabled_default());
        assert!(writer.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "different-older",
            OutcomeKind::Prefer,
            3,
        ));
        let stale_res = writer.fold_into_store(Some(&mut db2)).unwrap();
        assert_eq!(stale_res.persisted_written, 0);
        assert_eq!(stale_res.skipped_stale, 1);

        let mut writer_eq = LessonStore::new(LessonPolicy::enabled_default());
        assert!(writer_eq.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "different-equal",
            OutcomeKind::Prefer,
            9,
        ));
        writer_eq.fold_into_store(None).unwrap();
        let eq_res = writer_eq.fold_into_store(Some(&mut db2)).unwrap();
        assert_eq!(eq_res.persisted_written, 0);
        assert_eq!(eq_res.same_cycle_conflicts, 1);
        db2.commit().unwrap();

        let mut check_commit = LessonStore::new(LessonPolicy::enabled_default());
        check_commit.load_from_store(&db2).unwrap();
        assert_eq!(
            check_commit.retrieve_for_task("one", Some("task"), "", &[])[0]
                .lesson
                .fix_or_rule,
            "committed"
        );

        let mut writer_new = LessonStore::new(LessonPolicy::enabled_default());
        assert!(writer_new.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "cycle-10-newer",
            OutcomeKind::Prefer,
            10,
        ));
        let new_res = writer_new.fold_into_store(Some(&mut db2)).unwrap();
        assert_eq!(new_res.persisted_written, 1);
        db2.commit().unwrap();

        let mut check_new = LessonStore::new(LessonPolicy::enabled_default());
        check_new.load_from_store(&db2).unwrap();
        let hits_new = check_new.retrieve_for_task("one", Some("task"), "", &[]);
        assert_eq!(hits_new[0].lesson.cycle, 10);
        assert_eq!(hits_new[0].lesson.fix_or_rule, "cycle-10-newer");

        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn p2_verify_candidate_guard_and_unpreloaded_fold_counters_and_hydration_conflict_retry() {
        // P2-1: verifying a Candidate must preserve already-staged Verified lessons (e.g., Avoid).
        let mut store_p1 = LessonStore::new(LessonPolicy::enabled_default());
        assert!(store_p1.record_verified_lesson(
            "owner",
            "task-1",
            "Verify config paths before applying changes.",
            "Keep staged avoid warning intact.",
            OutcomeKind::Avoid,
            5,
        ));
        assert!(store_p1.record_failed_attempt(
            "owner",
            "task-1",
            "Verify config paths before applying changes.",
            "Candidate tip pending verification.",
            6,
        ));
        assert!(store_p1.verify_candidate(
            "owner",
            "task-1",
            "Promoted prefer fix after verification.",
            OutcomeKind::Prefer,
            7,
        ));
        let p1_fold = store_p1.fold_into_store(None).unwrap();
        assert_eq!(p1_fold.folded_new, 2);
        assert_eq!(p1_fold.skipped_duplicates, 0);
        let p1_hits = store_p1.retrieve_for_task("owner", Some("task-1"), "", &[]);
        let avoid_len = p1_hits
            .iter()
            .filter(|h| h.lesson.outcome == OutcomeKind::Avoid)
            .count();
        let prefer_len = p1_hits
            .iter()
            .filter(|h| h.lesson.outcome == OutcomeKind::Prefer)
            .count();
        assert_eq!(avoid_len, 1);
        assert_eq!(prefer_len, 1);

        // P2-3a: unpreloaded writer durable rejections/dups accurately decrement folded_new & set skipped_duplicates.
        let dir = scratch_dir("p2-unpreloaded-counters");
        let mut db = Store::open(&dir, 1).unwrap();
        let mut seed = LessonStore::new(LessonPolicy::enabled_default());
        assert!(seed.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "committed",
            OutcomeKind::Prefer,
            9,
        ));
        seed.fold_into_store(Some(&mut db)).unwrap();
        db.commit().unwrap();

        let mut writer_stale = LessonStore::new(LessonPolicy::enabled_default());
        assert!(writer_stale.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "different-older",
            OutcomeKind::Prefer,
            3,
        ));
        let r_stale = writer_stale.fold_into_store(Some(&mut db)).unwrap();
        assert_eq!(r_stale.folded_new, 0);
        assert_eq!(r_stale.skipped_stale, 1);
        assert_eq!(r_stale.persisted_written, 0);

        let mut writer_conf = LessonStore::new(LessonPolicy::enabled_default());
        assert!(writer_conf.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "different-equal",
            OutcomeKind::Prefer,
            9,
        ));
        let r_conf = writer_conf.fold_into_store(Some(&mut db)).unwrap();
        assert_eq!(r_conf.folded_new, 0);
        assert_eq!(r_conf.same_cycle_conflicts, 1);
        assert_eq!(r_conf.persisted_written, 0);

        let mut writer_dup = LessonStore::new(LessonPolicy::enabled_default());
        assert!(writer_dup.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "committed",
            OutcomeKind::Prefer,
            9,
        ));
        let r_dup = writer_dup.fold_into_store(Some(&mut db)).unwrap();
        assert_eq!(r_dup.folded_new, 0);
        assert_eq!(r_dup.skipped_duplicates, 1);
        assert_eq!(r_dup.same_cycle_conflicts, 0);
        assert_eq!(r_dup.persisted_written, 0);

        // P2-3b: pending_hydration_conflicts survives failed fold_into_sink and surfaces on successful retry.
        let mut hyd = LessonStore::new(LessonPolicy::enabled_default());
        assert!(hyd.record_verified_lesson(
            "one",
            "task",
            "rain forecast",
            "local-conflict",
            OutcomeKind::Prefer,
            9,
        ));
        hyd.fold_into_store(None).unwrap();
        assert_eq!(hyd.load_from_store(&db).unwrap(), 1);
        assert_eq!(hyd.hydration_conflicts(), 1);
        assert!(hyd.record_verified_lesson(
            "one",
            "task-extra",
            "extra context",
            "extra fix",
            OutcomeKind::Prefer,
            2,
        ));
        struct FailEnsureSink;
        impl LessonPersistenceSink for FailEnsureSink {
            fn ensure_lesson_table(&mut self) -> Result<(), String> {
                Err("simulated ensure_lesson_table failure".into())
            }
            fn get_lesson_raw(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
            fn put_lesson_raw(&mut self, _key: &[u8], _bytes: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }
        let mut fail_sink = FailEnsureSink;
        assert!(hyd.fold_into_sink(Some(&mut fail_sink)).is_err());
        let ok_retry = hyd.fold_into_store(Some(&mut db)).unwrap();
        assert_eq!(ok_retry.same_cycle_conflicts, 1);
        let ok_next = hyd.fold_into_store(Some(&mut db)).unwrap();
        assert_eq!(ok_next.same_cycle_conflicts, 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn p2_cold_vs_preloaded_multi_version_batch_parity() {
        for (tag, second_cycle, second_fix, exp_new, exp_stale, exp_dup, exp_conf, exp_written) in [
            (
                "older-plus-dup-9",
                9u64,
                "original",
                0usize,
                1usize,
                1usize,
                0usize,
                0usize,
            ),
            (
                "older-plus-conflict-9",
                9u64,
                "alternative",
                0usize,
                1usize,
                0usize,
                1usize,
                0usize,
            ),
            (
                "older-plus-revision-10",
                10u64,
                "revision",
                1usize,
                1usize,
                0usize,
                0usize,
                1usize,
            ),
        ] {
            let mut results = Vec::new();
            for preloaded in [false, true] {
                let dir = scratch_dir(&format!("batch-parity-{tag}-{preloaded}"));
                let mut db = Store::open(&dir, 1).unwrap();

                let mut seed = LessonStore::new(LessonPolicy::enabled_default());
                assert!(seed.record_verified_lesson(
                    "one",
                    "task",
                    "rain forecast",
                    "original",
                    OutcomeKind::Prefer,
                    9,
                ));
                seed.fold_into_store(Some(&mut db)).unwrap();
                db.commit().unwrap();

                let mut writer = LessonStore::new(LessonPolicy::enabled_default());
                if preloaded {
                    assert_eq!(writer.load_from_store(&db).unwrap(), 1, "{tag}");
                }
                assert!(writer.record_verified_lesson(
                    "one",
                    "task",
                    "rain forecast",
                    "older",
                    OutcomeKind::Prefer,
                    3,
                ));
                assert!(writer.record_verified_lesson(
                    "one",
                    "task",
                    "rain forecast",
                    second_fix,
                    OutcomeKind::Prefer,
                    second_cycle,
                ));
                let summary = writer.fold_into_store(Some(&mut db)).unwrap();
                assert_eq!(
                    (
                        summary.folded_new,
                        summary.skipped_stale,
                        summary.skipped_duplicates,
                        summary.same_cycle_conflicts,
                        summary.persisted_written,
                    ),
                    (exp_new, exp_stale, exp_dup, exp_conf, exp_written),
                    "case={tag} preloaded={preloaded}"
                );
                results.push(summary);
                let _ = std::fs::remove_dir_all(dir);
            }
            assert_eq!(
                results[0], results[1],
                "cold vs preloaded summary mismatch for {tag}"
            );
        }
    }
}
