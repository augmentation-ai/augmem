//! THE SLEEP CYCLE, MINIMAL PORT.
//!
//! A sleep scheduler (re-entrancy guard, wall-clock budget, adaptive interval),
//! ported to the V2 engine's actual primitives.
//!
//!   1. SKIP-IF-RUNNING — a cycle that fires while the previous one is still
//!      executing is refused, not queued (re-entrancy guard).
//!   2. CYCLE BUDGET, WALL-CLOCK MS — a cycle that exceeds its budget is
//!      recorded `over_budget`, and once the budget is spent the REMAINING
//!      stages are deferred with a reason rather than run to completion
//!      (defer uncompleted operations at the wall-clock budget).
//!   3. ADAPTIVE INTERVAL — start 60s; after 3 consecutive over-budget
//!      cycles multiply by 1.5 capped at 1h; after 3 consecutive under-budget
//!      cycles halve, floored at 60s (backoff/pursuit).
//!   4. MEASURE EVERY STAGE — each stage reports its own wall-clock ms and
//!      items touched, so the interval adapts on measurements, not vibes.
//!
//! STAGES — FULL CYCLE PORT. The canonical V1 enumeration is `sleep_order()` in the
//! V1 runtime's sleep module: **49 steps**. This port carries the full 49, plus
//! TWO V2-native stages (duplicate-detection; demote = myelin #45's negative half, which runs after
//! topology stamps dual_class) = **51 stages**, in V1 canonical order. Each stage reports its V1
//! position and origin.
//!
//!   LIVE (7): duplicate-detection (V2-native), consolidation (V1 #5
//!             consolidator, grouping half), renorm (V1 #15, importance
//!             homeostasis), topology (V1 #16 topo), demote (V2-native,
//!             myelin #45's negative half), downscale (V1 #22, SHY
//!             subtractive decay), ebbinghaus (V1 #48, importance tail decay).
//!   DEFERRED (44): the remaining V1 steps, each reporting its V1 position
//!             and a fact-about-the-tree reason. No step is invented.
//!
//! Lineage for what IS ported: the V1 consolidator.py (thresholds and
//! guards, via consolidation.rs), topology.py (classify), and the V2 SRS
//! (srs.rs — decay is evaluated at read time; the V1 cycle's importance
//! decay is now carried by the renorm/downscale/ebbinghaus stages below).

use crate::consolidation;
#[cfg(test)]
use crate::node::Node;
use crate::node::{MemType, Reach, ReachReason};
use crate::store::Store;
use crate::topology;
use serde::{Deserialize, Serialize};
use std::time::Instant;

pub const INITIAL_INTERVAL_MS: u64 = 60_000;
/// Interval ceiling after repeated over-budget cycles: 1 hour.
pub const MAX_INTERVAL_MS: u64 = 3_600_000;
/// Interval floor after repeated under-budget cycles: the initial 60s.
pub const MIN_INTERVAL_MS: u64 = 60_000;
/// Streak length before the interval moves (both directions).
pub const STREAK_BEFORE_ADJUST: u32 = 3;
/// Default cycle budget. consolidator.py:108 `EBBINGHAUS_TIME_BUDGET_SEC =
/// 150` — stop cleanly before the 180s subprocess kill; same number, same
/// reason: partial-and-recorded beats killed.
pub const DEFAULT_BUDGET_MS: u64 = 150_000;
/// The accessibility floor the demote stage applies. main.rs selftest bar;
/// consolidator.py's 0.05 `prune_threshold` is the stricter consolidation
/// grade inside `consolidation::pass`, not this demotion bar.
pub const DEMOTE_FLOOR: f64 = 0.5;

/// The meta row the last cycle report is persisted to.
pub const SLEEP_LAST_KEY: &[u8] = b"sleep-last";

/// W3-P4: which stages a cycle may run. `Full` is the pre-W3-P4 cycle, unchanged. `StandbySafe` is
/// what the sleep timer runs: ONLY the evidence-gated demote stage (FSRS arm). Every
/// importance / topology / dedup / gist writer stays off, so on a store with no retrieval evidence
/// a cycle writes no node at all. Drift and gist reconciliation stay with the frontier drift job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SleepProfile {
    Full,
    StandbySafe,
}

impl SleepProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(SleepProfile::Full),
            "standby-safe" => Some(SleepProfile::StandbySafe),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SleepProfile::Full => "full",
            SleepProfile::StandbySafe => "standby-safe",
        }
    }
    pub fn allows(self, stage: Stage) -> bool {
        match self {
            SleepProfile::Full => true,
            SleepProfile::StandbySafe => stage == Stage::Demote,
        }
    }
}

pub const STANDBY_SAFE_REASON: &str = "deferred: profile standby-safe (W3-P4) runs only the evidence-gated demote stage; importance, topology, dedup and gist writers stay off and drift reconciliation stays with the frontier job";

// S13 auto-compact policy constants.
pub const AUTO_COMPACT_DEAD_RATIO: f64 = 0.5;
pub const AUTO_COMPACT_MIN_LIVE_RECORDS: u64 = 1000;

/// S13: copy the store file to a sibling temp path and compact the COPY; returns (old_bytes,
/// new_bytes) or None. Evaluation only — the live file is never touched (lab discipline: dry-run
/// first).
fn probe_compact_on_copy(store_file: &std::path::Path) -> Option<(u64, u64)> {
    let tmpdir = store_file.parent()?.join(".sleep-compact-probe");
    let _ = std::fs::remove_dir_all(&tmpdir);
    crate::augmemdb::create_dir_owner_only(&tmpdir).ok()?;
    let copy = tmpdir.join("store.mdbx");
    let out = tmpdir.join("compact-tmp").join("store.mdbx");
    let result = (|| {
        std::fs::copy(store_file, &copy).ok()?;
        if let Ok(f) = std::fs::File::open(&copy) {
            let _ = crate::augmemdb::enforce_owner_only_fd(&f);
        }
        let mut db = crate::augmemdb::AugmemDb::open(&copy).ok()?;
        if let Some(parent) = out.parent() {
            crate::augmemdb::create_dir_owner_only(parent).ok()?;
        }
        let rep = db.compact(&out).ok()?;
        Some((rep.old_bytes, rep.new_bytes))
    })();
    let _ = std::fs::remove_dir_all(&tmpdir);
    result
}

// Decay is allowed only for explicitly classified fast records. Unknown is
// not evidence that a record is disposable; chunks follow their parent.
fn automatic_decay_eligible(n: &crate::node::Node) -> bool {
    n.is_live()
        && n.reach == Reach::Ambient
        && n.mem_type.is_fast()
        && n.parent.is_none()
        && n.dual_class.as_deref() != Some("00")
        && !n.is_phi_motif
        // W3-P4: core-block heads and curated verbatim wording never decay.
        && n.block.is_none()
        && !n.verbatim
}

/// V1 `downscale.rs`: every non-protected node's importance × this factor.
pub const DOWNSCALE_FACTOR: f64 = 0.85;
/// V1 `downscale.rs`: below this post-downscale importance the node is demoted.
pub const DOWNSCALE_PRUNE_THRESHOLD: f64 = 0.05;
/// V1 `renorm.py` / renorm.rs: target mean importance for fast-store rows.
pub const RENORM_TARGET_MEAN: f64 = 0.5;
/// V1 `ebbinghaus.rs`: tail-decay half-life in days for never-retrieved rows.
pub const EBBINGHAUS_HALF_LIFE_DAYS: f64 = 30.0;

/// One pipeline stage. The order of the variants IS the execution order —
/// the canonical V1 `sleep_order()` (49 steps) plus V2-native
/// duplicate-detection at the hippocampus slot, = 50 stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    // -- Wake / admission --
    DuplicateDetection,
    Hippocampus,
    // -- N3 deep slow-wave consolidation block --
    Zpf,
    Chromatin,
    Entangle,
    Consolidation,
    Contra,
    Piggyback,
    Replay,
    HologramV1,
    HologramV2,
    // -- REM creative recombination --
    Dreamer,
    FearConsolidation,
    ActiveDreaming,
    Radam,
    Renorm,
    // -- N2 topology / rehearsal block --
    Topology,
    /// V2-native placement: myelin's negative half runs AFTER topology
    /// (its immune-core guard reads the dual_class topology stamps).
    Demote,
    Community,
    TopoCompute,
    SentenceFrames,
    // -- N3 late (self, learning folds) --
    SelfReflection,
    SelfModelPersist,
    Downscale,
    NarrativeIntegrator,
    ClsConsolidation,
    EpisodicSegmentation,
    EventLinker,
    LessonConsolidation,
    Phi,
    ParallelPass,
    FreeEnergy,
    Cymatic,
    Hyperbolic,
    Trail,
    Sparse,
    Retrocausal,
    Resonance,
    Horizon,
    // -- Wake-trailing housekeeping --
    Evaluator,
    Reflect,
    Introspect,
    TheoryOfMind,
    Habits,
    DriveConsolidation,
    Immune,
    Myelin,
    AaakCompiler,
    // -- N3 glymph + ebbinghaus tail --
    Glymph,
    Ebbinghaus,
    // -- last: measure-only compaction gauge --
    Compaction,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::DuplicateDetection => "duplicate-detection",
            Stage::Hippocampus => "hippocampus",
            Stage::Zpf => "zpf",
            Stage::Chromatin => "chromatin",
            Stage::Entangle => "entangle",
            Stage::Consolidation => "consolidation",
            Stage::Contra => "contra",
            Stage::Piggyback => "piggyback",
            Stage::Replay => "replay",
            Stage::HologramV1 => "hologram-v1",
            Stage::HologramV2 => "hologram-v2",
            Stage::Dreamer => "dreamer",
            Stage::FearConsolidation => "fear-consolidation",
            Stage::ActiveDreaming => "active-dreaming",
            Stage::Radam => "radam",
            Stage::Renorm => "renorm",
            Stage::Topology => "topology",
            Stage::Demote => "demote",
            Stage::Community => "community",
            Stage::TopoCompute => "topo-compute",
            Stage::SentenceFrames => "sentence-frames-mine",
            Stage::SelfReflection => "self-reflection",
            Stage::SelfModelPersist => "self-model-persist",
            Stage::Downscale => "downscale",
            Stage::NarrativeIntegrator => "narrative-integrator",
            Stage::ClsConsolidation => "cls-consolidation",
            Stage::EpisodicSegmentation => "episodic-segmentation",
            Stage::EventLinker => "event-linker",
            Stage::LessonConsolidation => "lesson-consolidation",
            Stage::Phi => "phi",
            Stage::ParallelPass => "parallel-pass",
            Stage::FreeEnergy => "free-energy",
            Stage::Cymatic => "cymatic",
            Stage::Hyperbolic => "hyperbolic",
            Stage::Trail => "trail",
            Stage::Sparse => "sparse",
            Stage::Retrocausal => "retrocausal",
            Stage::Resonance => "resonance",
            Stage::Horizon => "horizon",
            Stage::Evaluator => "evaluator",
            Stage::Reflect => "reflect",
            Stage::Introspect => "introspect",
            Stage::TheoryOfMind => "theory-of-mind",
            Stage::Habits => "habits",
            Stage::DriveConsolidation => "drive-consolidation",
            Stage::Immune => "immune",
            Stage::Myelin => "myelin",
            Stage::AaakCompiler => "aaak-compiler",
            Stage::Glymph => "glymph",
            Stage::Ebbinghaus => "ebbinghaus",
            Stage::Compaction => "compaction",
        }
    }

    /// Position in the canonical V1 `sleep_order()` (49 steps, 1-indexed);
    /// 0 for the V2-native duplicate-detection stage.
    pub fn v1_pos(self) -> u8 {
        match self {
            Stage::DuplicateDetection => 0,
            Stage::Hippocampus => 1,
            Stage::Zpf => 2,
            Stage::Chromatin => 3,
            Stage::Entangle => 4,
            Stage::Consolidation => 5,
            Stage::Contra => 6,
            Stage::Piggyback => 7,
            Stage::Replay => 8,
            Stage::HologramV1 => 9,
            Stage::HologramV2 => 10,
            Stage::Dreamer => 11,
            Stage::FearConsolidation => 12,
            Stage::ActiveDreaming => 13,
            Stage::Radam => 14,
            Stage::Renorm => 15,
            Stage::Topology => 16,
            Stage::Demote => 0,
            Stage::Community => 17,
            Stage::TopoCompute => 18,
            Stage::SentenceFrames => 19,
            Stage::SelfReflection => 20,
            Stage::SelfModelPersist => 21,
            Stage::Downscale => 22,
            Stage::NarrativeIntegrator => 23,
            Stage::ClsConsolidation => 24,
            Stage::EpisodicSegmentation => 25,
            Stage::EventLinker => 26,
            Stage::LessonConsolidation => 27,
            Stage::Phi => 28,
            Stage::ParallelPass => 29,
            Stage::FreeEnergy => 30,
            Stage::Cymatic => 31,
            Stage::Hyperbolic => 32,
            Stage::Trail => 33,
            Stage::Sparse => 34,
            Stage::Retrocausal => 35,
            Stage::Resonance => 36,
            Stage::Horizon => 37,
            Stage::Evaluator => 38,
            Stage::Reflect => 39,
            Stage::Introspect => 40,
            Stage::TheoryOfMind => 41,
            Stage::Habits => 42,
            Stage::DriveConsolidation => 43,
            Stage::Immune => 44,
            Stage::Myelin => 45,
            Stage::AaakCompiler => 46,
            Stage::Glymph => 47,
            Stage::Ebbinghaus => 48,
            Stage::Compaction => 49,
        }
    }

    /// Where the step definition came from: V1 module path, port-of lineage,
    /// or V2-native. Provenance, per the brief.
    pub fn origin(self) -> &'static str {
        match self {
            Stage::DuplicateDetection => "V2-native (no V1 counterpart)",
            Stage::Hippocampus => "V1 sleep/steps/hippocampus.rs — port of the v1 prototype (intake gate)",
            Stage::Zpf => "V1 sleep/steps/zpf.rs — port of the v1 prototype (ground-state noise injection)",
            Stage::Chromatin => "V1 sleep/steps/chromatin.rs — port of the v1 prototype (epigenetic marks)",
            Stage::Entangle => "V1 sleep/steps/entangle.rs (cross-node quantum-style binding)",
            Stage::Consolidation => "V1 sleep/steps/consolidator.rs — port of the v1 prototype (grouping half via V2 consolidation.rs)",
            Stage::Contra => "V1 sleep/steps/contra.rs (complement shadow axes)",
            Stage::Piggyback => "V1 sleep/steps/piggyback.rs — port of the v1 prototype (complement engine)",
            Stage::Replay => "V1 sleep/steps/replay.rs — port of the v1 prototype (hippocampal replay)",
            Stage::HologramV1 => "V1 sleep/steps/hologram_v1.rs (real-HRR outer-product surface)",
            Stage::HologramV2 => "V1 sleep/steps/hologram_v2.rs (FHRR complex auto-associative trace)",
            Stage::Dreamer => "V1 sleep/steps/dreamer.rs — port of the v1 prototype (REM creative recombination)",
            Stage::FearConsolidation => "V1 sleep/steps/fear_consolidation.rs (REM fear depotentiation, Walker)",
            Stage::ActiveDreaming => "V1 sleep/steps/active_dreaming.rs — port of the v1 prototype",
            Stage::Radam => "V1 sleep/steps/radam.rs (RAdam optimizer over sleep aggregates)",
            Stage::Renorm => "V1 sleep/steps/renorm.rs — port of the v1 prototype (SHY + importance homeostasis)",
            Stage::Topology => "V1 sleep/steps/topo.rs — port of the v1 prototype (SCC/Betti/dual_class; V2 topology.rs)",
            Stage::Community => "V1 sleep/steps/community.rs — port of the v1 prototype (Louvain-flavoured)",
            Stage::TopoCompute => "V1 sleep/steps/topo_compute.rs — port of the v1 prototype (six-phase math)",
            Stage::SentenceFrames => "V1 sleep/steps/sentence_frames_mine.rs — port of sentence_frames.py::mine_frames (2026-08-22, +1 -> 49 steps)",
            Stage::SelfReflection => "V1 sleep/steps/self_reflection.rs (V3 foundation step #37)",
            Stage::SelfModelPersist => "V1 sleep/steps/self_model_persist.rs (unified_mind_loop arrow #2, 2026-06-21)",
            Stage::Downscale => "V1 sleep/steps/downscale.rs (SHY synaptic downscaling, Tononi-Cirelli)",
            Stage::NarrativeIntegrator => "V1 soul/narrative_integrator.rs (Critical-tier autobiography fold)",
            Stage::ClsConsolidation => "V1 sleep/steps/cls_consolidation.rs (negative-constraint + insight binding, 2026-06-18)",
            Stage::EpisodicSegmentation => "V1 sleep/steps/episodic_segmentation.rs (EM-LLM Bayesian-surprise segmentation, 2026-06-18)",
            Stage::EventLinker => "V1 sleep/steps/event_linker.rs (AtomMem STEAL #2 fact-to-event back-links, 2026-06-22)",
            Stage::LessonConsolidation => "V1 sleep/steps/lesson_consolidation.rs (Perplexity-Brain STEAL synthesize(), 2026-06-22)",
            Stage::Phi => "V1 sleep/steps/phi.rs (integrated information)",
            Stage::ParallelPass => "V1 sleep/steps/parallel_pass.rs — port of the v1 prototype",
            Stage::FreeEnergy => "V1 sleep/steps/free_energy.rs — port of the v1 prototype (Friston FEP)",
            Stage::Cymatic => "V1 sleep/steps/cymatic.rs (Laplacian eigenspectrum analysis)",
            Stage::Hyperbolic => "V1 sleep/steps/hyperbolic.rs — port of the v1 prototype (Poincaré ball)",
            Stage::Trail => "V1 sleep/steps/trail.rs — port of the v1 prototype (slime-mold frontier detection)",
            Stage::Sparse => "V1 sleep/steps/sparse.rs — port of the v1 prototype (sparse memory encoding)",
            Stage::Retrocausal => "V1 sleep/steps/retrocausal.rs — port of the v1 prototype (transactional interpretation)",
            Stage::Resonance => "V1 sleep/steps/resonance.rs — port of the v1 prototype (morphic resonance)",
            Stage::Horizon => "V1 sleep/steps/horizon.rs — port of the v1 prototype (Bekenstein horizon briefing)",
            Stage::Evaluator => "V1 sleep/steps/evaluator.rs — port of the v1 prototype (pre-wake briefing)",
            Stage::Reflect => "V1 sleep/steps/reflect.rs — port of the v1 prototype (Default Mode Network)",
            Stage::Introspect => "V1 sleep/steps/introspect.rs — port of the v1 prototype (MemGPT-style self-direction)",
            Stage::TheoryOfMind => "V1 sleep/steps/theory_of_mind.rs (sensor-fed user-state probe)",
            Stage::Habits => "V1 sleep/steps/habits.rs — port of the v1 prototype (habit tracking)",
            Stage::DriveConsolidation => "V1 sleep/steps/drive_consolidation.rs (development-arc feedback, 2026-06-15)",
            Stage::Immune => "V1 sleep/steps/immune.rs — port of the v1 prototype (cognitive immune system)",
            Stage::Demote => "V2-native (V1 #45 myelin, negative half — low-signal demotion)",
            Stage::Myelin => "V1 sleep/steps/myelin.rs — port of the V1 core/myelin.py (Hebbian edge-weight reinforcement; positive half)",
            Stage::AaakCompiler => "V1 sleep/steps/aaak_compiler.rs — port of the v1 prototype (AAAK v2 quaternary tokens)",
            Stage::Glymph => "V1 sleep/steps/glymph.rs — port of the v1 prototype (glymphatic clearance)",
            Stage::Ebbinghaus => "V1 sleep/steps/ebbinghaus.rs (classical forgetting-curve tail decay; first principles)",
            Stage::Compaction => "V1 sleep/steps/compaction.rs (Upgrade B: KB/node bloat gauge, measure-only, runs LAST)",
        }
    }

    /// True iff V2 has an implementation of this stage today.
    pub fn implemented(self) -> bool {
        matches!(
            self,
            Stage::DuplicateDetection
                | Stage::Topology
                | Stage::Demote
                | Stage::Consolidation
                | Stage::Renorm
                | Stage::Downscale
                | Stage::Ebbinghaus
        )
    }

    /// Why a not-yet-ported stage is skipped. A fact about the tree, not a
    /// promise about the future.
    pub fn defer_reason(self) -> Option<&'static str> {
        match self {
            Stage::Hippocampus => Some("deferred: admission gating lives in the write path (store.put_node / ingest); V2 has no wake-tagged intake queue"),
            Stage::Zpf => Some("deferred: no V2 noise-injection seam on the Node"),
            Stage::Chromatin => Some("deferred: no epigenetic/mark axis on the V2 Node"),
            Stage::Entangle => Some("deferred: no quantum-style binding primitive in V2 (relations table has no writer)"),
            Stage::Contra => Some("deferred: complement axes are stamped atomically by put_node; no separate pass exists"),
            Stage::Piggyback => Some("deferred: no piggyback/complement engine organ in V2"),
            Stage::Replay => Some("deferred: no replay/co-access trace on the V2 Node"),
            Stage::HologramV1 | Stage::HologramV2 => Some("deferred: no holographic encoder in V2 (hv.rs is lab-only; D3 has no embedding model)"),
            Stage::Dreamer => Some("deferred: dream recombination needs an LLM seam (V2 has none in-engine)"),
            Stage::FearConsolidation => Some("deferred: no affect/fear axis on the V2 Node"),
            Stage::ActiveDreaming => Some("deferred: surface activation needs the holographic representation (deferred upstream)"),
            Stage::Radam => Some("deferred: RAdam optimizer over aggregates needs V1 StepAggregates; V2 CycleReport is not that"),
            Stage::Topology => None,
            Stage::Community => Some("deferred: no community-detection organ in V2"),
            Stage::TopoCompute => Some("deferred: six-phase topo math not ported (topology.rs carries SCC/dual_class only)"),
            Stage::SentenceFrames => Some("deferred: positional-semantic token generation has no V2 writer"),
            Stage::SelfReflection => Some("deferred: self-reflection stage has no V2 counterpart"),
            Stage::SelfModelPersist => Some("deferred: no self-narrative model in V2"),
            Stage::Downscale => None,
            Stage::NarrativeIntegrator => Some("deferred: no autobiography chain or affect tiering in V2"),
            Stage::ClsConsolidation => Some("deferred: no converse failure-signal drain in V2"),
            Stage::EpisodicSegmentation => Some("deferred: no Bayesian-surprise segmentation seam in V2"),
            Stage::EventLinker => Some("deferred: no episodic_event nodes or member back-links in V2"),
            Stage::LessonConsolidation => Some("deferred: no task-ATTEMPT records in V2"),
            Stage::Phi => Some("deferred: integrated-information stage is not implemented (the measure fails monotonicity, unwired)"),
            Stage::ParallelPass => Some("deferred: no parallel engine organ in V2"),
            Stage::FreeEnergy => Some("deferred: no variational free-energy organ in V2"),
            Stage::Cymatic => Some("deferred: no Laplacian/eigenspectrum organ in V2"),
            Stage::Hyperbolic => Some("deferred: no Poincaré embedding in V2"),
            Stage::Trail => Some("deferred: no traversal-geometry trace on the V2 Node"),
            Stage::Sparse => Some("deferred: no sparse-encoding constraint in V2 (membership is whole-store)"),
            Stage::Retrocausal => Some("deferred: no retrocausal reinforcement primitive in V2"),
            Stage::Resonance => Some("deferred: no morphic-resonance organ in V2"),
            Stage::Horizon => Some("deferred: no horizon/planning briefing seam in V2"),
            Stage::Evaluator => Some("deferred: no pre-wake briefing consumer in V2"),
            Stage::Reflect => Some("deferred: no DMN meta-observation counterpart in V2"),
            Stage::Introspect => Some("deferred: no introspection probe in V2"),
            Stage::TheoryOfMind => Some("deferred: no sensor feed in V2"),
            Stage::Habits => Some("deferred: no behavioral-pattern crystallization in V2"),
            Stage::DriveConsolidation => Some("deferred: no drive/endocrine register in V2"),
            Stage::Immune => Some("deferred: invalid-node repair belongs to a separate child (per smoke report); no immune organ in V2"),
            Stage::Myelin => Some("deferred: positive Hebbian half needs edge weights (relations table has no writer); V2 port = demote stage"),
            Stage::AaakCompiler => Some("deferred: AAAK v2 quaternary tokens have no V2 writer"),
            Stage::Glymph => Some("deferred: archival/clearance is the backup.rs child, not sleep (per smoke design doc)"),
            Stage::Ebbinghaus => None,
            Stage::Compaction => Some("deferred: measure-only gauge needs bloat/reclaim model; no V2 equivalent"),
            _ => None,
        }
    }
}

/// The full cycle, in canonical V1 execution order + the V2-native dedup slot.
pub const STAGES: [Stage; 51] = [
    Stage::DuplicateDetection,
    Stage::Hippocampus,
    Stage::Zpf,
    Stage::Chromatin,
    Stage::Entangle,
    Stage::Consolidation,
    Stage::Contra,
    Stage::Piggyback,
    Stage::Replay,
    Stage::HologramV1,
    Stage::HologramV2,
    Stage::Dreamer,
    Stage::FearConsolidation,
    Stage::ActiveDreaming,
    Stage::Radam,
    Stage::Renorm,
    Stage::Topology,
    Stage::Demote,
    Stage::Community,
    Stage::TopoCompute,
    Stage::SentenceFrames,
    Stage::SelfReflection,
    Stage::SelfModelPersist,
    Stage::Downscale,
    Stage::NarrativeIntegrator,
    Stage::ClsConsolidation,
    Stage::EpisodicSegmentation,
    Stage::EventLinker,
    Stage::LessonConsolidation,
    Stage::Phi,
    Stage::ParallelPass,
    Stage::FreeEnergy,
    Stage::Cymatic,
    Stage::Hyperbolic,
    Stage::Trail,
    Stage::Sparse,
    Stage::Retrocausal,
    Stage::Resonance,
    Stage::Horizon,
    Stage::Evaluator,
    Stage::Reflect,
    Stage::Introspect,
    Stage::TheoryOfMind,
    Stage::Habits,
    Stage::DriveConsolidation,
    Stage::Immune,
    Stage::Myelin,
    Stage::AaakCompiler,
    Stage::Glymph,
    Stage::Ebbinghaus,
    Stage::Compaction,
];

/// What one stage did. `ms` is wall-clock; `items_touched` counts rows the
/// stage changed (or, for deferred stages, is always 0).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StageReport {
    pub stage: Stage,
    pub ms: u64,
    pub items_touched: u64,
    pub deferred: bool,
    /// Populated iff `deferred`: why this stage did not run.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What one cycle did. Persisted whole as meta row `b"sleep-last"`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CycleReport {
    pub stages: Vec<StageReport>,
    pub total_ms: u64,
    pub over_budget: bool,
    /// True iff the cycle was REFUSED by the skip-if-running guard: no stage
    /// ran and nothing was persisted. A refused cycle is not a cycle.
    #[serde(default)]
    pub refused: bool,
    /// The interval the NEXT cycle will be scheduled at, post-adjustment.
    pub next_interval_ms: u64,
    /// W3-P4: the profile the cycle ran under (absent on pre-W3-P4 rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// W3-P4: true iff nothing was written (counts only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// S13 auto-compact decision at the cycle tail. Absent on pre-S13 rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact: Option<CompactDecision>,
}

/// S13: the deterministic auto-compact decision + what happened. `triggered=false` rows carry the
/// refusal reason; `triggered=true` rows carry the measured CompactReport deltas (a real run) or
/// the probe numbers when `probe_only` (dry-run: policy evaluated on a COPY, store untouched).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDecision {
    pub triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_rows: Option<u64>,
    /// dry-run / probe path: projected savings only, nothing written.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub probe_only: bool,
}

/// The scheduler.
pub struct SleepScheduler {
    running: bool,
    fenced_error: Option<String>,
    budget_ms: u64,
    interval_ms: u64,
    over_streak: u32,
    under_streak: u32,
    cycles: u64,
    /// W3-P4: stage filter (default Full = unchanged).
    profile: SleepProfile,
    /// W3-P4: count what would change, write nothing (no stage write, no
    /// proposal staging, no `sleep-last` row). Only meaningful with
    /// `StandbySafe`; a Full dry run runs only the demote count too.
    dry_run: bool,
}

impl Default for SleepScheduler {
    fn default() -> Self {
        SleepScheduler::new(DEFAULT_BUDGET_MS)
    }
}

impl SleepScheduler {
    pub fn new(budget_ms: u64) -> Self {
        SleepScheduler {
            running: false,
            fenced_error: None,
            budget_ms: budget_ms.max(1),
            interval_ms: INITIAL_INTERVAL_MS,
            over_streak: 0,
            under_streak: 0,
            cycles: 0,
            profile: SleepProfile::Full,
            dry_run: false,
        }
    }

    /// W3-P4 constructor for the scheduled (timer) run.
    pub fn with_profile(budget_ms: u64, profile: SleepProfile, dry_run: bool) -> Self {
        let mut s = SleepScheduler::new(budget_ms);
        s.profile = if dry_run {
            SleepProfile::StandbySafe
        } else {
            profile
        };
        s.dry_run = dry_run;
        s
    }

    /// Current inter-cycle interval, ms. Starts at 60s.
    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    /// Cycles completed (refused cycles do not count).
    pub fn cycles(&self) -> u64 {
        self.cycles
    }

    /// ADAPTIVE INTERVAL. Pure function of the streaks so it is
    /// testable without a store. Streak-then-move, and the streak RESETS on
    /// every adjustment: three more consecutive repeats are required before
    /// the interval moves again, in either direction.
    pub fn note_cycle(&mut self, over_budget: bool) -> u64 {
        if over_budget {
            self.over_streak += 1;
            self.under_streak = 0;
            if self.over_streak >= STREAK_BEFORE_ADJUST {
                self.interval_ms =
                    (self.interval_ms as f64 * 1.5).min(MAX_INTERVAL_MS as f64) as u64;
                self.over_streak = 0;
            }
        } else {
            self.under_streak += 1;
            self.over_streak = 0;
            if self.under_streak >= STREAK_BEFORE_ADJUST {
                self.interval_ms = (self.interval_ms / 2).max(MIN_INTERVAL_MS);
                self.under_streak = 0;
            }
        }
        self.interval_ms
    }

    /// S13: the deterministic policy table, pure function so the fixture pins every cell.
    /// (dead_ratio, live_records, budget_spent, profile_allows_compact, dry_run) -> (fire,
    /// reason)
    pub fn auto_compact_policy(
        dead_ratio: f64,
        live_records: u64,
        budget_spent: bool,
        profile_allows_compact: bool,
    ) -> (bool, &'static str) {
        if !profile_allows_compact {
            return (
                false,
                "deferred: profile standby-safe reports compaction, never compacts",
            );
        }
        if budget_spent {
            return (
                false,
                "deferred: wall-clock budget spent (defer uncompleted ops)",
            );
        }
        if live_records < AUTO_COMPACT_MIN_LIVE_RECORDS {
            return (false, "not triggered: live_records below floor");
        }
        if dead_ratio < AUTO_COMPACT_DEAD_RATIO {
            return (false, "not triggered: dead_ratio below threshold");
        }
        (
            true,
            "triggered: dead_ratio >= 0.5 and live_records >= 1000",
        )
    }

    /// S13: the tail step. Evaluates the policy from the store's own numbers, then (real run)
    /// tombstone-free compact of the LIVE file via the backend's id-preserving compact, or (dry run
    /// / probe) the same compact on a COPY. The engine never deletes: compact keeps every live
    /// record byte-identical (CompactReport contract).
    fn auto_compact_step(&self, store: &mut Store, started: Instant) -> CompactDecision {
        // A dry-run scheduler is forced to the StandbySafe profile (with_profile),
        // but the dry run's job is to MEASURE and report the decision, so the
        // policy is evaluated as if compaction were allowed; the write arm never
        // runs anyway (dry-run ⇒ probe-only). A REAL standby-safe cycle refuses.
        let profile_allows = self.profile == SleepProfile::Full || self.dry_run;
        // numbers for the policy: live count from the nodes directory; the
        // dead ratio needs a probe compact (CompactReport old/new bytes) — run
        // it on a COPY first so evaluation itself never mutates the store.
        let live_records = store.node_ids().map(|v| v.len() as u64).unwrap_or(0);
        let store_file = match store.snapshot_path() {
            Some(p) => p,
            None => {
                return CompactDecision {
                    triggered: false,
                    reason: Some("not triggered: no native snapshot path".into()),
                    old_bytes: None,
                    new_bytes: None,
                    archived_rows: None,
                    probe_only: false,
                }
            }
        };
        let probe = probe_compact_on_copy(&store_file);
        let dead_ratio = probe
            .as_ref()
            .map(|(o, n)| {
                if *o > 0 {
                    1.0 - *n as f64 / *o as f64
                } else {
                    0.0
                }
            })
            .unwrap_or(0.0);
        let budget_spent = started.elapsed().as_millis() as u64 >= self.budget_ms;
        let (fire, reason) =
            Self::auto_compact_policy(dead_ratio, live_records, budget_spent, profile_allows);
        if !fire {
            return CompactDecision {
                triggered: false,
                reason: Some(reason.into()),
                old_bytes: None,
                new_bytes: None,
                archived_rows: None,
                probe_only: false,
            };
        }
        match probe {
            Some((old_bytes, new_bytes)) if self.dry_run => CompactDecision {
                triggered: false,
                reason: Some(format!(
                    "{reason} (dry run: projected {old_bytes} -> {new_bytes} bytes)"
                )),
                old_bytes: Some(old_bytes),
                new_bytes: Some(new_bytes),
                archived_rows: None,
                probe_only: true,
            },
            Some((old_bytes, new_bytes)) => {
                // Real compaction of the live file through the backend
                // (id-preserving; rename swap). Records/ids unchanged.
                let tmp = store_file.parent().map(|p| p.join(".sleep-compact-tmp"));
                let compacted = tmp.and_then(|t| {
                    if let Some(parent) = t.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    store.s13_compact(&t).ok()
                });
                match compacted {
                    Some((live, o, n)) => CompactDecision {
                        triggered: true,
                        reason: Some(reason.into()),
                        old_bytes: Some(o),
                        new_bytes: Some(n),
                        archived_rows: None,
                        probe_only: {
                            let _ = live;
                            false
                        },
                    },
                    None => CompactDecision {
                        triggered: false,
                        reason: Some(
                            "triggered but compaction failed (backend refused); store untouched"
                                .into(),
                        ),
                        old_bytes: Some(old_bytes),
                        new_bytes: Some(new_bytes),
                        archived_rows: None,
                        probe_only: false,
                    },
                }
            }
            None => CompactDecision {
                triggered: false,
                reason: Some("triggered but probe compact failed; store untouched".into()),
                old_bytes: None,
                new_bytes: None,
                archived_rows: None,
                probe_only: false,
            },
        }
    }

    /// The cycle. Order: refuse if running, run each implemented stage
    /// in order, defer the rest (and defer everything left once the budget is
    /// spent), measure every stage, persist the report, adjust the interval.
    pub fn run_cycle(&mut self, store: &mut Store, now: i64) -> crate::store::Result<CycleReport> {
        // SKIP-IF-RUNNING. Refuse, do not queue: a queued cycle
        // running against a half-mutated store is worse than a missed one.
        if self.running {
            if let Some(error) = &self.fenced_error {
                return Err(crate::store::StoreError::Backend(error.clone()));
            }
            return Ok(CycleReport {
                stages: Vec::new(),
                total_ms: 0,
                over_budget: false,
                refused: true,
                next_interval_ms: self.interval_ms,
                profile: Some(self.profile.name().into()),
                dry_run: self.dry_run,
                compact: None,
            });
        }
        if store.is_poisoned() {
            return Err(crate::store::StoreError::Backend(
                "sleep cycle refused: store is poisoned; restart required".into(),
            ));
        }
        self.running = true;
        self.fenced_error = Some(
            "sleep cycle did not finish cleanup; restart required before another cycle".into(),
        );
        let result = (|| -> crate::store::Result<CycleReport> {
            let started = Instant::now();
            let mut stages: Vec<StageReport> = Vec::with_capacity(STAGES.len());

            for stage in STAGES {
                // WALL-CLOCK BUDGET: once spent, every remaining stage —
                // implemented or not — is deferred with the budget reason. The
                // live cycle's failure mode was being killed mid-step; this one
                // stops cleanly and says what it did not do.
                if started.elapsed().as_millis() as u64 >= self.budget_ms {
                    stages.push(StageReport {
                        stage,
                        ms: 0,
                        items_touched: 0,
                        deferred: true,
                        reason: Some(
                            "deferred: wall-clock budget spent (defer uncompleted ops)".into(),
                        ),
                    });
                    continue;
                }
                if !self.profile.allows(stage) {
                    stages.push(StageReport {
                        stage,
                        ms: 0,
                        items_touched: 0,
                        deferred: true,
                        reason: Some(STANDBY_SAFE_REASON.into()),
                    });
                    continue;
                }
                if let Some(reason) = stage.defer_reason() {
                    stages.push(StageReport {
                        stage,
                        ms: 0,
                        items_touched: 0,
                        deferred: true,
                        reason: Some(reason.into()),
                    });
                    continue;
                }
                let t = Instant::now();
                let items = match stage {
                    Stage::DuplicateDetection => dedup_pass(store, now)?,
                    Stage::Topology => topology_pass(store)?,
                    Stage::Demote => demote_pass_mode(store, now, !self.dry_run)?,
                    Stage::Consolidation => {
                        let r = consolidation::pass(store, now)?;
                        r.gists + r.premises
                    }
                    Stage::Renorm => renorm_pass(store)?,
                    Stage::Downscale => downscale_pass(store, now)?,
                    Stage::Ebbinghaus => ebbinghaus_pass(store, now)?,
                    // Unreachable: every unimplemented stage has a defer_reason.
                    _ => unreachable!("implemented stage without a body: {:?}", stage),
                };
                stages.push(StageReport {
                    stage,
                    ms: t.elapsed().as_millis() as u64,
                    items_touched: items,
                    deferred: false,
                    reason: None,
                });
                // Commit after EVERY stage: the backend's iterate/get read only
                // committed rows, so a later pass must see the earlier pass's
                // writes or last-write-wins silently reverts them (found by the
                // full-cycle test: demote clobbered dedup's DuplicateOf marker).
                if !self.dry_run {
                    // S13: stage commits are delta-default — O(changed keys) per stage; commit_delta
                    // degrades to a full commit beyond the scaled cap (existing fallback path).
                    let cap = store.s13_max_delta()?;
                    store.commit_delta(cap)?;
                }
            }

            let total_ms = started.elapsed().as_millis() as u64;
            let over_budget = total_ms > self.budget_ms;
            let next_interval_ms = self.note_cycle(over_budget);
            self.cycles += 1;

            // S13 AUTO-COMPACT at the cycle tail: after every stage, before the report. Deterministic
            // policy:
            //   dead_ratio >= 0.5 AND live_records >= 1000 AND sleep budget not
            //   exhausted AND profile allows (standby-safe: measure/report only).
            // Dry-run first: when the scheduler is a dry run, or the policy fires
            // during evaluation, the decision is computed from a probe compact on
            // a COPY of the store file (lab discipline; the live file is never
            // touched by evaluation).
            let compact = self.auto_compact_step(store, started);
            let report = CycleReport {
                stages,
                total_ms,
                over_budget,
                refused: false,
                next_interval_ms,
                profile: Some(self.profile.name().into()),
                dry_run: self.dry_run,
                compact: Some(compact),
            };
            if !self.dry_run {
                store.put_raw(
                    "meta",
                    SLEEP_LAST_KEY,
                    &serde_json::to_vec(&report).unwrap(),
                )?;
                // S13: report commit is a tiny delta (one meta key).
                let cap = store.s13_max_delta()?;
                store.commit_delta(cap)?;
            }

            Ok(report)
        })();
        if result.is_err() {
            // Earlier stages committed independently. Discard only this failed
            // stage's pending batch before permitting another cycle. If that
            // fails, retain the running fence until the store is recovered.
            if let Err(discard) = store.discard_staged() {
                let message=format!("sleep cycle failed: {}; discard failed: {discard}; scheduler fenced until restart",result.as_ref().unwrap_err());
                self.fenced_error = Some(message.clone());
                return Err(crate::store::StoreError::Backend(message));
            }
        }
        self.fenced_error = None;
        self.running = false;
        result
    }
}

/// W3-P3: reach-tier stages (demote, downscale, ebbinghaus) are typed `Proposer`s.
fn tier_gate(store: &mut Store, id: u64, stage: &str, now: i64) -> crate::store::Result<bool> {
    // MG-4 (PROPOSAL for the coordinator: sleep.rs is SD core). A locked node (node lock, or
    // covered by a namespace lock) is never moved by a reach-tier stage, whatever
    // SUBSTRATE_LOCK_ENFORCE says: the global default stays off and `Proposer::gate` is untouched,
    // so this overrides the "flag off: always true" sentence above for LOCKED nodes only. The
    // callers `continue` on false, so the row is neither demoted nor re-weighted.
    if crate::supersede::is_locked(store, id) {
        return Ok(false);
    }
    Ok(crate::supersede::Proposer::sleep_tier(stage).gate(
        store,
        id,
        crate::supersede::Action::Demote,
        None,
        stage,
        now,
    )? == crate::supersede::Gate::Write)
}

// ---------------------------------------------------------------------------
// STAGE 1 — DUPLICATE DETECTION.
// ---------------------------------------------------------------------------

/// Exact semantic duplicates inside the same scope and validity interval.
/// The lowest unlocked ID survives; reversible audit records preserve every
/// original node and allow demotions to be undone without repeating them.
fn dedup_pass(store: &mut Store, now: i64) -> crate::store::Result<u64> {
    // SD (scoped dedup): grouping, survivor choice, locks and the reversible record
    // live in `scoped::run_dedup`. Groups form only inside ONE scope (namespace,
    // organization, owner_space, acl_read, acl_write), ONE validity window and ONE
    // semantic identity; locked nodes are never written; survivor = lowest unlocked id.
    crate::scoped::run_dedup(store, now)
}

// ---------------------------------------------------------------------------
// STAGE 2 — TOPOLOGY COMPUTATION.
// ---------------------------------------------------------------------------

/// `topology::classify` over the graph, then stamp `topo_class`,
/// `stroke_closed`, `dual_class` and `is_phi_motif` onto every node via
/// `put_node` (which re-stamps the complement columns atomically in the same
/// staged write).
///
/// EDGE SOURCE, stated because it is the one place this port invents ground:
/// the `relations` table exists in the layout but has NO WRITER yet, so the
/// edge set is derived from the node rows themselves — `derived_from`
/// (gist -> premise), `consolidated_into` (episode -> gist) and
/// `superseded_by` (duplicate -> keeper). Those are exactly the edges this
/// cycle's own duplicate and consolidation stages create, so the topology
/// stage always classifies the graph the previous stages just built. When a
/// relations writer lands, this function is the only thing that changes.
///
/// Only CHANGED rows are written back, so a steady-state cycle costs one scan
/// and zero writes.
fn topology_pass(store: &mut Store) -> crate::store::Result<u64> {
    crate::scoped::validate_lock_tables(store)?;
    let mut ids: Vec<u64> = Vec::new();
    let mut edges: Vec<topology::Edge> = Vec::new();
    store.for_each_node(&mut |n| {
        if !n.is_live() {
            return true;
        }
        ids.push(n.id);
        for src in &n.derived_from {
            edges.push(topology::Edge::new(n.id, *src));
        }
        if let Some(g) = n.consolidated_into {
            edges.push(topology::Edge::new(n.id, g));
        }
        if let Some(k) = n.superseded_by {
            edges.push(topology::Edge::new(n.id, k));
        }
        true
    })?;

    let topo = topology::classify(&ids, &edges);
    let mut stamped: u64 = 0;
    for id in ids {
        if crate::supersede::is_locked(store, id) {
            continue;
        }
        let Some(mut n) = store.get_node(id)? else {
            continue;
        };
        let Some(l) = topo.labels.get(&id) else {
            continue;
        };
        let phi = topo.phi_motifs.contains(&id);
        if n.topo_class == Some(l.topo_class)
            && n.stroke_closed == Some(l.stroke_closed)
            && n.dual_class.as_deref() == Some(l.dual_class())
            && n.is_phi_motif == phi
        {
            continue; // unchanged; no write
        }
        n.topo_class = Some(l.topo_class);
        n.stroke_closed = Some(l.stroke_closed);
        n.dual_class = Some(l.dual_class().to_string());
        n.is_phi_motif = phi;
        store.put_node(&n)?;
        stamped += 1;
    }
    Ok(stamped)
}

// ---------------------------------------------------------------------------
// STAGE 3 — DEMOTE (myelin-like reinforcement, negative half).
// ---------------------------------------------------------------------------

/// `Node::demote_low_signal` over every live row. The immune-core/Phi-motif
/// guard, the chunk refusal, the slow-store refusal and the no-evidence
/// refusal are ALL inside `demote_low_signal` already — this stage is only
/// the iteration, by design: the guard lives in one place and the unit test
/// in node.rs plus the one here both test the same predicate.
fn demote_pass(store: &mut Store, now: i64) -> crate::store::Result<u64> {
    demote_pass_mode(store, now, true)
}

/// W3-P4 demote: with `SUBSTRATE_FSRS=1` the live retrieval evidence in the
/// `srs_memory` side table (recall_feedback.rs) is overlaid onto the row
/// being evaluated -- the row's own `memory` field is NOT rewritten, only the
/// reach fields move. With the arm on, locked / curated / core-block rows are exempt. `write
/// = false` counts what would be demoted and stages nothing.
fn demote_pass_mode(store: &mut Store, now: i64, write: bool) -> crate::store::Result<u64> {
    demote_pass_inner(store, now, write, crate::recall_feedback::fsrs_enabled())
}

fn demote_pass_inner(
    store: &mut Store,
    now: i64,
    write: bool,
    fsrs: bool,
) -> crate::store::Result<u64> {
    // MG-4 (PROPOSAL): fail closed on an unreadable lock marker before any tier decision (see tier_gate).
    crate::scoped::validate_lock_tables(store)?;
    let mut ids: Vec<u64> = Vec::new();
    store.for_each_node(&mut |n| {
        if n.is_live() && n.reach == Reach::Ambient {
            ids.push(n.id);
        }
        true
    })?;
    let mut demoted: u64 = 0;
    for id in ids {
        let Some(mut n) = store.get_node(id)? else {
            continue;
        };
        let mut probe = n.clone();
        if fsrs {
            if let Some(m) = crate::recall_feedback::memory_of(store, id) {
                probe.memory = Some(m);
            }
        }
        if !probe.demote_low_signal(now, DEMOTE_FLOOR) {
            continue;
        }
        // W3-P4 exemption is part of the FSRS arm: with SUBSTRATE_FSRS unset
        // the stage is exactly the W3-P3 one (locked rows are then handled by
        // the tier gate under SUBSTRATE_LOCK_ENFORCE, legacy when that is off).
        if fsrs && crate::recall_feedback::exempt(store, &n) {
            continue;
        }
        if crate::supersede::is_locked(store, id) {
            continue;
        }
        if !write {
            demoted += 1;
            continue;
        }
        if !tier_gate(store, id, "demote", now)? {
            continue;
        }
        n.reach_prior = probe.reach_prior;
        n.reach = probe.reach;
        n.reach_reason = probe.reach_reason;
        n.reach_changed_at = probe.reach_changed_at;
        store.put_node(&n)?;
        demoted += 1;
    }
    Ok(demoted)
}

// ---------------------------------------------------------------------------
// RENORM (V1 #15) — synaptic homeostasis: pull fast-store importances toward
// the target mean, leaving the relative order intact.
// ---------------------------------------------------------------------------

/// V1 `renorm.rs` (port of `the v1 prototype`): rescale episodic
/// (fast-store) importances so their mean moves toward
/// [`RENORM_TARGET_MEAN`], never individual values past the 0..=1 clamp.
/// Semantic rows are the slow store and are exempt (V1 renorms the fast
/// store; slow-store protection is part of the doctrine). Idempotent at the
/// fixed point mean == target: the scale is 1.0 and nothing writes.
fn renorm_pass(store: &mut Store) -> crate::store::Result<u64> {
    crate::scoped::validate_lock_tables(store)?;
    let mut ids: Vec<u64> = Vec::new();
    store.for_each_node(&mut |n| {
        if n.is_live() && n.reach == Reach::Ambient && n.mem_type == MemType::Episodic {
            ids.push(n.id);
        }
        true
    })?;
    ids.retain(|id| !crate::supersede::is_locked(store, *id));
    if ids.is_empty() {
        return Ok(0);
    }
    let mut vals: Vec<f64> = Vec::with_capacity(ids.len());
    for &id in &ids {
        if let Some(n) = store.get_node(id)? {
            vals.push(n.importance as f64);
        }
    }
    let mean = vals.iter().sum::<f64>() / vals.len() as f64;
    if mean <= 0.0 {
        return Ok(0);
    }
    let scale = RENORM_TARGET_MEAN / mean;
    if (scale - 1.0).abs() < 1e-9 {
        return Ok(0); // already at target: fixed point
    }
    let mut touched: u64 = 0;
    for &id in &ids {
        let Some(mut n) = store.get_node(id)? else {
            continue;
        };
        let new_v = ((n.importance as f64) * scale).clamp(0.0, 1.0);
        if (new_v - n.importance as f64).abs() < 1e-9 {
            continue;
        }
        n.importance = new_v as f32;
        store.put_node(&n)?;
        touched += 1;
    }
    Ok(touched)
}

// ---------------------------------------------------------------------------
// DOWNSCALE (V1 #22) — SHY synaptic downscaling (Tononi-Cirelli): a pure
// subtractive nightly decay, distinct from renorm's rescale-to-mean.
// ---------------------------------------------------------------------------

/// V1 `downscale.rs`: every non-protected live Ambient fast node's importance is
/// multiplied by [`DOWNSCALE_FACTOR`]. Protected: immune-core (dual_class
/// "00"), phi motifs, chunks, slow and unclassified records. A node whose
/// post-downscale importance falls below [`DOWNSCALE_PRUNE_THRESHOLD`] is
/// demoted off the ambient lane by the same reversible one-field reach move
/// the demote stage uses — never deleted. NOT idempotent by multiplication
/// alone (each pass multiplies again); idempotence at fixed point comes from
/// the floor: once importance reaches 0 it stays 0, and demoted rows leave
/// the Ambient lane so later passes skip them.
fn downscale_pass(store: &mut Store, now: i64) -> crate::store::Result<u64> {
    // MG-4 (PROPOSAL): fail closed on an unreadable lock marker before any tier decision (see tier_gate).
    crate::scoped::validate_lock_tables(store)?;
    let mut ids: Vec<u64> = Vec::new();
    store.for_each_node(&mut |n| {
        if automatic_decay_eligible(&n) {
            ids.push(n.id);
        }
        true
    })?;
    let mut touched: u64 = 0;
    for id in ids {
        let Some(mut n) = store.get_node(id)? else {
            continue;
        };
        // Protected classes — same guards as the demote stage.
        if !automatic_decay_eligible(&n) {
            continue;
        }
        let new_v = (n.importance as f64 * DOWNSCALE_FACTOR).clamp(0.0, 1.0);
        n.importance = new_v as f32;
        if new_v < DOWNSCALE_PRUNE_THRESHOLD && n.reach_prior.is_none() {
            n.reach_prior = Some((n.reach, n.reach_reason));
            n.reach = Reach::OnDemand;
            n.reach_reason = ReachReason::LowSignal;
            n.reach_changed_at = Some(now);
        }
        if !tier_gate(store, id, "downscale", now)? {
            continue;
        }
        store.put_node(&n)?;
        touched += 1;
    }
    Ok(touched)
}

// ---------------------------------------------------------------------------
// EBBINGHAUS (V1 #48) — classical forgetting-curve tail decay for rows the
// SRS never sees: never-retrieved, no FSRS memory state.
// ---------------------------------------------------------------------------

/// V1 `ebbinghaus.rs` (first principles; the heavy SQL pagination lives in
/// V1's consolidator): exponential decay by half-life over days since
/// creation for eligible fast rows with no FSRS memory state. Protected,
/// slow and unclassified rows are exempt. Idempotent at the clamp floor.
fn ebbinghaus_pass(store: &mut Store, now: i64) -> crate::store::Result<u64> {
    // MG-4 (PROPOSAL): fail closed on an unreadable lock marker before any tier decision (see tier_gate).
    crate::scoped::validate_lock_tables(store)?;
    let mut ids: Vec<(u64, i64)> = Vec::new();
    store.for_each_node(&mut |n| {
        if automatic_decay_eligible(&n) && n.memory.is_none() {
            ids.push((n.id, n.created_at));
        }
        true
    })?;
    let mut touched: u64 = 0;
    for (id, created_at) in ids {
        let Some(mut n) = store.get_node(id)? else {
            continue;
        };
        if n.memory.is_some() || !automatic_decay_eligible(&n) {
            continue; // re-check under the row we hold
        }
        let age_days = (now.saturating_sub(created_at).max(0) as f64) / 86_400.0;
        if age_days <= 0.0 {
            continue;
        }
        let decay = 0.5f64.powf(age_days / EBBINGHAUS_HALF_LIFE_DAYS);
        let new_v = (n.importance as f64 * decay).clamp(0.0, 1.0);
        if (new_v - n.importance as f64).abs() < 1e-9 {
            continue;
        }
        n.importance = new_v as f32;
        if !tier_gate(store, id, "ebbinghaus", now)? {
            continue;
        }
        store.put_node(&n)?;
        touched += 1;
    }
    Ok(touched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Class, MemType};
    use crate::srs::Params;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sleep-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    const T0: i64 = 1_800_000_000;

    /// An episodic fast-store row, aged past every guard, with FSRS memory
    /// `reps` in the past so its accessibility at `at` is measurable.
    fn episode(id: u64, title: &str, content: &str, reviewed_at: i64) -> Node {
        let mut n = Node::new(
            id,
            title,
            content,
            "project/sleep/test",
            Class::Memory,
            "agent:test",
            T0 - 30 * 86_400,
        );
        n.mem_type = MemType::Episodic;
        n.record_retrieval(None, 6, reviewed_at, &Params::default()); // Forgot: low stability
        n
    }

    // --- guard + interval -------------------------------------------------

    #[test]
    fn automatic_decay_preserves_all_slow_unknown_and_protected_records() {
        let dir = scratch("all-protected-types");
        let mut st = Store::open(&dir, 1).unwrap();
        let types = [
            MemType::Semantic,
            MemType::Decision,
            MemType::Rule,
            MemType::Trait,
            MemType::Unknown,
        ];
        for (i, kind) in types.into_iter().enumerate() {
            let mut n = episode(
                100 + i as u64,
                "protected",
                "keep this decision",
                T0 - 60 * 86400,
            );
            n.mem_type = kind;
            n.memory = None;
            n.importance = 0.04;
            st.put_node(&n).unwrap();
        }
        for (id, variant) in [(110, "core"), (111, "phi"), (112, "chunk")] {
            let mut n = episode(id, variant, "protected fast row", T0 - 60 * 86400);
            n.memory = None;
            n.importance = 0.04;
            match variant {
                "core" => n.dual_class = Some("00".into()),
                "phi" => n.is_phi_motif = true,
                _ => n.parent = Some(100),
            }
            st.put_node(&n).unwrap();
        }
        let mut fast = episode(120, "fast", "eligible episode", T0 - 60 * 86400);
        fast.memory = None;
        fast.importance = 1.0;
        st.put_node(&fast).unwrap();
        st.commit().unwrap();
        let ids = [100, 101, 102, 103, 104, 110, 111, 112];
        let before: Vec<_> = ids
            .iter()
            .map(|id| serde_json::to_value(st.get_node(*id).unwrap().unwrap()).unwrap())
            .collect();
        assert_eq!(downscale_pass(&mut st, T0).unwrap(), 1);
        st.commit().unwrap();
        assert_eq!(ebbinghaus_pass(&mut st, T0).unwrap(), 1);
        st.commit().unwrap();
        for (id, expected) in ids.iter().zip(before) {
            assert_eq!(
                serde_json::to_value(st.get_node(*id).unwrap().unwrap()).unwrap(),
                expected,
                "protected record {id} changed"
            );
        }
        assert!(st.get_node(120).unwrap().unwrap().importance < 0.85);
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unclassified_memory_with_retrieval_history_is_not_age_demoted() {
        let mut n = episode(
            130,
            "unclassified",
            "preserve until classified",
            T0 - 365 * 86400,
        );
        n.mem_type = MemType::Unknown;
        let before = serde_json::to_value(&n).unwrap();
        assert!(!n.demote_low_signal(T0, 0.999999));
        assert_eq!(serde_json::to_value(&n).unwrap(), before);
    }

    #[test]
    fn skip_if_running_refuses_concurrent_cycle() {
        let dir = scratch("reentrancy");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut sched = SleepScheduler::new(1_000);
        // Simulate the guard's live case: a cycle is mid-flight (the flag is
        // the same one run_cycle itself sets at entry).
        sched.running = true;
        let r = sched.run_cycle(&mut st, T0).unwrap();
        assert!(r.refused, "concurrent cycle must be refused");
        assert!(r.stages.is_empty());
        assert_eq!(sched.cycles(), 0, "a refused cycle is not counted");
        // And the guard clears: the next cycle runs.
        sched.running = false;
        let r2 = sched.run_cycle(&mut st, T0).unwrap();
        assert!(!r2.refused);
        assert_eq!(sched.cycles(), 1);
    }

    #[test]
    fn adaptive_interval_grows_after_three_over_budget() {
        let mut sched = SleepScheduler::default();
        assert_eq!(sched.interval_ms(), 60_000);
        sched.note_cycle(true);
        sched.note_cycle(true);
        assert_eq!(sched.interval_ms(), 60_000, "2 repeats do not move it");
        assert_eq!(sched.note_cycle(true), 90_000, "3rd repeat: x1.5");
        // Streak reset: three MORE over-budget cycles are needed.
        sched.note_cycle(true);
        sched.note_cycle(true);
        assert_eq!(sched.interval_ms(), 90_000);
        assert_eq!(sched.note_cycle(true), 135_000);
    }

    #[test]
    fn adaptive_interval_shrinks_after_three_under_budget_and_floors() {
        let mut sched = SleepScheduler::default();
        // Grow to 135s first, then come back down.
        for _ in 0..6 {
            sched.note_cycle(true);
        }
        assert_eq!(sched.interval_ms(), 135_000);
        sched.note_cycle(false);
        sched.note_cycle(false);
        assert_eq!(sched.interval_ms(), 135_000, "2 repeats do not move it");
        assert_eq!(sched.note_cycle(false), 67_500, "3rd repeat: halved");
        // Streak reset: three more halve again, but 67,500/2 = 33,750 is
        // BELOW the 60s floor, so it clamps straight to the floor.
        for _ in 0..3 {
            sched.note_cycle(false);
        }
        assert_eq!(
            sched.interval_ms(),
            60_000,
            "halving below the floor clamps"
        );
        for _ in 0..3 {
            sched.note_cycle(false);
        }
        assert_eq!(sched.interval_ms(), 60_000, "cannot go below the floor");
    }

    #[test]
    fn interval_caps_at_one_hour() {
        let mut sched = SleepScheduler::default();
        let mut moves_needed = 0;
        while sched.interval_ms() < MAX_INTERVAL_MS && moves_needed < 100 {
            for _ in 0..STREAK_BEFORE_ADJUST {
                sched.note_cycle(true);
            }
            moves_needed += 1;
        }
        assert_eq!(sched.interval_ms(), MAX_INTERVAL_MS);
        for _ in 0..STREAK_BEFORE_ADJUST {
            sched.note_cycle(true);
        }
        assert_eq!(
            sched.interval_ms(),
            MAX_INTERVAL_MS,
            "capped: further over-budget cycles change nothing"
        );
    }

    // --- stages -----------------------------------------------------------

    // --- W3-P3: lock enforcement --------------------------------------

    fn lock(st: &mut Store, id: u64) {
        st.ensure_table(crate::supersede::LOCKS).unwrap();
        st.put_raw(crate::supersede::LOCKS, &id.to_be_bytes(), b"{}")
            .unwrap();
    }
    fn proj(st: &Store, id: u64) -> (String, f32) {
        let n = st.get_node(id).unwrap().unwrap();
        (crate::supersede::lock_projection(&n), n.importance)
    }

    /// GATE: sleep / dedup / tiers cannot supersede (or demote, decay,
    /// consolidate) a locked node. Every stage gets an unlocked control twin
    /// that the stage DOES change, so a vacuous pass cannot hide.
    #[test]
    fn w3p3_locked_node_survives_every_automated_stage() {
        let dir = scratch("w3p3-locked-all");
        let mut st = Store::open(&dir, 1).unwrap();
        st.set_lock_enforce(true);
        // dedup: 1 keeper, 2 locked dup, 3 unlocked dup
        for id in [1u64, 2, 3] {
            st.put_node(&episode(id, "d", "the exact same words", T0 - 86_400))
                .unwrap();
        }
        // demote (tier): 10 locked, 11 control -- long-unreviewed episodes
        for id in [10u64, 11] {
            st.put_node(&episode(
                id,
                "dm",
                &format!("demote me {id}"),
                T0 - 60 * 86_400,
            ))
            .unwrap();
        }
        // downscale (tier): 20 locked, 21 control
        for id in [20u64, 21] {
            let mut n = episode(id, "ds", &format!("downscale {id}"), T0 - 60 * 86_400);
            n.memory = None;
            n.importance = 0.04;
            n.namespace = "project/sleep/ds".into();
            st.put_node(&n).unwrap();
        }
        // ebbinghaus (tier): 30 locked, 31 control
        for id in [30u64, 31] {
            let mut n = episode(id, "eb", &format!("ebbinghaus {id}"), T0 - 60 * 86_400);
            n.memory = None;
            n.importance = 1.0;
            n.namespace = "project/sleep/eb".into();
            st.put_node(&n).unwrap();
        }
        // consolidation: 40 locked + 41..45 siblings
        for id in 40u64..46 {
            let mut n = episode(id, &format!("c{id}"), &format!("consolidate {id}"), T0);
            n.memory = None;
            n.namespace = format!("project/consol/x{id}");
            st.put_node(&n).unwrap();
        }
        for id in [2u64, 10, 20, 30, 40] {
            lock(&mut st, id);
        }
        st.commit().unwrap();
        let locked = [2u64, 10, 20, 30, 40];
        let before: Vec<_> = locked.iter().map(|id| proj(&st, *id)).collect();

        assert_eq!(dedup_pass(&mut st, T0).unwrap(), 1, "only the unlocked dup");
        st.commit().unwrap();
        assert_eq!(st.get_node(3).unwrap().unwrap().superseded_by, Some(1));
        // the locked dup became a PENDING proposal, not a write
        let props = crate::supersede::all_proposals(&st).unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!((props[0].old_id, props[0].new_id), (2, 1));
        assert_eq!(props[0].state, "pending");
        assert_eq!(props[0].proposer, "sleep:duplicate-detection");
        // a second cycle re-proposes nothing new
        dedup_pass(&mut st, T0).unwrap();
        st.commit().unwrap();
        assert_eq!(crate::supersede::all_proposals(&st).unwrap().len(), 1);

        assert!(demote_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert_eq!(
            st.get_node(11).unwrap().unwrap().reach,
            Reach::OnDemand,
            "control demoted"
        );

        assert!(downscale_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert_eq!(
            st.get_node(21).unwrap().unwrap().reach_reason,
            ReachReason::LowSignal
        );

        assert!(ebbinghaus_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert!(
            st.get_node(31).unwrap().unwrap().importance < 1.0,
            "control decayed"
        );

        let r = consolidation::pass(&mut st, T0).unwrap();
        assert_eq!(r.premises, 5, "siblings consolidated, locked one refused");
        assert!(st
            .get_node(41)
            .unwrap()
            .unwrap()
            .consolidated_into
            .is_some());

        let after: Vec<_> = locked.iter().map(|id| proj(&st, *id)).collect();
        assert_eq!(
            before, after,
            "locked nodes: projection and importance unchanged by every stage"
        );
        // and a whole cycle on top changes no projection either (renorm's
        // importance homeostasis is maintenance, outside the lock projection)
        SleepScheduler::default()
            .run_cycle(&mut st, T0 + 10)
            .unwrap();
        let after: Vec<_> = locked.iter().map(|id| proj(&st, *id).0).collect();
        assert_eq!(
            before.iter().map(|b| b.0.clone()).collect::<Vec<_>>(),
            after
        );
        assert!(st.get_node(2).unwrap().unwrap().superseded_by.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The store-level backstop: whatever the caller, a write that changes a
    /// locked node's projection is refused; maintenance churn is not.
    #[test]
    fn w3p3_put_node_refuses_projection_change_on_locked_node() {
        let dir = scratch("w3p3-guard");
        let mut st = Store::open(&dir, 1).unwrap();
        st.put_node(&episode(1, "k", "keeper", T0)).unwrap();
        st.put_node(&episode(2, "l", "locked truth", T0)).unwrap();
        lock(&mut st, 2);
        st.commit().unwrap();
        let mut sup = st.get_node(2).unwrap().unwrap();
        sup.superseded_by = Some(1);
        sup.state = crate::node::State::Superseded { by_id: 1 };
        let mut demoted = st.get_node(2).unwrap().unwrap();
        demoted.demote_low_signal(T0 + 400 * 86_400, 0.99);
        let mut edited = st.get_node(2).unwrap().unwrap();
        edited.content = "rewritten".into();
        let mut churn = st.get_node(2).unwrap().unwrap();
        churn.importance = 0.9;
        churn.topo_class = None;
        // flag off: legacy, everything writes (nothing committed here)
        assert!(st.put_node(&sup).is_ok());
        st.discard_staged().unwrap();
        st.set_lock_enforce(true);
        for n in [&sup, &demoted, &edited] {
            assert!(matches!(
                st.put_node(n),
                Err(crate::store::StoreError::LockedNode { id: 2 })
            ));
        }
        assert!(st.put_node(&churn).is_ok(), "maintenance churn still lands");
        st.commit().unwrap();
        assert_eq!(st.get_node(2).unwrap().unwrap().content, "locked truth");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Flag off = pre-W3-P3 behaviour for dedup and for proposals (none are staged). MG-4 changes
    /// the tier stages only: a locked node is never moved by them, flag or no flag, so the demote
    /// below touches nothing. (The flag still decides whether anything is PROPOSED.)
    #[test]
    fn w3p3_flag_off_is_legacy_behaviour() {
        let dir = scratch("w3p3-off");
        let mut st = Store::open(&dir, 1).unwrap();
        assert!(!st.lock_enforce(), "default off");
        st.put_node(&episode(10, "dm", "demote me", T0 - 60 * 86_400))
            .unwrap();
        for id in [1u64, 2] {
            st.put_node(&episode(id, "d", "same words", T0 - 86_400))
                .unwrap();
        }
        lock(&mut st, 10);
        lock(&mut st, 2);
        st.commit().unwrap();
        assert_eq!(dedup_pass(&mut st, T0).unwrap(), 0);
        st.commit().unwrap();
        assert!(
            crate::supersede::all_proposals(&st).unwrap().is_empty(),
            "no proposals when off"
        );
        // MG-4: a locked node is never moved by a tier stage, whatever the flag says.
        assert_eq!(demote_pass(&mut st, T0).unwrap(), 0);
        st.commit().unwrap();
        assert_eq!(st.get_node(10).unwrap().unwrap().reach, Reach::Ambient);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ===================================================================================
    // Tier stages vs locked nodes.
    // ===================================================================================

    /// Same shape as the enforcement-ON test w3p3-locked-all: 10/20/30 will be locked, 11/21/31 are controls.
    fn mg_tier_store(name: &str) -> (std::path::PathBuf, Store) {
        let dir = scratch(name);
        let mut st = Store::open(&dir, 1).unwrap();
        for id in [10u64, 11] {
            st.put_node(&episode(
                id,
                "dm",
                &format!("demote me {id}"),
                T0 - 60 * 86_400,
            ))
            .unwrap();
        }
        for id in [20u64, 21] {
            let mut n = episode(id, "ds", &format!("downscale {id}"), T0 - 60 * 86_400);
            n.memory = None;
            n.importance = 0.04;
            n.namespace = "project/sleep/ds".into();
            st.put_node(&n).unwrap();
        }
        for id in [30u64, 31] {
            let mut n = episode(id, "eb", &format!("ebbinghaus {id}"), T0 - 60 * 86_400);
            n.memory = None;
            n.importance = 1.0;
            n.namespace = "project/sleep/eb".into();
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        (dir, st)
    }
    fn mg_snap(st: &Store, ids: &[u64]) -> Vec<String> {
        ids.iter()
            .map(|id| serde_json::to_string(&st.get_node(*id).unwrap().unwrap()).unwrap())
            .collect()
    }

    /// The case MG-4 changes: SUBSTRATE_LOCK_ENFORCE off (default). Locked rows must not move in ANY tier stage.
    #[test]
    fn mg_locked_nodes_are_not_moved_by_any_tier_stage_with_the_flag_off() {
        let (dir, mut st) = mg_tier_store("mg-tier-off");
        assert!(!st.lock_enforce(), "default off");
        for id in [10u64, 20, 30] {
            lock(&mut st, id);
        }
        st.commit().unwrap();
        let locked = [10u64, 20, 30];
        let before = mg_snap(&st, &locked);

        assert!(demote_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert_eq!(
            st.get_node(11).unwrap().unwrap().reach,
            Reach::OnDemand,
            "control demoted"
        );
        assert!(downscale_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert_eq!(
            st.get_node(21).unwrap().unwrap().reach_reason,
            ReachReason::LowSignal,
            "control pruned"
        );
        assert!(ebbinghaus_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert!(
            st.get_node(31).unwrap().unwrap().importance < 1.0,
            "control decayed"
        );

        assert_eq!(
            mg_snap(&st, &locked),
            before,
            "locked nodes: every byte unchanged by every tier stage"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A covering namespace lock is a lock too.
    #[test]
    fn mg_namespace_lock_stops_the_tier_stages_too() {
        let dir = scratch("mg-tier-ns");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut locked = episode(10, "dm", "demote me 10", T0 - 60 * 86_400);
        locked.namespace = "project/sleep/locked".into();
        st.put_node(&locked).unwrap();
        st.put_node(&episode(11, "dm", "demote me 11", T0 - 60 * 86_400))
            .unwrap();
        st.ensure_table(crate::supersede::NS_LOCKS).unwrap();
        st.put_raw(crate::supersede::NS_LOCKS, b"project/sleep/locked", b"{}")
            .unwrap();
        st.commit().unwrap();
        let before = mg_snap(&st, &[10]);
        assert!(demote_pass(&mut st, T0).unwrap() >= 1);
        st.commit().unwrap();
        assert_eq!(
            st.get_node(11).unwrap().unwrap().reach,
            Reach::OnDemand,
            "control demoted"
        );
        assert_eq!(
            mg_snap(&st, &[10]),
            before,
            "a row under a locked namespace was demoted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `tier_gate` itself: locked -> false, unlocked -> true, flag off.
    #[test]
    fn mg_tier_gate_refuses_a_locked_node_unconditionally() {
        let (dir, mut st) = mg_tier_store("mg-tier-gate");
        lock(&mut st, 10);
        st.commit().unwrap();
        assert!(!st.lock_enforce());
        assert!(!tier_gate(&mut st, 10, "demote", T0).unwrap());
        assert!(tier_gate(&mut st, 11, "demote", T0).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unreadable lock marker is not "no locks": every tier stage refuses and writes nothing.
    #[test]
    fn mg_tier_stages_fail_closed_on_an_unreadable_lock_marker() {
        let (dir, mut st) = mg_tier_store("mg-tier-bad");
        st.ensure_table(crate::supersede::NS_LOCKS).unwrap();
        st.put_raw(crate::supersede::NS_LOCKS, b"project", b"not json")
            .unwrap();
        st.commit().unwrap();
        let all = [10u64, 11, 20, 21, 30, 31];
        let before = mg_snap(&st, &all);
        assert!(demote_pass(&mut st, T0).is_err());
        assert!(downscale_pass(&mut st, T0).is_err());
        assert!(ebbinghaus_pass(&mut st, T0).is_err());
        assert!(topology_pass(&mut st).is_err());
        assert!(renorm_pass(&mut st).is_err());
        st.commit().unwrap();
        assert_eq!(mg_snap(&st, &all), before, "a refused stage wrote");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_detection_skips_locked_nodes() {
        let dir = scratch("dedup-locked");
        let mut st = Store::open(&dir, 1).unwrap();
        for id in [1u64, 2] {
            st.put_node(&episode(id, "t", "the exact same words", T0 - 86_400))
                .unwrap();
        }
        st.ensure_table(crate::supersede::LOCKS).unwrap();
        st.put_raw(crate::supersede::LOCKS, &2u64.to_be_bytes(), b"{}")
            .unwrap();
        st.commit().unwrap();
        assert_eq!(
            dedup_pass(&mut st, T0).unwrap(),
            0,
            "locked duplicate is not demoted"
        );
        st.commit().unwrap();
        let n = st.get_node(2).unwrap().unwrap();
        assert!(n.superseded_by.is_none() && n.reach == Reach::Ambient);
    }

    #[test]
    fn duplicate_detection_merges_exact_dupes() {
        let dir = scratch("dedup");
        let mut st = Store::open(&dir, 1).unwrap();
        // Two nodes with IDENTICAL content (hence identical content_hash) and
        // distinct ids; a third with different content must be untouched.
        st.put_node(&episode(1, "first", "the exact same words", T0 - 86_400))
            .unwrap();
        st.put_node(&episode(2, "first", "the exact same words", T0 - 86_400))
            .unwrap();
        st.put_node(&episode(
            3,
            "third",
            "different words entirely",
            T0 - 86_400,
        ))
        .unwrap();
        st.commit().unwrap();

        let touched = dedup_pass(&mut st, T0).unwrap();
        st.commit().unwrap(); // pass fns stage; tests read committed rows
        assert_eq!(touched, 1, "one duplicate demoted");
        let keeper = st.get_node(1).unwrap().unwrap();
        let dup = st.get_node(2).unwrap().unwrap();
        let other = st.get_node(3).unwrap().unwrap();
        assert_eq!(keeper.reach, Reach::Ambient, "keeper stays ambient");
        assert_eq!(dup.reach, Reach::OnDemand);
        assert_eq!(dup.reach_reason, ReachReason::DuplicateOf);
        assert_eq!(
            dup.superseded_by,
            Some(keeper.id),
            "merged: walkable to keeper"
        );
        assert!(dup.reach_prior.is_some(), "inverse retained");
        assert!(dup.is_live() && dup.valid_to.is_none(), "nothing deleted");
        assert_eq!(other.reach, Reach::Ambient, "non-dupe untouched");
        // Idempotent: the demoted dupe is no longer Ambient.
        assert_eq!(dedup_pass(&mut st, T0).unwrap(), 0);
        st.commit().unwrap();
    }

    #[test]
    fn immune_core_survives_the_demote_stage() {
        let dir = scratch("immune");
        let mut st = Store::open(&dir, 1).unwrap();
        // Three identical low-accessibility episodes: dup-detect will demote
        // two of them, leaving one Ambient; then the demote stage must spare
        // the immune-core member. Build distinct contents to isolate demote.
        let mut plain = episode(10, "plain", "plain content", T0 - 40 * 86_400);
        let mut core = episode(11, "core", "core content", T0 - 40 * 86_400);
        let mut phi = episode(12, "phi", "phi content", T0 - 40 * 86_400);
        core.dual_class = Some("00".into()); // immune core (stamped by topology stage)
        phi.is_phi_motif = true; // cycle-bridge encoding conduit
        for n in [&mut plain, &mut core, &mut phi] {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();

        let touched = demote_pass(&mut st, T0).unwrap();
        st.commit().unwrap(); // staged demotions become visible
        assert_eq!(touched, 1, "only the unguarded row demotes");
        assert_eq!(st.get_node(10).unwrap().unwrap().reach, Reach::OnDemand);
        assert_eq!(
            st.get_node(11).unwrap().unwrap().reach,
            Reach::Ambient,
            "immune core survives"
        );
        assert_eq!(
            st.get_node(12).unwrap().unwrap().reach,
            Reach::Ambient,
            "phi conduit survives"
        );
    }

    #[test]
    fn topology_pass_stamps_labels_from_consolidation_edges() {
        let dir = scratch("topo");
        let mut st = Store::open(&dir, 1).unwrap();
        // Build a cycle by hand: 20 <-> 21 via consolidated_into/superseded_by
        // style pointers. Simplest: derived_from both ways between two gists.
        let mut a = Node::new(
            20,
            "a",
            "content a",
            "ns/t",
            Class::Derived,
            "agent:test",
            T0,
        );
        let mut b = Node::new(
            21,
            "b",
            "content b",
            "ns/t",
            Class::Derived,
            "agent:test",
            T0,
        );
        a.derived_from = vec![21];
        b.derived_from = vec![20];
        a.mem_type = MemType::Semantic;
        b.mem_type = MemType::Semantic;
        st.put_node(&a).unwrap();
        st.put_node(&b).unwrap();
        st.commit().unwrap();

        let stamped = topology_pass(&mut st).unwrap();
        st.commit().unwrap(); // staged labels become visible
        assert_eq!(stamped, 2);
        let a = st.get_node(20).unwrap().unwrap();
        assert_eq!(
            a.dual_class.as_deref(),
            Some("00"),
            "mutual derivation is the immune core"
        );
        assert_eq!(a.topo_class, Some(0));
        // Steady state: nothing changes on the second pass.
        assert_eq!(topology_pass(&mut st).unwrap(), 0);
    }

    // --- the cycle ----------------------------------------------------------

    #[test]
    fn full_cycle_runs_live_stages_defers_the_rest_and_persists() {
        let dir = scratch("cycle");
        let mut st = Store::open(&dir, 1).unwrap();
        // Seed one exact-duplicate pair so a live stage has work.
        st.put_node(&episode(1, "one", "dupe body", T0 - 86_400))
            .unwrap();
        st.put_node(&episode(2, "one", "dupe body", T0 - 86_400))
            .unwrap();
        st.commit().unwrap();

        let mut sched = SleepScheduler::new(60_000);
        let r = sched.run_cycle(&mut st, T0).unwrap();
        assert!(!r.refused);
        assert_eq!(
            r.stages.len(),
            51,
            "the full 49-step V1 cycle + 2 V2-native stages is reported"
        );
        let by_name = |n: &str| r.stages.iter().find(|s| s.stage.name() == n).unwrap();
        for name in [
            "duplicate-detection",
            "consolidation",
            "renorm",
            "topology",
            "demote",
            "downscale",
            "ebbinghaus",
        ] {
            let s = by_name(name);
            assert!(!s.deferred, "{name} is live");
            assert_eq!(s.reason, None);
        }
        let live = r.stages.iter().filter(|s| !s.deferred).count();
        assert_eq!(live, 7, "exactly the seven implemented stages ran");
        for s in &r.stages {
            if s.deferred {
                assert!(s.reason.is_some(), "deferred stages carry a reason");
                assert_eq!(s.items_touched, 0);
            }
        }
        // Canonical V1 order preserved: dedup first, hippocampus second,
        // renorm BEFORE topology (V1 #15 < #16), demote AFTER topology
        // (reads dual_class stamps), ebbinghaus second-to-last, compaction last.
        let order: Vec<&str> = r.stages.iter().map(|s| s.stage.name()).collect();
        let pos = |n: &str| order.iter().position(|s| *s == n).unwrap();
        assert_eq!(order[0], "duplicate-detection");
        assert_eq!(order[1], "hippocampus");
        assert!(pos("renorm") < pos("topology"), "V1 #15 before #16");
        assert!(pos("topology") < pos("demote"), "stamps before guards");
        assert_eq!(order[49], "ebbinghaus");
        assert_eq!(order[50], "compaction");
        // The dup pair actually merged.
        assert_eq!(by_name("duplicate-detection").items_touched, 1);
        let dup = st.get_node(2).unwrap().unwrap();
        assert_eq!(dup.reach_reason, ReachReason::DuplicateOf);
        // And a second cycle is a near-fixed-point: no stage re-does work
        // except the decay stages' clamp-floor writes settling.
        let r2 = sched.run_cycle(&mut st, T0).unwrap();
        for s in &r2.stages {
            if s.deferred {
                continue;
            }
            if matches!(
                s.stage,
                Stage::DuplicateDetection | Stage::Topology | Stage::Demote | Stage::Consolidation
            ) {
                assert_eq!(s.items_touched, 0, "{:?} re-did work on cycle 2", s.stage);
            }
        }

        // Persisted whole as meta b"sleep-last" and parses back identical.
        // (sleep-last holds the MOST RECENT cycle — r2 overwrote r1's row —
        // so the round-trip check compares against r2, the last write.)
        let raw = st
            .get_raw("meta", SLEEP_LAST_KEY)
            .unwrap()
            .expect("row exists");
        let back: CycleReport = serde_json::from_slice(&raw).unwrap();
        assert_eq!(back, r2);
    }

    #[test]
    fn exhausted_budget_defers_remaining_live_stages() {
        let dir = scratch("budget");
        let mut st = Store::open(&dir, 1).unwrap();
        st.put_node(&episode(1, "one", "body", T0 - 86_400))
            .unwrap();
        st.commit().unwrap();
        // Budget 1ms (0 clamps to 1): stages either complete or defer with
        // the budget reason — a cycle never half-runs a stage. The report is
        // still recorded and counted.
        let mut sched = SleepScheduler::new(1);
        let r = sched.run_cycle(&mut st, T0).unwrap();
        assert!(!r.refused);
        assert_eq!(r.stages.len(), STAGES.len());
        for s in &r.stages {
            if s.deferred {
                assert!(s.items_touched == 0, "deferred stages touch nothing");
                assert!(s.reason.is_some(), "deferred stages say why");
            }
        }
        assert!(r.over_budget || r.stages.iter().any(|s| s.deferred));
        assert_eq!(
            sched.cycles(),
            1,
            "a budget-deferred cycle still counts and is recorded"
        );
    }

    // --- the three new decay stages ----------------------------------------

    #[test]
    fn renorm_pulls_fast_store_mean_to_target_then_is_fixed_point() {
        let dir = scratch("renorm");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut a = episode(30, "a", "body a", T0 - 86_400);
        let mut b = episode(31, "b", "body b", T0 - 86_400);
        a.importance = 0.2;
        b.importance = 0.6; // mean 0.4 -> scale 1.25 -> 0.25 / 0.75
        let mut sem = Node::new(32, "s", "slow", "ns/t", Class::Derived, "agent:t", T0);
        sem.mem_type = MemType::Semantic;
        sem.importance = 0.9;
        st.put_node(&a).unwrap();
        st.put_node(&b).unwrap();
        st.put_node(&sem).unwrap();
        st.commit().unwrap();

        let touched = renorm_pass(&mut st).unwrap();
        st.commit().unwrap();
        assert_eq!(touched, 2, "both episodic rows rescaled");
        let a = st.get_node(30).unwrap().unwrap();
        let b = st.get_node(31).unwrap().unwrap();
        let sem = st.get_node(32).unwrap().unwrap();
        assert!((a.importance - 0.25).abs() < 1e-3, "0.2 x 1.25");
        assert!((b.importance - 0.75).abs() < 1e-3, "0.6 x 1.25");
        assert!((sem.importance - 0.9).abs() < 1e-6, "slow store untouched");
        // Fixed point: mean is now at target, scale 1.0, zero writes.
        assert_eq!(renorm_pass(&mut st).unwrap(), 0);
        st.commit().unwrap();
    }

    #[test]
    fn downscale_decays_unprotected_and_spares_immune_core() {
        let dir = scratch("downscale");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut plain = episode(40, "plain", "body", T0 - 86_400);
        plain.importance = 1.0;
        let mut core = episode(41, "core", "body", T0 - 86_400);
        core.importance = 1.0;
        core.dual_class = Some("00".into()); // immune core
        st.put_node(&plain).unwrap();
        st.put_node(&core).unwrap();
        st.commit().unwrap();

        let touched = downscale_pass(&mut st, T0).unwrap();
        st.commit().unwrap();
        assert_eq!(touched, 1, "only the unprotected row is scaled");
        let plain = st.get_node(40).unwrap().unwrap();
        let core = st.get_node(41).unwrap().unwrap();
        assert!((plain.importance - 0.85).abs() < 1e-6, "x DOWNSCALE_FACTOR");
        assert_eq!(core.importance, 1.0, "immune core protected");
        // Determinism: same inputs -> same output value.
        let before = plain.importance;
        let mut st2 = Store::open(&scratch("downscale2"), 1).unwrap();
        let mut p2 = episode(40, "plain", "body", T0 - 86_400);
        p2.importance = 1.0;
        st2.put_node(&p2).unwrap();
        st2.commit().unwrap();
        downscale_pass(&mut st2, T0).unwrap();
        st2.commit().unwrap();
        assert_eq!(st2.get_node(40).unwrap().unwrap().importance, before);
    }

    #[test]
    fn downscale_below_prune_threshold_demotes_reversibly() {
        let dir = scratch("downscale-prune");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut weak = episode(45, "weak", "body", T0 - 86_400);
        weak.importance = 0.05; // 0.05 * 0.85 = 0.0425 < 0.05 threshold
        st.put_node(&weak).unwrap();
        st.commit().unwrap();

        downscale_pass(&mut st, T0).unwrap();
        st.commit().unwrap();
        let w = st.get_node(45).unwrap().unwrap();
        assert_eq!(w.reach, Reach::OnDemand, "pruned off the ambient lane");
        assert_eq!(w.reach_reason, ReachReason::LowSignal);
        assert!(w.reach_prior.is_some(), "reversible: inverse retained");
        assert!(w.is_live(), "never deleted");
        // Demoted rows leave the Ambient lane: a second pass skips them.
        // (Remaining ambient rows keep decaying until the 0 floor.)
    }

    #[test]
    fn ebbinghaus_decays_never_retrieved_and_spares_semantic_and_fresh() {
        let dir = scratch("ebbinghaus");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut old = episode(50, "old", "body", T0 - 60 * 86_400); // 60d: 2 half-lives -> x0.25
        old.memory = None; // never retrieved: no FSRS state
        old.importance = 1.0;
        old.created_at = T0 - 60 * 86_400; // episode() stamps T0-30d; this test needs 60d
        let mut sem = Node::new(
            51,
            "s",
            "slow",
            "ns/t",
            Class::Derived,
            "agent:t",
            T0 - 60 * 86_400,
        );
        sem.mem_type = MemType::Semantic;
        sem.importance = 1.0;
        let mut fresh = episode(52, "fresh", "body", T0); // age 0 -> no decay
        fresh.memory = None;
        fresh.importance = 1.0;
        fresh.created_at = T0; // episode() stamps T0-30d; this test needs age 0
        st.put_node(&old).unwrap();
        st.put_node(&sem).unwrap();
        st.put_node(&fresh).unwrap();
        st.commit().unwrap();

        let touched = ebbinghaus_pass(&mut st, T0).unwrap();
        st.commit().unwrap();
        assert_eq!(touched, 1, "only the aged unretrieved row decays");
        let old = st.get_node(50).unwrap().unwrap();
        let sem = st.get_node(51).unwrap().unwrap();
        let fresh = st.get_node(52).unwrap().unwrap();
        assert!(
            (old.importance - 0.25).abs() < 1e-2,
            "60d at 30d half-life = x0.25"
        );
        assert_eq!(sem.importance, 1.0, "semantic exempt");
        assert_eq!(fresh.importance, 1.0, "age 0 exempt");
    }

    #[test]
    fn every_stage_carries_provenance_and_positions_match_v1() {
        // 49 V1 positions are exactly 1..=49, each used once; the two
        // V2-native stages (dedup, demote) report 0.
        let mut v1_positions: Vec<u8> = STAGES
            .iter()
            .map(|s| s.v1_pos())
            .filter(|p| *p != 0)
            .collect();
        v1_positions.sort();
        let expected: Vec<u8> = (1..=49u8).collect();
        assert_eq!(v1_positions, expected, "V1 enumeration complete, no dupes");
        let natives = STAGES.iter().filter(|s| s.v1_pos() == 0).count();
        assert_eq!(natives, 2, "dedup + demote are the V2-native pair");
        assert!(!STAGES.iter().any(|s| s.origin().is_empty()));
        // Every implemented stage has a body and no defer reason; every
        // deferred stage has a reason.
        for s in STAGES {
            assert_ne!(s.implemented(), s.defer_reason().is_some());
        }
    }

    // --- W3-P4: FSRS arm + standby-safe profile ---------------------------

    fn w3p4_store(name: &str) -> (PathBuf, Store) {
        let dir = scratch(name);
        let st = Store::open(&dir, 1).unwrap();
        (dir, st)
    }
    fn fresh_ep(id: u64) -> Node {
        let mut n = Node::new(
            id,
            format!("w3p4 {id}"),
            format!("w3p4 body {id}"),
            "project/w3p4",
            Class::Memory,
            "agent:test",
            T0 - 400 * 86_400,
        );
        n.mem_type = MemType::Episodic;
        n
    }
    fn raw_nodes(st: &Store) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut v = Vec::new();
        st.for_each_raw("nodes", &mut |k, val| {
            v.push((k.to_vec(), val.to_vec()));
            true
        })
        .unwrap();
        v
    }

    #[test]
    fn w3p4_demote_fires_only_on_rows_with_delivered_evidence() {
        let (dir, mut st) = w3p4_store("w3p4-evidence");
        for id in 1..=3 {
            st.put_node(&fresh_ep(id)).unwrap();
        }
        st.commit().unwrap();
        // Node 1 delivered once, 300 days before the sleep clock; 2 and 3 never.
        let d = vec![crate::recall_feedback::Delivery {
            at: T0 - 300 * 86_400,
            ids: vec![1],
            session: None,
        }];
        crate::recall_feedback::apply(&mut st, &d, true, &Params::default()).unwrap();
        st.commit().unwrap();
        assert!(
            crate::recall_feedback::memory_of(&st, 1).is_some(),
            "FSRS memory populated for the delivered node"
        );
        // Evidence off: nothing has row memory, nothing is demoted.
        assert_eq!(demote_pass_inner(&mut st, T0, true, false).unwrap(), 0);
        // Dry run counts it and writes nothing.
        let before = raw_nodes(&st);
        assert_eq!(demote_pass_inner(&mut st, T0, false, true).unwrap(), 1);
        st.commit().unwrap();
        assert_eq!(raw_nodes(&st), before, "dry run wrote a node");
        // Evidence on: only the evidenced row moves, and only its reach.
        assert_eq!(demote_pass_inner(&mut st, T0, true, true).unwrap(), 1);
        st.commit().unwrap();
        let n1 = st.get_node(1).unwrap().unwrap();
        assert_eq!(n1.reach, Reach::OnDemand);
        assert_eq!(n1.reach_reason, ReachReason::LowSignal);
        assert!(
            n1.memory.is_none(),
            "row memory is not rewritten; evidence stays in the side table"
        );
        assert!(n1.is_live() && n1.valid_to.is_none());
        for id in [2, 3] {
            assert_eq!(
                st.get_node(id).unwrap().unwrap().reach,
                Reach::Ambient,
                "no evidence, no demotion ({id})"
            );
        }
        assert_eq!(st.census().unwrap().demoted_and_invalidated, 0);
        // Reversible.
        let mut back = st.get_node(1).unwrap().unwrap();
        assert!(back.reinstate(T0 + 1));
        assert_eq!(back.reach, Reach::Ambient);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p4_locked_curated_and_core_block_rows_are_untouched() {
        let (dir, mut st) = w3p4_store("w3p4-locked");
        let mut blk = fresh_ep(1);
        blk.block = Some(crate::node::BlockMeta {
            label: "core".into(),
            limit_chars: 2000,
            read_only: false,
            owner_scope: "project/w3p4".into(),
        });
        let mut cur = fresh_ep(2);
        cur.verbatim = true;
        let locked = fresh_ep(3);
        // Evidence planted directly on the ROW (the pre-W3-P4 path) so the
        // exemption, not the feedback refusal, is what is being tested.
        let mut rows = vec![blk, cur, locked];
        for n in rows.iter_mut() {
            n.record_retrieval(Some(1), 6, T0 - 300 * 86_400, &Params::default());
            st.put_node(n).unwrap();
        }
        st.ensure_table(crate::supersede::LOCKS).unwrap();
        st.put_raw(crate::supersede::LOCKS, &3u64.to_be_bytes(), b"{}")
            .unwrap();
        st.commit().unwrap();
        st.set_lock_enforce(true);
        let before = raw_nodes(&st);
        assert_eq!(demote_pass_inner(&mut st, T0, true, true).unwrap(), 0);
        assert_eq!(
            downscale_pass(&mut st, T0).unwrap(),
            0,
            "block/verbatim rows never decay; the locked row is refused by its tier gate"
        );
        st.commit().unwrap();
        assert_eq!(
            raw_nodes(&st),
            before,
            "a locked / curated / core-block row changed"
        );
        // Exemption is independent of lock enforcement for the FSRS arm.
        st.set_lock_enforce(false);
        assert_eq!(demote_pass_inner(&mut st, T0, true, true).unwrap(), 0);
        st.commit().unwrap();
        assert_eq!(
            st.get_node(3).unwrap().unwrap().reach,
            Reach::Ambient,
            "locked row not demoted"
        );
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p4_standby_safe_cycle_leaves_nodes_byte_stable_without_evidence() {
        let (dir, mut st) = w3p4_store("w3p4-standby");
        // A store the Full cycle WOULD change: duplicates, aged importance,
        // a consolidatable cluster.
        for id in 1..=8 {
            let mut n = fresh_ep(id);
            if id <= 2 {
                n.content = "same body".into();
            }
            n.importance = 0.3;
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let before = raw_nodes(&st);
        let mut sched = SleepScheduler::with_profile(60_000, SleepProfile::StandbySafe, false);
        let r = sched.run_cycle(&mut st, T0).unwrap();
        assert_eq!(r.profile.as_deref(), Some("standby-safe"));
        let ran: Vec<_> = r
            .stages
            .iter()
            .filter(|s| !s.deferred)
            .map(|s| s.stage)
            .collect();
        assert_eq!(ran, vec![Stage::Demote]);
        assert_eq!(
            raw_nodes(&st),
            before,
            "standby-safe sleep changed the nodes table"
        );
        // Control: the Full cycle on the same rows DOES change them.
        let mut full = SleepScheduler::new(60_000);
        full.run_cycle(&mut st, T0).unwrap();
        assert_ne!(
            raw_nodes(&st),
            before,
            "control: full cycle is not a no-op here"
        );
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn locked_nodes_survive_topology_renorm_and_dry_run_counting() {
        let (_dir, mut st) = mg_tier_store("root-lock-all-stages");
        for id in [10u64, 20, 30] {
            lock(&mut st, id);
        }
        st.commit().unwrap();
        let before = mg_snap(&st, &[10, 20, 30]);
        let count = demote_pass_inner(&mut st, T0, false, false).unwrap();
        let actual = demote_pass_inner(&mut st, T0, true, false).unwrap();
        assert_eq!(
            count, actual,
            "dry run must exclude the same locked nodes as a real pass"
        );
        st.commit().unwrap();
        assert!(topology_pass(&mut st).unwrap() > 0);
        st.commit().unwrap();
        assert!(renorm_pass(&mut st).unwrap() > 0);
        st.commit().unwrap();
        assert_eq!(
            before,
            mg_snap(&st, &[10, 20, 30]),
            "all fields of locked rows survive automatic maintenance"
        );
    }

    #[test]
    fn a_failed_cycle_releases_its_running_fence_and_can_retry() {
        let (_dir, mut st) = mg_tier_store("root-cycle-error");
        st.ensure_table(crate::supersede::NS_LOCKS).unwrap();
        st.put_raw(crate::supersede::NS_LOCKS, b"project", b"not json")
            .unwrap();
        st.commit().unwrap();
        let before = mg_snap(&st, &[10, 11, 20, 21, 30, 31]);
        let mut sched = SleepScheduler::with_profile(60_000, SleepProfile::StandbySafe, false);
        assert!(sched.run_cycle(&mut st, T0).is_err());
        assert!(
            !sched.running,
            "an error must not permanently suppress later cycles"
        );
        assert!(
            sched.run_cycle(&mut st, T0).is_err(),
            "corruption remains an error, never a skipped successful cycle"
        );
        // Repair the fixture marker without unlocking the namespace.
        st.put_raw(crate::supersede::NS_LOCKS, b"project", b"{}")
            .unwrap();
        st.commit().unwrap();
        let retry = sched.run_cycle(&mut st, T0).unwrap();
        assert!(!retry.refused);
        assert_eq!(mg_snap(&st, &[10, 11, 20, 21, 30, 31]), before);
    }
    #[test]
    fn a_cycle_that_did_not_finish_cleanup_remains_an_error() {
        let (_dir, mut store) = mg_tier_store("root-cycle-fence");
        let before = store.change_stamp().unwrap();
        let mut sched = SleepScheduler::default();
        sched.running = true;
        sched.fenced_error = Some("stage failed; discard failed; restart required".into());
        for _ in 0..2 {
            let error = sched.run_cycle(&mut store, T0).unwrap_err().to_string();
            assert!(error.contains("discard failed") && error.contains("restart required"));
        }
        assert_eq!(store.change_stamp().unwrap(), before);
        assert_eq!(sched.cycles(), 0);
    }
}
