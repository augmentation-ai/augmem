//! The node record.
//!
//! Design principle: "A memory is a durable, attributed, typed, reversibly-forgettable
//! unit of one person's experience, WHICH KNOWS WHY IT CAN OR CANNOT BE FOUND."
//! The last clause is the one nothing else in the field does, and it is `reach`
//! + `reach_reason` below.
//!
//! Four fields do not exist in the live store and change everything: `class`,
//! `reach`, `reach_reason`, `content_hash`. Three are the membership rule made
//! into data. The fourth is where dedup finally has somewhere to live -- the live
//! master's INTEGER PRIMARY KEY AUTOINCREMENT is precisely why master-side
//! deduplication never had a home and 642 reachable-duplicate groups accumulated.
//!
//! A fifth was added later (D8): `title`.

use serde::{Deserialize, Serialize};

/// A source-local wall-clock timestamp whose timezone is not known. This is
/// deliberately separate from `event_at`, which is a Unix timestamp. Never
/// convert this value to UTC without a separately verified source timezone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocalTime {
    pub schema: String,
    pub local_datetime: String,
    pub timezone: String,
    /// Original source representation, retained as bounded provenance. The
    /// engine does not parse this value or require a source-specific syntax.
    pub raw: String,
}

impl SourceLocalTime {
    pub const SCHEMA: &'static str = "source-local-time/1";
    pub const MAX_RAW_BYTES: usize = 128;

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != Self::SCHEMA {
            return Err("unsupported source_local_time schema");
        }
        if self.timezone != "unspecified" {
            return Err("source_local_time timezone must be unspecified");
        }
        if self.raw.is_empty()
            || self.raw.len() > Self::MAX_RAW_BYTES
            || self.raw.chars().any(|c| c.is_control())
        {
            return Err("source_local_time raw value is empty, oversized, or contains controls");
        }
        validate_local_datetime(&self.local_datetime)
    }
}

/// Validate strict `YYYY-MM-DDTHH:MM` local calendar form (no offset or Z).
fn validate_local_datetime(value: &str) -> Result<(), &'static str> {
    let b = value.as_bytes();
    if b.len() != 16
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || ![0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15]
            .iter()
            .all(|i| b[*i].is_ascii_digit())
    {
        return Err("source_local_time must be YYYY-MM-DDTHH:MM without a zone");
    }
    let number =
        |a: usize, z: usize| -> u32 { value[a..z].parse().expect("validated ASCII digits") };
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let hour = number(11, 13);
    let minute = number(14, 16);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err("invalid source_local_time month"),
    };
    if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 {
        return Err("invalid source_local_time calendar/time");
    }
    Ok(())
}

/// Parse the optional typed wire/import value and apply the same validation at
/// every writer boundary. `null` and absence preserve legacy behavior.
pub(crate) fn parse_source_local_time(
    value: Option<&serde_json::Value>,
) -> Result<Option<SourceLocalTime>, &'static str> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => {
            let parsed: SourceLocalTime = serde_json::from_value(v.clone())
                .map_err(|_| "source_local_time has invalid shape")?;
            parsed.validate()?;
            Ok(Some(parsed))
        }
    }
}

/// CLASS -- assigned by the WRITER, never inferred later.
///
/// This is the membership decision made once, at write time, reviewably, instead
/// of by the accident the live system uses: a node is indexed iff `valid_to IS
/// NULL` and its namespace matches no prefix in a JSON exclude list. Not age, not
/// importance, not type, not value. No decision was recorded because none was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// This deployment's own experience -- conversations, findings, decisions, handoffs,
    /// notes, people. Default reach: ambient.
    Memory,
    /// Material mirrored because it is useful, not lived -- WordNet, Gutenberg,
    /// MathWorld, code catalogues. Default reach: on-demand.
    Reference,
    /// Heartbeats, crystallized standing waves, wiring snapshots. Diagnostic.
    Telemetry,
    /// Keys, env vars, credential indexes. REFUSED AT THE WRITE PATH, not
    /// filtered at the index. See `Store::put` -- this is enforced, not documented.
    Secret,
    /// Summaries, captions, descriptors, consolidations -- anything generated
    /// *about* another node. Ambient but MARKED, and never eligible as gold in
    /// any instrument (the grader must not score the system on its own output;
    /// otherwise the sweeps outrank the dossiers they measure).
    Derived,
}

impl Class {
    /// The default reach for a class. A node may override, but the override is
    /// recorded with a reason like everything else.
    pub fn default_reach(self) -> Reach {
        match self {
            Class::Memory | Class::Derived => Reach::Ambient,
            Class::Reference => Reach::OnDemand,
            Class::Telemetry => Reach::Diagnostic,
            Class::Secret => Reach::Withheld,
        }
    }

    /// The membership rule, stated positively, which had never been
    /// done here:
    ///
    /// > A node is in the default retrievable set iff its `class` is `memory` or
    /// > `derived` and its `state` is `live`. Everything else is retrievable by
    /// > an explicit, typed request. NOTHING IS UNREACHABLE, and every node can
    /// > say why it is where it is.
    pub fn in_ambient_set(self) -> bool {
        matches!(self, Class::Memory | Class::Derived)
    }
}

/// STATE -- never `deleted`. This is why 271,859 nodes came back after a bad
/// sweep, and it is non-negotiable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum State {
    Live,
    Superseded { by_id: u64 },
    Retired { reason: String },
}

/// REACH -- a STORED field, not a computed side-effect.
///
/// Every node answers "why can't I find you?" in one query, with a reason code,
/// with no code reading. Of ten upstream memory systems read at source, exactly
/// one (memoripy) does this. It is the single best idea in the field's current
/// open-source work and it is precisely what this deployment lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reach {
    Ambient,
    OnDemand,
    Diagnostic,
    Withheld,
}

/// Why a node has the reach it has. ALWAYS POPULATED -- there is no constructor
/// that lets you skip it, which is the point. `reach_reason` being optional is
/// how 969,943 nodes became unreachable with nobody able to say why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReachReason {
    /// class default applied at write time
    ClassDefault,
    /// reference material: reachable by explicit typed request
    ReferenceTier,
    /// telemetry: reachable diagnostically
    TelemetryTier,
    /// refused at the write path -- secrets are never indexed
    SecretRefused,
    /// decayed below the signal floor. REVERSIBLE: forgetting changes `reach`,
    /// never `state`, never `content`. One query from coming back.
    LowSignal,
    /// superseded by a newer node; still walkable both directions
    SupersededBy,
    /// operator decision, recorded
    OperatorWithheld,
    /// source corpus is structurally broken (99.7% of MathWorld rows end
    /// mid-token; planetmath 98.6%, dlmf 90.9%, nlab 86.0%, iep 73.5%)
    SourceBroken,
    /// a duplicate of another node by content_hash
    DuplicateOf,
    /// CONSOLIDATED. An episode whose gist now lives in the slow store. The
    /// episode is NOT deleted, NOT superseded and NOT invalidated -- the gist is
    /// a lossy abstraction and the verbatim is the only copy of what actually
    /// happened. It moves off the ambient lane and stays addressable, with
    /// `consolidated_into` naming the row that carries its gist and the gist's
    /// `derived_from` naming it back.
    ///
    /// This is the answer to "what does the slow store do to the episode it
    /// abstracted from": it changes its REACH, by exactly the mechanism
    /// forgetting uses, and `reinstate()` undoes it in one field.
    ConsolidatedInto,
}

/// KIND -- what sort of thing the node's content IS, orthogonal to `class`
/// (which is a membership decision) and to `parent` (which is structure).
///
/// V2 SPEC 3.8: files and images are FIRST-CLASS NODES, not attachments bolted onto a text store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Text,
    File,
    Image,
    Message,
    Code,
}

impl Default for Kind {
    fn default() -> Self {
        Kind::Text
    }
}

/// MEM_TYPE -- WHICH OF THE TWO STORES THIS ROW BELONGS TO.
///
/// Complementary learning systems (McClelland, McNaughton & O'Reilly 1995): a
/// fast store that takes episodes as they arrive, and a slow store holding what
/// has been abstracted across many of them. The live store here is one flat
/// space where a conversation turn from March competes with a settled rule for
/// the same six emit slots.
///
/// THE CLASSIFICATION IS A TABLE, NOT A MODEL, AND IT ALREADY EXISTS. The
/// master carries a writer-assigned `type` column on every row. Measured
/// over the 23,629-row ambient partition
/// (`infra/substrate-v2/cls_census.py`):
///
///   episodic 18,578 (78.62% of rows, 54.18% of tokens)
///   semantic  2,942 (12.45%)   decision 1,109 (4.69%)   rule 964 (4.08%)
///   trait 20   system_status 8   observation 7   event 1
///
/// **The V2 ingest was dropping it.** `ingest::Row` did not read the field, so
/// every migrated row lost the only fast/slow label anybody had -- the same
/// shape as `chunk_nodes` having no caller before M2b: present, correct, inert.
///
/// WHY IT MUST STAY A TABLE. This deployment has one dead inference layer already: `dual_class` is NULL on
/// 100% of the newest 5,000 nodes because nothing maintains it, and `classes.conf`'s own header
/// says "Do not replace it with a model." A `mem_type` inferred by a classifier would be that
/// failure rebuilt. It is read from the writer or it is `Unknown`.
///
/// `Unknown` is NOT a synonym for episodic. A row whose writer said nothing is
/// a row nobody classified, and a consolidation policy that treats silence as
/// evidence is inventing the label it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemType {
    /// FAST STORE. A thing that happened, at a time, to someone. Conversation
    /// turns, handoffs, session records, run logs.
    Episodic,
    /// SLOW STORE. Abstracted across episodes: how something works, what
    /// something is.
    Semantic,
    /// SLOW STORE. A settled choice with a rationale. Slow by nature -- a
    /// decision that keeps getting re-litigated was never made.
    Decision,
    /// SLOW STORE. A standing constraint.
    Rule,
    /// SLOW STORE. A durable property of a person or system.
    Trait,
    /// FAST STORE. A single noticing, not yet abstracted.
    Observation,
    /// FAST STORE. A dated occurrence.
    Event,
    /// FAST STORE. A heartbeat or a snapshot. Fast and cheap to lose.
    SystemStatus,
    /// The writer said nothing. NOT episodic by default -- see the type docs.
    Unknown,
}

impl Default for MemType {
    fn default() -> Self {
        MemType::Unknown
    }
}

impl MemType {
    /// Optional writer classification shared by native HTTP and MCP saves.
    /// The ingest-compatible `type` alias cannot disagree with `mem_type`.
    pub fn from_save_request(req: &serde_json::Value) -> Result<Self, &'static str> {
        let read = |key: &str| -> Result<Option<Self>, &'static str> {
            match req.get(key) {
                None => Ok(None),
                Some(serde_json::Value::String(value)) => Ok(Some(Self::parse(value))),
                Some(_) => Err("type/mem_type must be strings when supplied"),
            }
        };
        match (read("mem_type")?, read("type")?) {
            (Some(a), Some(b)) if a != b => Err("conflicting type and mem_type"),
            (Some(value), _) | (_, Some(value)) => Ok(value),
            _ => Ok(Self::Unknown),
        }
    }

    /// Parse the master's `type` column. Returns `Unknown` for anything
    /// unrecognised rather than guessing -- a new writer-side value must show
    /// up in the census as `unknown` and be added here deliberately.
    pub fn parse(s: &str) -> MemType {
        match s.trim().to_ascii_lowercase().as_str() {
            "episodic" => MemType::Episodic,
            "semantic" => MemType::Semantic,
            "decision" => MemType::Decision,
            "rule" => MemType::Rule,
            "trait" => MemType::Trait,
            "observation" => MemType::Observation,
            "event" => MemType::Event,
            "system_status" | "system-status" | "systemstatus" => MemType::SystemStatus,
            _ => MemType::Unknown,
        }
    }

    /// THE SPLIT. True iff this row belongs to the fast store.
    ///
    /// `Unknown` answers `false` -- it is not in the fast store either, because
    /// it is in no store: nothing may consolidate it and nothing may demote it
    /// on an age rule. Unclassified material keeps the reach its class gave it.
    pub fn is_fast(self) -> bool {
        matches!(
            self,
            MemType::Episodic | MemType::Observation | MemType::Event | MemType::SystemStatus
        )
    }

    /// True iff this row belongs to the slow store. Slow rows are NEVER
    /// demoted by the accessibility rule -- see `Node::demote_low_signal`.
    pub fn is_slow(self) -> bool {
        matches!(
            self,
            MemType::Semantic | MemType::Decision | MemType::Rule | MemType::Trait
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MemType::Episodic => "episodic",
            MemType::Semantic => "semantic",
            MemType::Decision => "decision",
            MemType::Rule => "rule",
            MemType::Trait => "trait",
            MemType::Observation => "observation",
            MemType::Event => "event",
            MemType::SystemStatus => "system_status",
            MemType::Unknown => "unknown",
        }
    }
}

/// The node. One record, one place, no side tables for the things that decide
/// membership.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    /// Stable, never reused, never renumbered across any migration. 64-bit from
    /// the first row (5.2: "the five structural decisions, not swappable").
    pub id: u64,

    /// The text. Never truncated, never overwritten, never discarded.
    pub content: String,

    /// D8. A REAL COLUMN. Not metadata in a blob, not derived at
    /// query time from the namespace. Indexed as its own tokenized field with
    /// independent weighting, so title-vs-body weight becomes a measurable
    /// tunable -- impossible today because there is no title.
    ///
    /// Mandatory. Migration derives it from namespace leaf + content header;
    /// nodes are not migrated titleless. For nodes carrying attachments the
    /// filename enters here, or an attached PDF is unfindable by its own name.
    pub title: String,

    /// Uniqueness lives HERE, not in an autoincrement key.
    pub content_hash: [u8; 32],

    /// The hierarchy -- the only deep, meaningful one the store has, and measured
    /// as the only one that is both deep and meaningful (`taxon_is_a`
    /// is WordNet; `community_id` is 85% singletons).
    pub namespace: String,

    /// Explicit ownership/project scope. None means legacy/unclassified, NOT public.
    /// This is record organization, not proof that a requester is authorized.
    #[serde(default)]
    pub organization: Option<crate::organization::Scope>,

    /// Explicit navigation, never inferred ownership or verified live state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_navigation: Option<crate::navigation::ProjectNavigation>,

    /// Additive structured writer contract; absent on legacy rows. Source
    /// identity is stamped by the authenticated adapter, not inferred from text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_record: Option<crate::memory_record::MemoryRecord>,

    pub class: Class,
    pub state: State,
    pub reach: Reach,
    /// WHY. A code, queryable, per node, ALWAYS POPULATED.
    pub reach_reason: ReachReason,

    /// A signal, not a gate. The live system's `memory_promote` pins 1.0 with
    /// nothing to lower it; that asymmetry is not reproduced here.
    pub importance: f32,
    /// Who wrote it. NOTE the actor-attribution rule: never attribute to
    /// `user:owner` unless quoting him verbatim.
    pub actor: String,

    // --- bitemporal (INHERITANCE 3.3: REUSE the semantics verbatim) ---
    pub created_at: i64,
    /// Source-reported observation time, distinct from storage time and fact validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_at: Option<f64>,
    /// Source-local wall-clock metadata with an explicit unknown timezone.
    /// Additive for old native rows: missing means no known local timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_local_time: Option<SourceLocalTime>,
    pub valid_from: i64,
    /// `None` == live. Invalidation stamps this; it NEVER deletes.
    pub valid_to: Option<i64>,
    pub invalidate_reason: Option<String>,

    /// Walkable both directions.
    pub superseded_by: Option<u64>,
    /// What this was made from, if anything.
    ///
    /// A VECTOR, not an `Option<u64>`, and that is a consolidation requirement
    /// rather than a tidiness one: a gist is abstracted across MANY episodes and
    /// a single-parent field cannot represent the thing the slow store is for.
    /// SPEC 3.4 always said `Vec<NodeId>`; the implementation had drifted to a
    /// scalar. Fixed here rather than later, because "migrate it when we need
    /// it" is what makes these fields never arrive.
    ///
    /// Deserialises from the old scalar form too (see `de_derived_from`), so no
    /// store written before this change becomes unreadable. Nothing is dropped.
    #[serde(default, deserialize_with = "de_derived_from")]
    pub derived_from: Vec<u64>,

    // --- COMPLEMENTARY LEARNING SYSTEMS: the fast/slow split ---
    /// Which store this row belongs to. From the WRITER, never inferred.
    #[serde(default)]
    pub mem_type: MemType,

    /// THE GIST THIS EPISODE WAS ABSTRACTED INTO, if any. The inverse of the
    /// gist's `derived_from`, so consolidation is walkable both directions like
    /// supersession -- which is the only reason a consolidation can be audited
    /// or undone.
    ///
    /// `Some(_)` NEVER implies the content went anywhere. The "reversibly-forgettable" is the whole contract and the architecture
    /// note is the constraint: the verbatim stays retrievable on demand, and a
    /// gist that replaced its source would be the confabulation failure this
    /// design exists to refuse.
    #[serde(default)]
    pub consolidated_into: Option<u64>,

    /// FSRS/DSR memory state -- `None` means NEVER RETRIEVED, which is a
    /// legitimate answer and not a weak one.
    ///
    /// The model lives in `srs.rs` and was built, tested and fitted before this
    /// field existed, so its state had nowhere to live and no retrieval outcome
    /// was ever persisted against a node. This is the field that joins them.
    ///
    /// Two strengths, not one: `memory.retrieval_strength(now)` falls with
    /// elapsed time and gates demotion; `memory.storage_strength()` never falls
    /// and gates recovery. Compare `importance` above, which is one float that a
    /// shell script mutates on a timer.
    #[serde(default)]
    pub memory: Option<crate::srs::Memory>,

    /// THE EXACT INVERSE OF A REACH CHANGE. Whatever `reach`/`reach_reason` this
    /// node had before it was demoted, so `reinstate()` restores the prior state
    /// rather than guessing a plausible one.
    ///
    /// A forgetting mechanism whose inverse is "set it back to whatever the
    /// class default is" silently overwrites operator decisions. This is one
    /// field and it removes the whole class of mistake.
    #[serde(default)]
    pub reach_prior: Option<(Reach, ReachReason)>,
    /// When `reach` last changed, so a demotion can be aged out or audited.
    #[serde(default)]
    pub reach_changed_at: Option<i64>,

    /// Pluggable vector column. `None` until the encoder assigns one -- and coverage of this field
    /// is the number this system exists to move (today: ~6%).
    ///
    /// TYPE CHANGED, from `Option<Vec<u8>>`. A bare byte string could
    /// not say what produced it, which is the exact defect that made the live
    /// store's two vector producers indistinguishable until somebody built a
    /// ledger to attribute them after the fact. `Representation` carries its
    /// `EraId` inseparably and has no constructor that takes bytes alone, so
    /// here that failure is not a discipline problem -- it is unrepresentable.
    /// The change was free: this field was assigned `None` in `Node::new` and
    /// nowhere else, so no row in any v2 store had a value to migrate.
    pub representation: Option<crate::encode::Representation>,
    /// Present iff this node carries attachments.
    pub descriptor: Option<String>,

    // --- V2 SPEC 3.8: what this content is ---
    /// Defaulted so rows written before this field deserialize unchanged.
    #[serde(default)]
    pub kind: Kind,
    /// Where the bytes came from, for a file/image node. Provenance, SPEC 3.4.
    #[serde(default)]
    pub source: Option<String>,
    /// Writer-provided conversation provenance, not inferred from stored text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<crate::turn_context::Position>,

    // --- V2 SPEC 3.2: chunk at write, RETURN THE PARENT ---
    //
    // Forced by the truncation finding (96.7% of tokens discarded at 128
    // wordpieces; the tail at p90=3,744 tokens is unreachable by any window
    // setting). But NOT the mechanism that was already measured null: the
    // earlier arm computed chunk vectors and collapsed them to one score per
    // document BEFORE ranking (max-over-chunks), and came back 145 vs 142,
    // d=17 against MDE 6, p=0.6291, at 98.0% slate churn.
    //
    // Here the chunk is the UNIT OF RETRIEVAL with its own row, its own id and
    // its own postings. It is ranked as itself. The parent is what is returned,
    // and dedup-to-parent happens AFTER ranking -- never before, because before
    // is exactly the step that produced the null.
    /// `Some(parent_id)` means this row IS a chunk. That is the whole difference
    /// between a chunk and a document; they are otherwise the same type.
    #[serde(default)]
    pub parent: Option<u64>,
    /// 0-based index of this chunk within its parent.
    #[serde(default)]
    pub chunk_ix: Option<u32>,
    /// Byte span `[start, end)` in the parent's content, so a retrieved chunk
    /// can be quoted exactly rather than approximately re-found.
    #[serde(default)]
    pub chunk_span: Option<(u32, u32)>,
    /// Populated or the node does not enter deliberation. In the live system
    /// this is NULL on 200 of 200 candidates and 0 is TopologyCore's MAXIMUM,
    /// which is why `mode=recurrent` scores 0/32 and has never actually been
    /// tested.
    pub topo_class: Option<u8>,
    /// Cycle topology primitives. See `topology.rs` for the lineage; all fields are
    /// `#[serde(default)]` so pre-topology rows deserialize unchanged — the tree's proven migration
    /// convention.
    #[serde(default)]
    pub stroke_closed: Option<u8>,
    #[serde(default)]
    pub dual_class: Option<String>,
    #[serde(default)]
    pub importance_complement: Option<f64>,
    #[serde(default)]
    pub trail_complement: Option<f64>,
    /// cycle-bridge encoding (Phi-motif): a linear node enclosed by cyclic nodes on
    /// both edge directions. Prune-immune conduit; detected by
    /// `topology::classify`.
    #[serde(default)]
    pub is_phi_motif: bool,
    /// TWINDEDUP: this unit is a TWIN of the cluster head `twin_of` (same content_hash AND same
    /// normalized source path). ADD-ONLY link: nothing is skipped, deleted or hidden. Absent on
    /// every pre-existing row and not serialized when None, so stored bytes of non-twin rows are
    /// byte-identical to the base binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twin_of: Option<u64>,
    /// W1-P1 PROJECT CORE BLOCK: present iff this node is the head (or a
    /// pending candidate head) of a core block. Additive and skipped when
    /// None, so the stored bytes of every pre-existing row are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<BlockMeta>,
    /// W1-P1: content is verbatim human wording (never paraphrased by a
    /// builder). Skipped when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verbatim: bool,
    /// W6-P1 PER-RECORD ACL. The owner space this record lives in; `None` =
    /// the single-tenant owner space (`acl::OWNER_SPACE`), i.e. every row
    /// written before W6. A space is a hard wall under `SUBSTRATE_ACL=1`.
    /// Additive and skipped when None: stored bytes of existing rows unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_space: Option<String>,
    /// W6-P1: who may read, inside `owner_space`. Empty = everyone in the
    /// space (the single-tenant default). Skipped when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_read: Vec<crate::acl::Principal>,
    /// W6-P1: who may write, inside `owner_space`. Empty = the space owner
    /// only (the single-tenant default). Skipped when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_write: Vec<crate::acl::Principal>,
}

/// W1-P1: what makes a node a core block. `limit_chars` is the hard budget of
/// the rendered block (overflow is an error, never silent truncation);
/// `read_only` blocks accept no proposals, only the deterministic builder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMeta {
    pub label: String,
    pub limit_chars: u32,
    #[serde(default)]
    pub read_only: bool,
    pub owner_scope: String,
}

impl Node {
    /// The only constructor. Note what it forces: a title, a class, and a reach
    /// reason. There is no way to write a node that cannot say why it is where
    /// it is -- that is the defect this system exists to fix, made structurally
    /// impossible rather than fixed again.
    pub fn new(
        id: u64,
        title: impl Into<String>,
        content: impl Into<String>,
        namespace: impl Into<String>,
        class: Class,
        actor: impl Into<String>,
        now: i64,
    ) -> Self {
        let content = content.into();
        let content_hash = *blake3::hash(content.as_bytes()).as_bytes();
        Node {
            id,
            title: title.into(),
            content,
            content_hash,
            namespace: namespace.into(),
            organization: None,
            project_navigation: None,
            memory_record: None,
            class,
            state: State::Live,
            reach: class.default_reach(),
            reach_reason: match class {
                Class::Memory | Class::Derived => ReachReason::ClassDefault,
                Class::Reference => ReachReason::ReferenceTier,
                Class::Telemetry => ReachReason::TelemetryTier,
                Class::Secret => ReachReason::SecretRefused,
            },
            importance: 0.5,
            actor: actor.into(),
            created_at: now,
            event_at: None,
            source_local_time: None,
            valid_from: now,
            valid_to: None,
            invalidate_reason: None,
            superseded_by: None,
            derived_from: Vec::new(),
            mem_type: MemType::Unknown,
            consolidated_into: None,
            memory: None,
            reach_prior: None,
            reach_changed_at: None,
            representation: None,
            descriptor: None,
            kind: Kind::Text,
            source: None,
            conversation: None,
            parent: None,
            chunk_ix: None,
            chunk_span: None,
            topo_class: None,
            stroke_closed: None,
            dual_class: None,
            importance_complement: None,
            trail_complement: None,
            is_phi_motif: false,
            twin_of: None,
            block: None,
            verbatim: false,
            owner_space: None,
            acl_read: Vec::new(),
            acl_write: Vec::new(),
        }
    }

    /// True iff this row is a chunk of another row.
    pub fn is_chunk(&self) -> bool {
        self.parent.is_some()
    }

    /// Importance as f64 for the complement encoding (the stored field is
    /// f32; complements are computed in f64 and stored f64).
    pub fn importance_f64(&self) -> Option<f64> {
        Some(self.importance as f64)
    }

    /// Trail density accessor. The V2 Node does not yet carry a trail field;
    /// 0.0 (frontier) is the conservative default until the sleep-cycle port
    /// lands and writes real densities — complements stay well-defined and
    /// the involution holds for every value.
    pub fn trail_density_or_zero(&self) -> f64 {
        0.0
    }

    /// What a retrieval should RETURN for this row. A chunk is ranked as itself
    /// and reported as its parent -- SPEC 3.2. Callers dedup on this value
    /// AFTER ranking.
    pub fn return_id(&self) -> u64 {
        self.parent.unwrap_or(self.id)
    }

    pub fn is_live(&self) -> bool {
        self.valid_to.is_none() && matches!(self.state, State::Live)
    }

    /// R3. The question the live store cannot answer for 969,943 of its nodes.
    /// Returns `None` when the node IS retrievable by default.
    pub fn why_not_retrievable(&self) -> Option<(Reach, ReachReason, &'static str)> {
        if self.is_live() && self.class.in_ambient_set() && self.reach == Reach::Ambient {
            return None;
        }
        let explain = match self.reach_reason {
            ReachReason::ClassDefault => "class default for this node's class",
            ReachReason::ReferenceTier => {
                "reference material: ask for it explicitly and it is there"
            }
            ReachReason::TelemetryTier => "telemetry: reachable on the diagnostic lane",
            ReachReason::SecretRefused => "secret: refused at the write path, never indexed",
            ReachReason::LowSignal => {
                "decayed below the signal floor -- reversible, content intact"
            }
            ReachReason::SupersededBy => "superseded by a newer node; walk superseded_by",
            ReachReason::OperatorWithheld => "withheld by operator decision",
            ReachReason::SourceBroken => "source corpus is structurally broken (truncated rows)",
            ReachReason::DuplicateOf => "duplicate of another node by content_hash",
            ReachReason::ConsolidatedInto => {
                "consolidated: its gist is in the slow store and the verbatim is \
                 here on demand -- walk consolidated_into, or reinstate()"
            }
        };
        Some((self.reach, self.reach_reason, explain))
    }

    // -----------------------------------------------------------------------
    // THE SHARED STATE. Consolidation, forgetting and retrieval practice all
    // write here, and the precedence between them is stated once, in code:
    //
    //   1. RETRIEVAL PRACTICE is the only thing that RAISES either strength,
    //      and it is the only writer of `memory`.
    //   2. FORGETTING reads accessibility and writes `reach` only. It never
    //      touches `memory`, `state`, `valid_to` or `content`.
    //   3. CONSOLIDATION writes `consolidated_into` on the episode and
    //      `derived_from` on the gist, and moves the episode's `reach` by the
    //      same one-field mechanism forgetting uses.
    //
    // Each writes a disjoint set of fields, so they cannot fight. That is the
    // property, not an aspiration.
    // -----------------------------------------------------------------------

    /// RETRIEVAL STRENGTH right now. `None` == never retrieved, which is NOT
    /// zero: an unretrieved node has no evidence either way and nothing here
    /// invents some.
    pub fn accessibility(&self, now: i64) -> Option<f64> {
        self.memory.as_ref().map(|m| m.retrieval_strength(now))
    }

    /// STORAGE STRENGTH. Never falls. `None` == never retrieved.
    pub fn storage_strength(&self) -> Option<f64> {
        self.memory.as_ref().map(|m| m.storage_strength())
    }

    /// RETRIEVAL PRACTICE / THE TESTING EFFECT. Being retrieved is itself the
    /// strengthening event.
    ///
    /// **THE CALLER MUST ONLY CALL THIS FOR A ROW THAT WAS ACTUALLY RANKED.**
    /// That is not a style note. On the live lane, `recall_fallback.sh` builds
    /// its stamp list from `"$BODY" "$GRAPH_BLOCK"` and updates
    /// `last_query_hit_at` over all of it -- so graph rows that were printed
    /// after `emit_state` and never entered fusion are receiving reinforcement
    /// for a retrieval that did not happen (I12). A strengthening signal
    /// computed from rows nobody ranked is worse than no signal, because it
    /// looks like evidence.
    ///
    /// `rank` is 1-based within the emitted slate; `None` means the node was
    /// needed and did not reach it.
    ///
    /// ENTRENCHMENT IS BOUNDED, AND BY THREE THINGS AT ONCE:
    ///   * FSRS's `s_success` multiplies by `(e^{w10 (1-R)} - 1)`, which goes to
    ///     zero as R goes to 1. An already-accessible node gains almost nothing
    ///     from being retrieved again. The saturation is in the model, not in a
    ///     clamp somebody has to remember.
    ///   * `Params::prior` returns exactly 1.0 for `None`, so never-retrieved
    ///     rows are neutral and never penalised. History can only raise a node,
    ///     so nothing can be pushed below a row that has simply never been seen.
    ///   * `prior_strength` ships PINNED AT 0.0 (identity), so this state is
    ///     accumulated and does not touch ranking until somebody unpins it
    ///     against a trustworthy instrument.
    pub fn record_retrieval(
        &mut self,
        rank: Option<usize>,
        emit_width: usize,
        now: i64,
        p: &crate::srs::Params,
    ) {
        let g = crate::srs::Grade::from_outcome(rank, emit_width);
        self.memory = Some(match self.memory {
            None => crate::srs::Memory::first(g, now, p),
            Some(m) => m.review(g, now, p),
        });
    }

    /// FORGETTING AS REDUCED ACCESSIBILITY, NOT DELETION (Bjork & Bjork).
    ///
    /// Returns `true` iff this call changed anything.
    ///
    /// WHAT IT WRITES: `reach`, `reach_reason`, `reach_prior`,
    /// `reach_changed_at`. Nothing else. In particular it does NOT write
    /// `state`, `valid_to`, `invalidate_reason`, `content` or `memory` -- and
    /// that list is the difference between this and the sweep that invalidated
    /// 305,856 nodes by stamping `valid_to`, which is a STATE change and is what
    /// made that event a data loss rather than a ranking change.
    ///
    /// FOUR REFUSALS, each one a thing that would make it lossy:
    ///   * a row with `memory == None` is NEVER demoted. No retrieval evidence
    ///     exists, and demoting on its absence is demoting on ignorance. This
    ///     single refusal means the mechanism cannot fire at all until the
    ///     retrieval-practice loop is wired -- which is the correct safety
    ///     ordering and is why it can ship enabled.
    ///   * a SLOW-store row is never demoted. Rules, decisions, semantics and
    ///     traits are the consolidated material; ageing them out is precisely
    ///     the confabulation-shaped failure this design refuses.
    ///   * a row that is not currently `Ambient` is left alone. Demotion is a
    ///     one-step move off the ambient lane, not a ladder.
    ///   * a CHUNK is never demoted independently of its parent. A chunk that
    ///     leaves while its parent stays makes the parent silently partial.
    pub fn demote_low_signal(&mut self, now: i64, floor: f64) -> bool {
        if self.parent.is_some() || self.reach != Reach::Ambient || !self.mem_type.is_fast() {
            return false;
        }
        // CYCLE TOPOLOGY PRUNE GUARD: the immune core (dual_class '00' — in-cycle AND stroke-
        // closed) and the Phi-motif conduits are never demoted. consolidator.py:805 core_protect +
        // cycle_bridge exemptions, ported ground-up per the census.
        if self.dual_class.as_deref() == Some("00") || self.is_phi_motif {
            return false;
        }
        let Some(a) = self.accessibility(now) else {
            return false;
        };
        if a >= floor {
            return false;
        }
        self.reach_prior = Some((self.reach, self.reach_reason));
        self.reach = Reach::OnDemand;
        self.reach_reason = ReachReason::LowSignal;
        self.reach_changed_at = Some(now);
        true
    }

    /// THE STATED INVERSE. Every accessibility drop has one and this is it.
    ///
    /// Restores the exact prior reach rather than the class default, so an
    /// operator decision that was in force before a demotion survives the
    /// round trip. Returns `true` iff it changed anything.
    ///
    /// Note there is nothing to restore on the content side, because nothing
    /// was ever done to it. That is the whole point of the mechanism.
    pub fn reinstate(&mut self, now: i64) -> bool {
        let Some((r, why)) = self.reach_prior.take() else {
            return false;
        };
        self.reach = r;
        self.reach_reason = why;
        self.reach_changed_at = Some(now);
        true
    }

    /// True iff this row's reach was changed by forgetting or consolidation and
    /// can be put back exactly as it was.
    pub fn is_reversibly_demoted(&self) -> bool {
        self.reach_prior.is_some()
    }

    /// CONSOLIDATION, EPISODE SIDE. What the slow store does to the episode it
    /// abstracted from -- and it is not deletion.
    ///
    /// Uses the same one-field reach mechanism as forgetting, so it has the same
    /// inverse (`reinstate`) and the same guarantee: `state`, `valid_to` and
    /// `content` are untouched, and the verbatim stays addressable by explicit
    /// request forever.
    ///
    /// REFUSES on a slow-store row: consolidating a rule into a gist would be
    /// abstracting an abstraction, which is where a memory system starts
    /// inventing things.
    pub fn consolidate_into(&mut self, gist_id: u64, now: i64) -> bool {
        if self.mem_type.is_slow() || self.consolidated_into.is_some() {
            return false;
        }
        self.consolidated_into = Some(gist_id);
        if self.reach == Reach::Ambient {
            self.reach_prior = Some((self.reach, self.reach_reason));
            self.reach = Reach::OnDemand;
            self.reach_reason = ReachReason::ConsolidatedInto;
            self.reach_changed_at = Some(now);
        }
        true
    }
}

// ---------------------------------------------------------------------------
// W3-P1 DERIVED ADDRESSING: `uri`, `tier`, `src_rev`.
//
// These are DERIVED DATA, deliberately NOT fields of `Node`: adding them to
// the struct would change the serialized bytes of every row the next time it
// is written, and the W3-P1 gate is that the `nodes` table is byte-identical
// before and after the backfill. They live in the `paths_*` side tables
// (paths.rs) and are computed here from the row alone.
// ---------------------------------------------------------------------------

/// Tier numbering: L0 abstract, L1 overview, L2 detail (the node itself).
pub const TIER_ABSTRACT: u8 = 0;
pub const TIER_OVERVIEW: u8 = 1;
pub const TIER_DETAIL: u8 = 2;

/// The derived addressing of one node. `tier` is `None` for a stored node (it
/// IS the L2 detail); directory summaries carry 0/1 in the paths tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDerived {
    pub uri: String,
    pub tier: Option<u8>,
    /// hex blake3 over the fields a summary of this node depends on.
    pub src_rev: String,
}

impl Node {
    /// SOURCE REVISION of a leaf: what a parent summary depends on. Content
    /// (via `content_hash`, recomputed here so a stale caller hash cannot
    /// lie), title, namespace, state and reach. Anything that would change
    /// what a directory overview says about this node moves this value.
    pub fn leaf_src_rev(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"mx-leaf-v1\0");
        h.update(&self.id.to_be_bytes());
        h.update(blake3::hash(self.content.as_bytes()).as_bytes());
        for s in [self.title.as_str(), self.namespace.as_str()] {
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        let state = match &self.state {
            State::Live => "live".to_string(),
            State::Superseded { by_id } => format!("superseded:{by_id}"),
            State::Retired { reason } => format!("retired:{reason}"),
        };
        h.update(state.as_bytes());
        h.update(&[self.valid_to.is_some() as u8]);
        h.update(format!("{:?}/{:?}/{:?}", self.class, self.reach, self.reach_reason).as_bytes());
        h.update(&self.importance.to_bits().to_le_bytes());
        if let Some(p) = &self.conversation {
            h.update(b"conversation-v1\0");
            h.update(&serde_json::to_vec(p).expect("conversation serialization"));
        }
        *h.finalize().as_bytes()
    }

    /// The node's derived addressing with a freshly MINTED uri. The served uri
    /// is the sticky one in `paths_leaf` (see paths.rs); this is what a node
    /// that has never been backfilled is addressed as.
    pub fn derived(&self) -> NodeDerived {
        NodeDerived {
            uri: crate::paths::mint_uri(self),
            tier: None,
            src_rev: crate::paths::hex(&self.leaf_src_rev()),
        }
    }
}

/// Accepts BOTH the current `Vec<u64>` form and the scalar `Option<u64>` form
/// that `derived_from` had before.
///
/// Without this, widening the field would make every previously written store
/// unreadable -- and "delete nothing" has to include "do not strand the rows you
/// already wrote". `null` and a bare integer both round-trip to the vector form.
fn de_derived_from<'de, D>(d: D) -> std::result::Result<Vec<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Many(Vec<u64>),
        One(u64),
        None_,
    }
    Ok(match Either::deserialize(d)? {
        Either::Many(v) => v,
        Either::One(x) => vec![x],
        Either::None_ => Vec::new(),
    })
}

/// Optional importance shared by native HTTP and MCP writes.
pub(crate) fn parse_save_importance(
    value: Option<&serde_json::Value>,
) -> Result<f32, &'static str> {
    match value {
        None => Ok(0.5),
        Some(value) => match value.as_f64() {
            Some(value) if value.is_finite() && (0.0..=1.0).contains(&value) => Ok(value as f32),
            _ => Err("importance must be a finite number within [0.0, 1.0]"),
        },
    }
}

/// Shared source-event validation for direct saves and batch import. Storage
/// time remains separate; a source timestamp does not backdate validity.
pub(crate) fn parse_event_at(
    value: Option<&serde_json::Value>,
    now: i64,
) -> Result<Option<f64>, &'static str> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_f64() {
            Some(t) if t.is_finite() && t >= 0.0 && t <= now as f64 + 300.0 => Ok(Some(t)),
            _ => Err("event_at must be a finite Unix timestamp, nonnegative and not more than 300 seconds in the future"),
        },
    }
}
