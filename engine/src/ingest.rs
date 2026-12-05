//! INGEST -- class at write + chunk at write.
//!
//! The shipped half of the migration. `infra/substrate-v2/export-ambient.sh`
//! pulls the partition out of the live master read-only as JSONL; everything
//! that decides what a row IS happens here, in Rust, in the write path.
//!
//! THE CLASS RULE IS NOT THIS MODULE'S OPINION. A prefix listed `ondemand` becomes
//! `Class::Reference` (reach `on-demand`); everything else becomes `Class::Memory` (reach
//! `ambient`). The table fails open toward his material.
//!
//! WHY A TABLE AND NOT A CLASSIFIER, in the conf file's own words: this deployment already has one dead
//! inference layer -- `dual_class` is NULL on 100% of the newest 5,000 nodes because nothing
//! maintains it. A prefix rule cannot go stale without somebody editing the file.
//!
//! ---------------------------------------------------------------------------
//! NAMED GAP, AND IT IS NOT FILLED HERE: `Class::Derived`.
//!
//! The design (and `node.rs`'s own comment) says derived material -- sweeps,
//! summaries, dossiers, captions -- must be MARKED, because a grader must never
//! score the system on its own output. Node 3372477: "the sweeps are now
//! outranking the dossiers they measure."
//!
//! `classes.conf` does not carry that distinction -- it is a two-value table,
//! ambient/ondemand, and derived-ness is orthogonal to both. Inferring it from
//! namespace here would be exactly the inference layer the conf file forbids,
//! and guessing it wrong is worse than not having it: a mis-marked node is
//! either silently excluded from an instrument or silently admitted to one.
//!
//! So `DERIVED_PREFIXES` below is EMPTY ON PURPOSE and the mechanism is built
//! and wired. The design says this classification is "consumed not re-derived"
//! from the curation lane; that lane has not delivered it. Until it does, every
//! ingested row is `memory` or `reference`, the count of `derived` is 0, and
//! any instrument built over this store must not treat absence of the mark as
//! evidence a row is not derived.
//! ---------------------------------------------------------------------------

use crate::chunk::ChunkGeometry;
use crate::node::{Class, Node};
use crate::store::{Result, Store};

/// Namespace prefixes whose rows are `Class::Derived`.
///
/// EMPTY BY DECISION, NOT BY OVERSIGHT -- see the module header. Fill this from
/// the curation lane's classification, never by inference from the namespace.
pub const DERIVED_PREFIXES: &[&str] = &[];

/// The ambient/on-demand table, parsed from `classes.conf`.
pub struct ClassTable {
    /// `(prefix, is_ondemand)`, longest first so the first match wins.
    rules: Vec<(String, bool)>,
}

impl ClassTable {
    /// Parse the conf. Tab-separated `prefix<TAB>class`, `#` comments, blanks
    /// ignored. An unrecognised class value is an ERROR rather than a silent
    /// default: a typo that quietly makes a reference corpus ambient is I7's
    /// 54-61% repricing catastrophe arriving as a spelling mistake.
    pub fn parse(src: &str) -> std::result::Result<Self, String> {
        let mut rules = Vec::new();
        for (lineno, line) in src.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let (Some(prefix), Some(class)) = (parts.next(), parts.next()) else {
                continue;
            };
            let prefix = prefix.trim();
            if prefix.is_empty() {
                continue;
            }
            let is_ondemand = match class.trim() {
                "ondemand" => true,
                "ambient" => false,
                other => {
                    return Err(format!(
                        "classes.conf:{}: unknown class {other:?} for prefix {prefix:?}. \
                         Known: ambient, ondemand. REFUSING rather than defaulting.",
                        lineno + 1
                    ))
                }
            };
            rules.push((prefix.to_string(), is_ondemand));
        }
        // LONGEST PREFIX WINS -- the conf file says so explicitly, and it is
        // the whole reason it is a table and not a flat list.
        rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(ClassTable { rules })
    }

    /// THE CLASS DECISION, MADE AT WRITE. Returns the class and the reason it
    /// was chosen, so an ingest can report its own split rather than assert it.
    /// `matched()` is the bulk-guard's half of the answer: whether ANY row in
    /// the table claimed this namespace. The default (ambient/memory) is only
    /// legitimate for LIVED EXPERIENCE volume; the ingest loop refuses it at
    /// bulk volume instead of silently defaulting 300k rows.
    pub fn matched(&self, namespace: &str) -> bool {
        self.rules
            .iter()
            .any(|(prefix, _)| namespace.starts_with(prefix.as_str()))
    }

    pub fn class_for(&self, namespace: &str) -> (Class, &'static str) {
        for p in DERIVED_PREFIXES {
            if namespace.starts_with(p) {
                return (Class::Derived, "derived-prefix");
            }
        }
        for (prefix, is_ondemand) in &self.rules {
            if namespace.starts_with(prefix.as_str()) {
                return if *is_ondemand {
                    (Class::Reference, "classes.conf: ondemand prefix")
                } else {
                    (Class::Memory, "classes.conf: ambient prefix")
                };
            }
        }
        // THE DEFAULT, AND ITS DIRECTION IS THE POINT. A namespace with no row in the table is
        // ambient.
        (Class::Memory, "default: ambient (no matching prefix)")
    }
}

/// One exported row. Field names match `export-ambient.sh`'s `json_object`.
///
/// Hand-parsed rather than via `#[derive(Deserialize)]` on a struct with
/// defaults, so a field that goes missing upstream is a LOUD failure at the
/// boundary rather than a zero that propagates into a count.
#[derive(Debug)]
pub struct Row {
    /// Source-reported event time, never substituted for storage/validity time.
    pub event_at: Option<f64>,
    /// Explicit timezone-unknown source-local time; never derived from content.
    pub source_local_time: Option<crate::node::SourceLocalTime>,
    pub id: u64,
    pub namespace: String,
    pub content: String,
    pub importance: f32,
    pub actor: String,
    pub source: String,
    /// THE WRITER'S OWN FAST/SLOW LABEL, and it was being dropped.
    ///
    /// The master has carried a `type` column all along -- 78.62% `episodic`,
    /// 12.45% `semantic`, plus decision/rule/trait/observation/event over the
    /// 23,629-row ambient partition. `Row` did not read it, so every migrated
    /// node arrived with no store membership and the complementary-learning
    /// split had no input. Same failure shape as `chunk_nodes` having no caller
    /// before M2b.
    ///
    /// OPTIONAL AT THE BOUNDARY, unlike every field above, and deliberately:
    /// the other fields are LOUD on absence because a missing `content` or
    /// `actor` is a broken export. A missing `type` is a row the writer never
    /// classified, which is a real and expected state -- it becomes
    /// `MemType::Unknown`, shows up in the census under `unknown`, and is
    /// touched by neither consolidation nor forgetting.
    pub mem_type: crate::node::MemType,
    pub organization: Option<crate::organization::Scope>,
    pub memory_record: Option<crate::memory_record::MemoryRecord>,
    pub conversation: Option<crate::turn_context::Position>,
}

impl Row {
    /// Parse without a write clock. Storage paths must use `from_json_at` to
    /// enforce the same future-time boundary as direct saves.
    pub fn from_json(v: &serde_json::Value) -> std::result::Result<Row, String> {
        Self::from_json_at(v, i64::MAX)
    }

    pub fn from_json_at(v: &serde_json::Value, now: i64) -> std::result::Result<Row, String> {
        let get = |k: &str| v.get(k).ok_or_else(|| format!("row missing field {k:?}"));
        // Old exports retain their historical optional type behavior. New
        // structured rows share the same strict alias/metadata contract as save.
        let mem_type = if v.get("memory_record").is_some() || v.get("mem_type").is_some() {
            crate::node::MemType::from_save_request(v).map_err(str::to_owned)?
        } else {
            crate::node::MemType::parse(v.get("type").and_then(|t| t.as_str()).unwrap_or(""))
        };
        let content = get("content")?.as_str().unwrap_or("").to_owned();
        let memory_record = crate::memory_record::parse(v.get("memory_record"), mem_type, &content)
            .map_err(str::to_owned)?;
        Ok(Row {
            event_at: crate::node::parse_event_at(v.get("event_at"), now).map_err(str::to_owned)?,
            source_local_time: crate::node::parse_source_local_time(v.get("source_local_time"))
                .map_err(str::to_owned)?,
            conversation: crate::turn_context::parse(v.get("conversation"))?,
            organization: match v.get("organization") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => Some(
                    serde_json::from_value(value.clone())
                        .map_err(|e| format!("invalid organization: {e}"))?,
                ),
            },
            id: get("id")?.as_u64().ok_or("id is not an integer")?,
            namespace: get("namespace")?.as_str().unwrap_or("").to_string(),
            content,
            importance: get("importance")?.as_f64().unwrap_or(0.5) as f32,
            actor: get("actor")?.as_str().unwrap_or("").to_string(),
            source: get("source")?.as_str().unwrap_or("").to_string(),
            mem_type,
            memory_record,
        })
    }
}

/// D8. Nodes are not migrated titleless, and the master has no title column, so
/// one is DERIVED -- namespace leaf, plus the first line of content when it
/// reads like a header.
///
/// This is a migration heuristic and is labelled one.
pub fn derive_title(namespace: &str, content: &str) -> String {
    let leaf = namespace
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or(namespace);
    let head = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    // A first line is a header only if it is short enough to be one. 120 chars
    // is a plain cutoff, not a tuned one.
    let head: String = if head.len() <= 120 {
        head.to_string()
    } else {
        head.chars().take(117).collect::<String>() + "..."
    };
    if head.is_empty() {
        leaf.to_string()
    } else {
        format!("{leaf}: {head}")
    }
}

/// What an ingest did. Every number here is COUNTED during the run, never
/// derived from the input length -- an ingest that reports its own input size
/// as its output size cannot detect that it dropped rows.
#[derive(Debug, Default)]
pub struct IngestReport {
    pub lines_read: u64,
    pub parse_errors: u64,
    pub empty_content_skipped: u64,
    pub documents_written: u64,
    pub chunks_written: u64,
    pub documents_chunked: u64,
    pub refused: u64,
    /// BULK-GUARD. Rows whose namespace matched NO classes.conf prefix, counted per-namespace.
    /// Unknown namespaces are fine at lived-experience volume (a note is one node); they are
    /// refused as bulk volume (a library is 300k). The loader adds the one-line prefix row and re-
    /// runs; this set names exactly which rows are missing.
    pub unclassified_bulk_refused: u64,
    pub unclassified_namespaces: std::collections::BTreeSet<String>,
    pub by_class: std::collections::BTreeMap<String, u64>,
    /// Fast/slow membership as carried from the writer, counted per ingest.
    /// A run where `unknown` is the largest bucket means the export lost the
    /// `type` column, and that has to be visible in the receipt rather than
    /// discovered later as an inexplicably empty slow store.
    pub by_mem_type: std::collections::BTreeMap<String, u64>,
    /// TWINDEDUP: documents written with a `twin_of` link (0 with the flag off).
    pub twins_linked: u64,
}

impl IngestReport {
    /// The storage multiplier, measured on THIS ingest. The earlier arm
    /// measured 3.16x over its own corpus at a 16-chunk cap; V2 removes the cap,
    /// so this number is expected to differ and is reported rather than assumed.
    pub fn row_multiplier(&self) -> f64 {
        if self.documents_written == 0 {
            return 0.0;
        }
        (self.documents_written + self.chunks_written) as f64 / self.documents_written as f64
    }
}

/// Ingest JSONL into the store. Chunks at write, classes at write, commits in
/// batches of `batch`.
///
/// IDS ARE REMINTED. The master's ids are not carried across: LMDB keys on our
/// own counter and a chunk needs an id from the same space as its parent, so
/// reusing master ids would either collide with chunk ids or force a second id
/// space. The master id is preserved in `source` so provenance survives.
pub fn ingest_jsonl(
    store: &mut Store,
    table: &ClassTable,
    jsonl: &str,
    g: ChunkGeometry,
    now: i64,
    batch: usize,
    mut progress: impl FnMut(&IngestReport),
) -> Result<IngestReport> {
    let mut rep = IngestReport::default();
    let mut since_commit = 0usize;
    // TWINDEDUP (flag SUBSTRATE_TWIN_LINK, default off): seed the twin index
    // from live parents ONCE; flag off = no scan, no state, path unchanged.
    let mut twins: Option<crate::twin::TwinIndex> = if crate::twin::link_enabled() {
        Some(crate::twin::TwinIndex::seed_from_store(store))
    } else {
        None
    };

    // BULK-GUARD, PASS 1 — see `bulk_guard` (shared verbatim with the live
    // POST /ingest route, delta-write, so the two write paths cannot drift).
    {
        let (refused_rows, refused_ns) = bulk_guard(table, jsonl);
        rep.unclassified_bulk_refused += refused_rows;
        rep.unclassified_namespaces = refused_ns;
    }

    for line in jsonl.lines() {
        if line.trim().is_empty() {
            continue;
        }
        rep.lines_read += 1;
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                rep.parse_errors += 1;
                continue;
            }
        };
        let row = match Row::from_json_at(&v, now) {
            Ok(r) => r,
            Err(e) => {
                if e.contains("credential") || e.contains("refused") {
                    rep.refused += 1;
                } else {
                    rep.parse_errors += 1;
                }
                continue;
            }
        };
        if row.content.trim().is_empty() {
            rep.empty_content_skipped += 1;
            continue;
        }

        let (class, _why) = table.class_for(&row.namespace);
        // BULK-GUARD, PASS 2: the refused namespaces never reach the write
        // path. Everything else proceeds exactly as before.
        if rep.unclassified_namespaces.contains(row.namespace.as_str()) {
            rep.refused += 1;
            continue;
        }
        let id = store.alloc_ids(1);
        *rep.by_mem_type
            .entry(row.mem_type.as_str().to_string())
            .or_insert(0) += 1;
        // Title, class, actor, provenance, importance, organization, mem_type:
        // all decided by `node_for_row`, the ONE function the live /ingest
        // route also calls (delta-write). Byte-identical to the inline code it
        // replaced (test: node_for_row_matches_the_historic_inline_build).
        let mut n = node_for_row(&row, table, id, now);
        let _ = class;

        // TWINDEDUP: stamp the add-only link BEFORE the write; register the
        // unit as a head only AFTER the write succeeds.
        let twin_key = if twins.is_some() {
            n.source.as_deref().and_then(crate::twin::source_path_key)
        } else {
            None
        };
        let mut linked = false;
        if let (Some(t), Some(k)) = (twins.as_ref(), twin_key.as_deref()) {
            if let Some(head) = t.head_of(&n.content_hash, k) {
                n.twin_of = Some(head);
                linked = true;
            }
        }
        match store.put_document(&n, g, now) {
            Ok(receipt) => {
                rep.documents_written += 1;
                if let Some(t) = twins.as_mut() {
                    t.observe(n.id, n.content_hash, twin_key.as_deref());
                }
                if linked {
                    rep.twins_linked += 1;
                }
                if !receipt.chunk_ids.is_empty() {
                    rep.documents_chunked += 1;
                    rep.chunks_written += receipt.chunk_ids.len() as u64;
                }
                *rep.by_class
                    .entry(format!("{class:?}").to_lowercase())
                    .or_insert(0) += 1;
            }
            Err(_) => rep.refused += 1,
        }

        since_commit += 1;
        if since_commit >= batch {
            store.commit()?;
            since_commit = 0;
            progress(&rep);
        }
    }
    store.commit()?;
    Ok(rep)
}

/// THE ACTOR-ATTRIBUTION RULE, enforced at the boundary.
///
/// `actor` is NEVER `user:owner` unless the content is his verbatim turn. The
/// master's `actor` column is populated by many writers and is not trustworthy
/// as a verbatim claim, so a migrated row is attributed to the MIGRATION, with
/// the master's own value preserved alongside it rather than promoted.
///
/// The retired factgold set's entire value was its provenance. A
/// migration that launders every writer into `user:owner` destroys exactly that.
fn actor_of(row: &Row) -> String {
    if row.actor.trim().is_empty() {
        "migration:v2-ingest".to_string()
    } else {
        format!("migration:v2-ingest (master actor: {})", row.actor.trim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "# comment\n\
                        ingest/papers/\tondemand\n\
                        system/conversations/\tondemand\n\
                        \n\
                        wiki/uos/phi_mini/llama.cpp\tondemand\n";

    #[test]
    fn ondemand_prefixes_become_reference_and_everything_else_is_ambient() {
        let t = ClassTable::parse(CONF).expect("parse");
        assert_eq!(t.class_for("ingest/papers/arxiv/1234").0, Class::Reference);
        assert_eq!(
            t.class_for("system/conversations/2026-09").0,
            Class::Reference
        );
        // The default direction is the load-bearing part.
        assert_eq!(t.class_for("personal/owner").0, Class::Memory);
        assert_eq!(t.class_for("meta/escalations/x").0, Class::Memory);
        assert_eq!(t.class_for("a-namespace-nobody-listed").0, Class::Memory);
    }

    #[test]
    fn class_decides_reach_at_write_not_at_query() {
        let t = ClassTable::parse(CONF).expect("parse");
        let (c, _) = t.class_for("ingest/papers/x");
        let n = Node::new(1, "t", "body", "ingest/papers/x", c, "migration:test", 0);
        assert_eq!(n.reach, crate::node::Reach::OnDemand);
        assert!(
            n.why_not_retrievable().is_some(),
            "it can say why it is not ambient"
        );
        let (c2, _) = t.class_for("personal/owner");
        let n2 = Node::new(2, "t", "body", "personal/owner", c2, "migration:test", 0);
        assert_eq!(n2.reach, crate::node::Reach::Ambient);
        assert!(n2.why_not_retrievable().is_none());
    }

    #[test]
    fn longest_prefix_wins() {
        let t =
            ClassTable::parse("wiki/\tondemand\nwiki/personal_notes/\tambient\n").expect("parse");
        assert_eq!(t.class_for("wiki/companion/x").0, Class::Reference);
        assert_eq!(t.class_for("wiki/personal_notes/x").0, Class::Memory);
    }

    #[test]
    fn an_unknown_class_value_is_refused_not_defaulted() {
        assert!(ClassTable::parse("some/ns/\tondemadn\n").is_err());
    }

    #[test]
    fn derived_prefixes_are_empty_on_purpose() {
        // This test exists so that filling DERIVED_PREFIXES is a deliberate act
        // that has to come here and say so, rather than a quiet edit.
        assert!(
            DERIVED_PREFIXES.is_empty(),
            "derived classification is owned by the curation lane (SPEC 6 M2c). \
             If it has delivered, update this test and say where the list came from."
        );
    }

    #[test]
    fn a_title_is_always_derived_because_nodes_are_not_migrated_titleless() {
        assert_eq!(
            derive_title("meta/results", "the gate held\nand then"),
            "results: the gate held"
        );
        assert_eq!(derive_title("meta/results/", ""), "results");
        let long = "x".repeat(500);
        assert!(derive_title("ns/leaf", &long).len() < 140);
        assert!(!derive_title("ns/leaf", &long).trim().is_empty());
    }

    #[test]
    fn actor_is_never_laundered_into_user_owner() {
        let r = Row {
            event_at: None,
            source_local_time: None,
            conversation: None,
            id: 1,
            namespace: "personal/owner".into(),
            content: "x".into(),
            importance: 0.5,
            actor: "user:owner".into(),
            source: String::new(),
            mem_type: crate::node::MemType::Unknown,
            memory_record: None,
            organization: None,
        };
        let a = actor_of(&r);
        assert!(
            a.starts_with("migration:"),
            "the migration is the actor, not the user"
        );
        assert!(
            a.contains("user:owner"),
            "and the master's claim is preserved, not discarded"
        );
    }

    #[test]
    fn a_row_missing_a_field_is_a_loud_error() {
        let v: serde_json::Value = serde_json::from_str(r#"{"id":1,"namespace":"a"}"#).unwrap();
        assert!(Row::from_json(&v).is_err());
    }
}

// ---------------------------------------------------------------------------
// delta-write: the pieces of `ingest_jsonl` that the LIVE write path (wire.rs POST /ingest) must share
// verbatim, so the offline CLI ingest and the serving engine cannot decide a row differently.
// ---------------------------------------------------------------------------

/// BULK-GUARD. Count rows per namespace that NO classes.conf row claims. The default class
/// (ambient/memory) exists for lived experience; a bulk loader that dumps 300k rows into an
/// unlisted namespace is V1's disease again and is refused before a single row is written.
/// Threshold: 50 rows of one namespace in one batch. Refuses the WHOLE namespace (a half-loaded
/// library is worse than an absent one). Returns (rows refused, namespaces refused).
pub const BULK_GUARD_THRESHOLD: u64 = 50;

pub fn bulk_guard(table: &ClassTable, jsonl: &str) -> (u64, std::collections::BTreeSet<String>) {
    let mut unclassified: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for line in jsonl.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(ns) = v.get("namespace").and_then(|n| n.as_str()) else {
            continue;
        };
        if !table.matched(ns) {
            *unclassified.entry(ns.to_string()).or_insert(0) += 1;
        }
    }
    let mut refused_rows = 0u64;
    let mut refused_ns = std::collections::BTreeSet::new();
    for (ns, n) in unclassified {
        if n >= BULK_GUARD_THRESHOLD {
            refused_rows += n;
            refused_ns.insert(ns);
        }
    }
    (refused_rows, refused_ns)
}

/// Build the parent node for one row: title (D8), class (classes.conf, decided
/// at write), actor (never laundered into user:owner), importance,
/// organization, mem_type (carried, not inferred) and provenance
/// `master:<id> (<source>)`. This is exactly the inline code ingest_jsonl ran
/// before delta-write (test: node_for_row_matches_the_historic_inline_build).
pub fn node_for_row(row: &Row, table: &ClassTable, id: u64, now: i64) -> Node {
    let (class, _why) = table.class_for(&row.namespace);
    let title = derive_title(&row.namespace, &row.content);
    let actor = actor_of(row);
    let mut n = Node::new(
        id,
        title,
        row.content.clone(),
        &row.namespace,
        class,
        actor,
        now,
    );
    n.importance = row.importance;
    n.organization = row.organization.clone();
    n.conversation = row.conversation.clone();
    n.memory_record = row.memory_record.clone();
    n.event_at = row.event_at;
    n.source_local_time = row.source_local_time.clone();
    // FAST/SLOW MEMBERSHIP, CARRIED NOT INFERRED. Set before `put_document`,
    // so the chunks built from this parent inherit it.
    n.mem_type = row.mem_type;
    // PROVENANCE: where this row came from, including the id it had in
    // the store it came from.
    n.source = Some(format!(
        "master:{}{}",
        row.id,
        if row.source.is_empty() {
            String::new()
        } else {
            format!(" ({})", row.source)
        }
    ));
    n
}

/// Why one row of a live batch was not written (per-row, reported back).
#[derive(Debug, Clone, PartialEq)]
pub enum RowSkip {
    /// The namespace is not one the v2 selection policy admits (telemetry,
    /// keyboard, bus acks...). Not an error, not retryable: by policy it does
    /// not belong in V2 (or V1).
    ExcludedBySelectPolicy(String),
    ParseError(String),
    EmptyContent,
    BulkGuard(String),
    Refused(String),
}

/// One row of a live batch after validation, ready to encode + write.
pub struct PreparedRow {
    pub line_no: usize,
    pub source_id: u64,
    pub node: Node,
    pub doc_text: String,
}

/// delta-write LIVE PREPARE: validate a JSONL batch and decide every row EXACTLY
/// as `ingest_jsonl` would (same parse, same empty-content skip, same
/// bulk-guard, same `node_for_row`), but WITHOUT ids and WITHOUT the store:
/// this runs outside the store lock, so validation and encoding never block
/// /query. Ids are minted later, under the lock, by `commit_prepared`.
///
/// Geometry note: the live path stores whole documents (no chunking) for the
/// same reason the nightly v2fresh ingest runs `--no-chunk`: the served canon
/// is an unchunked store (0 chunk rows, measured by the v2fresh receipts), and
/// a chunked write would change scoring units under a served index.
pub fn prepare_live(
    table: &ClassTable,
    select: Option<&SelectPolicy>,
    jsonl: &str,
    recipe: &'static str,
    now: i64,
) -> (Vec<PreparedRow>, Vec<(usize, Option<u64>, RowSkip)>) {
    let (_, refused_ns) = bulk_guard(table, jsonl);
    let mut ok = Vec::new();
    let mut skipped = Vec::new();
    for (ln, line) in jsonl.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                skipped.push((ln, None, RowSkip::ParseError(e.to_string())));
                continue;
            }
        };
        let row = match Row::from_json_at(&v, now) {
            Ok(r) => r,
            Err(e) => {
                let sid = v.get("id").and_then(|x| x.as_u64());
                if e.contains("credential") || e.contains("refused") {
                    skipped.push((ln, sid, RowSkip::Refused(e)));
                } else {
                    skipped.push((ln, sid, RowSkip::ParseError(e)));
                }
                continue;
            }
        };
        if let Some(sp) = select {
            if !sp.keep(&row.namespace) {
                skipped.push((
                    ln,
                    Some(row.id),
                    RowSkip::ExcludedBySelectPolicy(row.namespace.clone()),
                ));
                continue;
            }
        }
        if row.content.trim().is_empty() {
            skipped.push((ln, Some(row.id), RowSkip::EmptyContent));
            continue;
        }
        if refused_ns.contains(row.namespace.as_str()) {
            skipped.push((ln, Some(row.id), RowSkip::BulkGuard(row.namespace.clone())));
            continue;
        }
        // id 0 is a placeholder: the real id is minted under the store lock.
        let node = node_for_row(&row, table, 0, now);
        if node.class == crate::node::Class::Secret {
            skipped.push((ln, Some(row.id), RowSkip::Refused("class=secret".into())));
            continue;
        }
        if node.title.trim().is_empty() {
            skipped.push((ln, Some(row.id), RowSkip::Refused("title required".into())));
            continue;
        }
        let doc_text = crate::encode::doc_text_for_new_node(&node, recipe);
        ok.push(PreparedRow {
            line_no: ln,
            source_id: row.id,
            node,
            doc_text,
        });
    }
    (ok, skipped)
}

/// delta-write LIVE COMMIT: mint ids, stage every prepared node (with its
/// representation already attached) and seal them in ONE delta commit. Caller
/// holds the store lock. All-or-nothing: on any error the staged pages are an
/// unacked tail (truncated on the next open) and NOTHING is visible, and the
/// in-memory directory is restored by reopening (see wire.rs).
/// Returns the written nodes (ids assigned) in id order.
pub fn commit_prepared(
    store: &mut Store,
    rows: Vec<PreparedRow>,
    max_delta: usize,
) -> Result<Vec<(usize, u64, Node)>> {
    let mut out = Vec::with_capacity(rows.len());
    let g = ChunkGeometry {
        min_tokens_to_chunk: usize::MAX,
        ..ChunkGeometry::default()
    };
    for r in rows {
        let id = store.alloc_ids(1);
        let mut n = r.node;
        n.id = id;
        let now = n.created_at;
        store.put_document(&n, g, now)?;
        out.push((r.line_no, r.source_id, n));
    }
    store.commit_delta(max_delta)?;
    // put_document re-stamps content_hash/complements on the STORED copy;
    // return what is on disk so the served index mirrors it exactly.
    let mut stored = Vec::with_capacity(out.len());
    for (ln, sid, n) in out {
        let on_disk = store.get_node(n.id)?.ok_or_else(|| {
            crate::store::StoreError::Backend(format!("node {} vanished after commit", n.id))
        })?;
        stored.push((ln, sid, on_disk));
    }
    Ok(stored)
}

// ---------------------------------------------------------------------------
// delta-write tests: the live path decides every row exactly like ingest_jsonl.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod v2write1_ingest_tests {
    use super::*;

    const CONF: &str = "ingest/papers/\tondemand\nproject/\tambient\nmeta/results\tambient\n";

    fn rows() -> String {
        let mut s = String::new();
        s.push_str(r#"{"id":11,"namespace":"project/x","content":"First line header\nbody","importance":0.7,"actor":"agent:agent1","source":"session","type":"episodic"}"#);
        s.push('\n');
        s.push_str(r#"{"id":12,"namespace":"ingest/papers/y","content":"a paper card","importance":0.4,"actor":"","source":"","type":"semantic"}"#);
        s.push('\n');
        s.push_str(r#"{"id":13,"namespace":"project/x","content":"   ","importance":0.5,"actor":"a","source":"s"}"#);
        s.push('\n');
        s.push_str("not json\n");
        s.push_str(r#"{"id":14,"namespace":"project/x"}"#);
        s.push('\n');
        s
    }

    /// The historic inline build, copied from ingest_jsonl as it was at
    /// b91c22b, used as the oracle for node_for_row.
    fn historic(row: &Row, table: &ClassTable, id: u64, now: i64) -> Node {
        let (class, _why) = table.class_for(&row.namespace);
        let title = derive_title(&row.namespace, &row.content);
        let actor = actor_of(row);
        let mut n = Node::new(
            id,
            title,
            row.content.clone(),
            &row.namespace,
            class,
            actor,
            now,
        );
        n.importance = row.importance;
        n.organization = row.organization.clone();
        n.mem_type = row.mem_type;
        n.source = Some(format!(
            "master:{}{}",
            row.id,
            if row.source.is_empty() {
                String::new()
            } else {
                format!(" ({})", row.source)
            }
        ));
        n
    }

    #[test]
    fn node_for_row_matches_the_historic_inline_build() {
        let t = ClassTable::parse(CONF).unwrap();
        for line in rows().lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let Ok(r) = Row::from_json(&v) else { continue };
            let a = serde_json::to_string(&node_for_row(&r, &t, 99, 1234)).unwrap();
            let b = serde_json::to_string(&historic(&r, &t, 99, 1234)).unwrap();
            assert_eq!(a, b);
        }
    }

    #[test]
    fn prepare_live_skips_exactly_what_ingest_jsonl_skips() {
        let t = ClassTable::parse(CONF).unwrap();
        let (ok, skipped) = prepare_live(&t, None, &rows(), "title\\nnamespace\\ncontent", 1234);
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].source_id, 11);
        assert_eq!(ok[1].source_id, 12);
        assert_eq!(ok[1].node.class, crate::node::Class::Reference);
        assert_eq!(ok[0].node.source.as_deref(), Some("master:11 (session)"));
        assert!(ok[0].node.actor.starts_with("migration:"));
        assert_eq!(skipped.len(), 3); // blank content, not json, missing fields
        assert!(skipped
            .iter()
            .any(|(_, s, w)| *s == Some(13) && *w == RowSkip::EmptyContent));
    }

    #[test]
    fn bulk_guard_refuses_a_whole_unclassified_namespace_live_too() {
        let t = ClassTable::parse(CONF).unwrap();
        let mut s = String::new();
        for i in 0..BULK_GUARD_THRESHOLD {
            s.push_str(&format!(
                "{{\"id\":{},\"namespace\":\"dump/zone\",\"content\":\"row {i}\",\"importance\":0.5,\"actor\":\"a\",\"source\":\"s\"}}\n",
                1000 + i
            ));
        }
        let (ok, skipped) = prepare_live(&t, None, &s, "title\\nnamespace\\ncontent", 1);
        assert!(ok.is_empty());
        assert_eq!(skipped.len() as u64, BULK_GUARD_THRESHOLD);
    }

    #[test]
    fn commit_prepared_is_durable_and_unchunked() {
        let p =
            std::env::temp_dir().join(format!("substrate-v2write1-commit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        let t = ClassTable::parse(CONF).unwrap();
        let long = "word ".repeat(400); // > min_tokens_to_chunk: must NOT chunk live
        let body = format!(
            "{{\"id\":1,\"namespace\":\"project/x\",\"content\":\"{long}\",\"importance\":0.5,\"actor\":\"a\",\"source\":\"s\"}}\n"
        );
        let (ok, _) = prepare_live(&t, None, &body, "title\\nnamespace\\ncontent", 1);
        let mut st = Store::open(&p, 1).unwrap();
        let before = st.node_row_count();
        let out = commit_prepared(&mut st, ok, 10_000).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(st.node_row_count(), before + 1, "one row, no chunks");
        let id = out[0].2.id;
        drop(st);
        let st = Store::open(&p, 1).unwrap();
        let n = st.get_node(id).unwrap().expect("durable after reopen");
        assert_eq!(n.source.as_deref(), Some("master:1 (s)"));
    }
}

// ---------------------------------------------------------------------------
// delta-write: the v2fresh SELECT policy, enforced by the engine itself.
//
// The nightly path (v2delta/select_delta.py `keep`) decides WHICH namespaces
// are knowledge and may enter V2; everything else (keyboard telemetry, bus
// acks/escalations, file chunks, conversation captures ...) never reaches the
// ingest. A live /ingest without the same filter would let every writer that
// used to fill V1 fill V2 instead -- V1's disease moved, not cured. So the
// policy is loaded from a conf file that is GENERATED from select_delta.py
// (v2write1/gen_select_conf.py) and checked against it row-for-row (receipt
// G-select), and the engine refuses a row it would not have selected.
//
// Format: one rule per line, `include<TAB>prefix` or `exclude<TAB>prefix`,
// `#` comments. `under(ns, p)`: a prefix ending in '/' matches by
// starts_with; otherwise ns == p or ns starts_with p + "/" (select_delta.under).
// keep(ns) = no exclude matches AND some include matches (excludes first).
// ---------------------------------------------------------------------------
pub struct SelectPolicy {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl SelectPolicy {
    pub fn parse(src: &str) -> std::result::Result<Self, String> {
        let (mut include, mut exclude) = (Vec::new(), Vec::new());
        for (ln, line) in src.lines().enumerate() {
            let l = line.trim_end();
            if l.trim().is_empty() || l.trim_start().starts_with('#') {
                continue;
            }
            let Some((kind, prefix)) = l.split_once('\t') else {
                return Err(format!(
                    "select.conf:{}: expected `include|exclude<TAB>prefix`",
                    ln + 1
                ));
            };
            if prefix.is_empty() {
                return Err(format!("select.conf:{}: empty prefix", ln + 1));
            }
            match kind.trim() {
                "include" => include.push(prefix.to_string()),
                "exclude" => exclude.push(prefix.to_string()),
                other => return Err(format!("select.conf:{}: unknown rule {other:?}", ln + 1)),
            }
        }
        if include.is_empty() {
            return Err("select.conf has no include rules: it would refuse everything".into());
        }
        Ok(SelectPolicy { include, exclude })
    }

    fn under(ns: &str, p: &str) -> bool {
        if p.ends_with('/') {
            return ns.starts_with(p);
        }
        ns == p || (ns.starts_with(p) && ns.as_bytes().get(p.len()) == Some(&b'/'))
    }

    pub fn keep(&self, ns: &str) -> bool {
        if self.exclude.iter().any(|p| Self::under(ns, p)) {
            return false;
        }
        self.include.iter().any(|p| Self::under(ns, p))
    }
}

#[cfg(test)]
mod v2write1_select_tests {
    use super::SelectPolicy;
    const CONF: &str = "include\tproject/\ninclude\tmeta/results\ninclude\tsystem/findings\ninclude\tcrystallized\nexclude\tkeyboard/\nexclude\tmeta/acks\nexclude\tdaemon\n";

    #[test]
    fn keep_matches_select_delta_semantics() {
        let p = SelectPolicy::parse(CONF).unwrap();
        assert!(p.keep("project/x/y"));
        assert!(!p.keep("projectx")); // 'project/' is a slash prefix
        assert!(p.keep("meta/results")); // exact
        assert!(p.keep("meta/results/a")); // under
        assert!(!p.keep("meta/resultsX")); // not a path child
        assert!(p.keep("crystallized"));
        assert!(!p.keep("crystallizedX"));
        assert!(!p.keep("keyboard/phone"));
        assert!(!p.keep("meta/acks/a/b"));
        assert!(!p.keep("daemon")); // exclude exact
        assert!(!p.keep("random/ns")); // no include matches
    }

    #[test]
    fn a_policy_with_no_includes_is_refused() {
        assert!(SelectPolicy::parse("exclude\tkeyboard/\n").is_err());
        assert!(SelectPolicy::parse("frob\tx\n").is_err());
    }
}

#[cfg(test)]
mod source_metadata_regression_tests {
    use super::*;
    use serde_json::json;

    fn row() -> serde_json::Value {
        json!({"id":41,"namespace":"project/metadata-fixture","content":"A source observation.",
            "importance":0.5,"actor":"agent:fixture","source":"fixture/session","event_at":12.5,
            "source_local_time":{"schema":"source-local-time/1","local_datetime":"2023-05-20T02:21",
                "timezone":"unspecified","raw":"May 20, 2023 at 02:21 local"}})
    }

    #[test]
    fn source_metadata_preserves_event_time_without_replacing_storage_time() {
        let table = ClassTable::parse("project/\tambient\n").unwrap();
        let (rows, rejected) = prepare_live(&table, None, &row().to_string(), "nomic", 1000);
        assert!(rejected.is_empty());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].node.event_at, Some(12.5));
        assert_eq!(
            rows[0]
                .node
                .source_local_time
                .as_ref()
                .unwrap()
                .local_datetime,
            "2023-05-20T02:21"
        );
        assert_eq!(rows[0].node.created_at, 1000);
        assert_eq!(rows[0].node.valid_from, 1000);
        let mut old = row();
        old.as_object_mut().unwrap().remove("event_at");
        let (legacy, rejected) = prepare_live(&table, None, &old.to_string(), "nomic", 1000);
        assert!(rejected.is_empty());
        assert_eq!(legacy[0].node.event_at, None);
        let mut no_local = row();
        no_local
            .as_object_mut()
            .unwrap()
            .remove("source_local_time");
        let (legacy, rejected) = prepare_live(&table, None, &no_local.to_string(), "nomic", 1000);
        assert!(rejected.is_empty());
        assert_eq!(legacy[0].node.source_local_time, None);
    }

    #[test]
    fn source_metadata_rejects_malformed_negative_and_future_dates() {
        let table = ClassTable::parse("project/\tambient\n").unwrap();
        for date in [
            json!("yesterday"),
            json!(-1),
            json!(true),
            json!({"ts":12}),
            json!(1301),
        ] {
            let mut input = row();
            input["event_at"] = date.clone();
            let (accepted, rejected) =
                prepare_live(&table, None, &input.to_string(), "nomic", 1000);
            assert!(accepted.is_empty(), "invalid timestamp accepted: {date}");
            assert_eq!(rejected.len(), 1);
        }
    }

    #[test]
    fn source_metadata_native_ingest_preserves_dated_parent_and_chunks() {
        let table = ClassTable::parse("project/\tambient\n").unwrap();
        let mut input = row();
        input["content"] = json!((0..500).map(|n| format!("term{n} ")).collect::<String>());
        input["conversation"] =
            json!({"stream":"fixture/session","sequence":2,"speaker":"user","previous_sequence":1});
        let path = std::env::temp_dir().join(format!(
            "source-metadata-native-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        let mut store = Store::open_native(&path).unwrap();
        let report = ingest_jsonl(
            &mut store,
            &table,
            &input.to_string(),
            ChunkGeometry::default(),
            1000,
            32,
            |_| {},
        )
        .unwrap();
        assert_eq!(report.documents_written, 1);
        assert!(report.chunks_written > 0);
        store.commit().unwrap();
        drop(store);
        let store = Store::open_native_readonly_file(&path.join("store.mdbx")).unwrap();
        let mut saved = Vec::new();
        store
            .for_each_node_strict(&mut |n| {
                saved.push(n);
                true
            })
            .unwrap();
        assert!(saved.len() > 1);
        for n in saved {
            assert_eq!(n.event_at, Some(12.5));
            assert_eq!(
                n.source_local_time.as_ref().unwrap().raw,
                "May 20, 2023 at 02:21 local"
            );
            assert_eq!(n.conversation.as_ref().unwrap().stream, "fixture/session");
            assert_eq!(n.created_at, 1000);
        }
        // Keep the small native fixture for diagnosis; no live store is used.
    }
}
