//! The semantic envelope: a portable transfer unit for memory records.
//!
//! WHAT THIS IS. The substrate-independent transfer unit: canonical content
//! plus descriptive metadata plus semantic hints, and NOTHING that would bind
//! it to the source store. The envelope carries canonical content and
//! metadata representing meaning and provenance rather than the physical
//! representation used by the source, and it omits source-native
//! information. In this engine that concretely means: the node id, the
//! `representation` (our HDC lane), the complement columns
//! (`importance_complement`/`trail_complement`), the topology labels
//! (`topo_class`/`dual_class`/`stroke_closed`/`is_phi_motif`), the content
//! hash in raw binary form, the bitemporal invalidation state, the
//! supersession/consolidation pointers (they name SOURCE ids), the chunk
//! geometry, and the internal actor string.
//!
//! THE RECEIVER SIDE. `apply_envelope` validates the envelope, allocates a
//! DESTINATION id, maps the access restriction to a `Class`, and writes
//! through `put_node`, so the destination row gets its own id, its own
//! reach/reach_reason from the class, its own complement columns stamped
//! atomically by the write path, and a destination-local actor
//! ("envelope"). Because the receiver regenerates the destination
//! representation, the local backend does not need to reproduce any binary
//! record used by the source store.
//!
//! HINTS ARE DERIVED, NOT PERSISTED. Hints are a domain label and a limited
//! collection of anchor strings derived from the canonical content.
//! `envelope_from_node` derives them deterministically from the node it is
//! exporting; `apply_envelope` validates them but stores nothing. Like the
//! complements, they are re-derivable from content, and a hint that had to
//! be stored to be used would be a second copy of the content waiting to
//! drift. Encoders that may later consume the hints are not built lanes yet;
//! when they land they read the hints here.
//!
//! ACCESS RESTRICTION -> CLASS. The envelope's access restriction is a policy
//! declaration, not the source's local forgetting state: a node demoted to
//! `on-demand` by low-signal decay on the source is still a `memory` whose
//! ACCESS is ambient — forgetting is reversible and evidence-local, and
//! exporting it would freeze a transient into a permanent classification.
//! `secret` maps to `Class::Secret`, which `put_node` refuses at the write
//! path; `apply_envelope` refuses it even earlier, before the id allocation,
//! per the "refuse first" ordering `put_document` established.

use crate::node::{Class, MemType, Node};
use crate::organization::Scope;
use crate::store::{Store, StoreError};
use serde::{Deserialize, Serialize};

/// Wire-format version of the envelope. Bumped ONLY with a matching change
/// in this file; a receiver refuses any version it does not understand
/// rather than doing its best (the same forward-only rule the store header
/// enforces, S5).
pub const ENVELOPE_VERSION: u32 = 1;

/// A limited collection of anchor strings. Eight is the limit; an
/// envelope carrying more is invalid, and an exporter never emits more.
pub const MAX_ANCHORS: usize = 8;

/// Per-anchor cap, in characters. Makes "limited" concrete.
pub const MAX_ANCHOR_CHARS: usize = 64;

/// Cap on the `content_id` string when present.
pub const MAX_CONTENT_ID_CHARS: usize = 128;

/// The envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticEnvelope {
    /// Versioned wire format. Required — a missing version is an invalid
    /// envelope, not an assumed one.
    pub version: u32,
    /// Text, a normalized textual representation of nontextual input, a
    /// structured event description, or a combination.
    /// For this engine today it is the node's verbatim content, never
    /// truncated, never a gist.
    pub canonical_content: String,
    /// Metadata, not representation.
    pub metadata: EnvelopeMetadata,
    /// Semantic hints. Defaulted so a minimal envelope
    /// (content + namespace) is well-formed; we always write all fields.
    #[serde(default)]
    pub hints: SemanticHints,
}

/// Descriptive metadata: namespace, scope, memory type, source provenance,
/// source time, importance indication, access restriction and content
/// identifier. Each field is optional on the wire (except the namespace) and
/// strictly meaningful when present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeMetadata {
    /// The source namespace. REQUIRED and non-empty: the receiver determines
    /// a local namespace from the metadata, and an empty namespace
    /// determines nothing.
    pub namespace: String,
    /// Explicit record organization (see `organization.rs` — a Scope is NOT
    /// an authentication credential). Validated at deserialization by
    /// `Scope`'s own serde boundary.
    #[serde(default)]
    pub scope: Option<Scope>,
    /// Which store this content belongs to. From the WRITER, never inferred
    /// (see `MemType`'s doctrine); carried verbatim because it is meaning,
    /// not layout.
    #[serde(default)]
    pub memory_type: MemType,
    /// Source provenance: where the content came FROM, as a
    /// field, not an inference. Maps to/from the node's `source`.
    #[serde(default)]
    pub provenance: Option<String>,
    /// When the content became valid AT THE SOURCE. Becomes the destination
    /// row's `valid_from`; the destination `created_at` is the import time,
    /// because bitemporality is exactly the distinction being preserved.
    #[serde(default)]
    pub source_time: i64,
    /// Importance indication, [0.0, 1.0]. A receiver could recalculate a
    /// destination importance independently; that is deliberately not done
    /// here because there is no instrument that would justify overriding the
    /// source's number.
    #[serde(default = "default_importance")]
    pub importance: f64,
    /// Access restriction. Maps to a `Class` at the destination.
    #[serde(default)]
    pub access: Access,
    /// Content identifier. We emit the blake3 hex of the canonical
    /// content; a receiver that recognizes the 64-hex form verifies it, so
    /// a swapped-content envelope (content replaced, id kept) is rejected
    /// rather than silently misfiled. An opaque non-hex id is accepted.
    #[serde(default)]
    pub content_id: Option<String>,
}

/// Semantic hints.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SemanticHints {
    /// A domain label. Derived on export from the namespace root (its first
    /// path segment), because the namespace is the only domain-ish field
    /// the source carries truthfully.
    #[serde(default)]
    pub domain: String,
    /// Anchor strings derived from the canonical content. Capped at
    /// [`MAX_ANCHORS`] strings of [`MAX_ANCHOR_CHARS`] characters — capped
    /// BY CONSTRUCTION on export, rejected by VALIDATION on import.
    #[serde(default)]
    pub anchors: Vec<String>,
}

fn default_importance() -> f64 {
    0.5 // the `Node::new` default, restated so the wire default matches the row default
}

/// Access restriction. A policy declaration mapped onto the
/// destination `Class` — deliberately NOT the source's `Reach`, which is
/// local, reversible forgetting state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    /// This deployment's own experience. Maps to `Class::Memory`.
    #[default]
    Ambient,
    /// Mirrored because it is useful, not lived. Maps to `Class::Reference`.
    OnDemand,
    /// Heartbeats and snapshots. Maps to `Class::Telemetry`.
    Diagnostic,
    /// Keys and credentials. NEVER transferred: maps to `Class::Secret`,
    /// which the write path refuses. Refused even before id allocation in
    /// `apply_envelope`.
    Secret,
}

impl Access {
    /// The destination-side mapping: the receiver determines an access
    /// condition from the metadata and stores nodes under it.
    pub fn to_class(self) -> Class {
        match self {
            Access::Ambient => Class::Memory,
            Access::OnDemand => Class::Reference,
            Access::Diagnostic => Class::Telemetry,
            Access::Secret => Class::Secret,
        }
    }

    /// The source-side mapping. `Derived` exports as ambient: "generated
    /// about another node" names a relationship to SOURCE ids that cannot
    /// cross the envelope, and its content is still this deployment's own.
    pub fn from_class(class: Class) -> Self {
        match class {
            Class::Memory | Class::Derived => Access::Ambient,
            Class::Reference => Access::OnDemand,
            Class::Telemetry => Access::Diagnostic,
            Class::Secret => Access::Secret,
        }
    }
}

/// Why an envelope could not be applied. `Invalid` is a property of the
/// envelope (the caller's fault, INVALID_PARAMS at MCP); `Store` is a write
/// failure (the receiver's fault, INTERNAL_ERROR).
#[derive(Debug)]
pub enum EnvelopeError {
    Invalid(String),
    Store(StoreError),
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvelopeError::Invalid(msg) => write!(f, "invalid envelope: {msg}"),
            EnvelopeError::Store(e) => write!(f, "store: {e}"),
        }
    }
}
impl std::error::Error for EnvelopeError {}

impl SemanticEnvelope {
    /// The receiver's VALIDATE step. Every rule here is
    /// a thing a poisoned or hostile envelope would otherwise get written.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported envelope version {} (this binary understands {ENVELOPE_VERSION})",
                self.version
            ));
        }
        if self.canonical_content.trim().is_empty() {
            return Err("canonical_content must be non-empty".into());
        }
        let m = &self.metadata;
        if m.namespace.trim().is_empty() {
            return Err("metadata.namespace must be non-empty".into());
        }
        // NaN fails the range test too: !(0.0..=1.0).contains(NaN) is true.
        if !(0.0..=1.0).contains(&m.importance) {
            return Err(format!(
                "metadata.importance must be within [0.0, 1.0], got {}",
                m.importance
            ));
        }
        if m.access == Access::Secret {
            return Err(
                "metadata.access 'secret' is refused at the write path and is never indexed".into(),
            );
        }
        if let Some(cid) = &m.content_id {
            if cid.trim().is_empty() || cid.chars().count() > MAX_CONTENT_ID_CHARS {
                return Err(format!(
                    "metadata.content_id must be 1..{MAX_CONTENT_ID_CHARS} characters"
                ));
            }
            // If it is our 64-hex form, it is a CLAIM about the content:
            // verify it. A swapped or edited body fails here instead of
            // being filed under another memory's identity.
            if let Some(claimed) = parse_hex64(cid) {
                let actual = *blake3::hash(self.canonical_content.as_bytes()).as_bytes();
                if claimed != actual {
                    return Err(
                        "metadata.content_id does not match canonical_content (blake3)".into(),
                    );
                }
            }
        }
        let h = &self.hints;
        if h.domain.chars().count() > MAX_ANCHOR_CHARS {
            return Err(format!(
                "hints.domain must be at most {MAX_ANCHOR_CHARS} characters"
            ));
        }
        if h.anchors.len() > MAX_ANCHORS {
            return Err(format!(
                "hints.anchors must be at most {MAX_ANCHORS} strings, got {}",
                h.anchors.len()
            ));
        }
        for a in &h.anchors {
            if a.trim().is_empty() {
                return Err("hints.anchors must not contain empty strings".into());
            }
            if a.chars().count() > MAX_ANCHOR_CHARS {
                return Err(format!(
                    "hints.anchors entries must be at most {MAX_ANCHOR_CHARS} characters"
                ));
            }
        }
        Ok(())
    }
}

/// Produce the envelope for a source node.
///
/// What this reads — ALL of it, nothing else: content, namespace,
/// organization, mem_type, source, valid_from, importance, class, and the
/// content hash (re-expressed as hex so it is a content identifier, not a
/// binary row artifact). Every other field of `Node` is source-native and
/// stays home.
pub fn envelope_from_node(n: &Node) -> SemanticEnvelope {
    SemanticEnvelope {
        version: ENVELOPE_VERSION,
        canonical_content: n.content.clone(),
        metadata: EnvelopeMetadata {
            namespace: n.namespace.clone(),
            scope: n.organization.clone(),
            memory_type: n.mem_type,
            provenance: n.source.clone(),
            source_time: n.valid_from,
            importance: n.importance as f64,
            access: Access::from_class(n.class),
            content_id: Some(content_id_hex(n)),
        },
        hints: SemanticHints {
            domain: domain_from_namespace(&n.namespace),
            anchors: derive_anchors(&n.content),
        },
    }
}

/// The blake3 content identifier in its wire form: 64 lowercase hex
/// characters. Uniqueness lives in the content, not in any autoincrement
/// key (S3) — the envelope says WHICH content, never which row.
pub fn content_id_hex(n: &Node) -> String {
    hex(&n.content_hash)
}

/// Validate, allocate a destination id, map the class, and store through
/// the real write path. Complements are stamped automatically by `put_node`;
/// the destination row's shadow columns are DESTINATION facts, never
/// imported ones, so the local backend does not need to reproduce any binary
/// record used by the source.
///
/// Commits before returning, so the id is durable the moment the caller
/// sees it (a staged-but-uncommitted id would be a number the caller can
/// quote and the store cannot produce).
pub fn apply_envelope(
    store: &mut Store,
    env: &SemanticEnvelope,
    now: i64,
) -> Result<u64, EnvelopeError> {
    // Refuse BEFORE allocating: a refusal after allocation leaves a hole in
    // the id space (the `put_document` ordering, restated).
    env.validate().map_err(EnvelopeError::Invalid)?;

    let id = store.alloc_ids(1);
    let mut n = Node::new(
        id,
        derive_title(&env.canonical_content),
        &env.canonical_content,
        &env.metadata.namespace,
        env.metadata.access.to_class(),
        // The destination-side actor. The envelope omits the source's
        // internal actor string; the row still needs an attribution, and the thing
        // that wrote it HERE is the envelope import path. Provenance —
        // where it came from — is the metadata field, not this one.
        "envelope",
        now,
    );
    n.organization = env.metadata.scope.clone();
    n.mem_type = env.metadata.memory_type;
    n.importance = env.metadata.importance as f32;
    n.source = env
        .metadata
        .provenance
        .clone()
        .filter(|s| !s.trim().is_empty());
    // Bitemporal, preserved: the content became valid at SOURCE_TIME; the
    // row was created HERE, NOW.
    n.valid_from = env.metadata.source_time;

    store.put_node(&n).map_err(EnvelopeError::Store)?;
    store.commit().map_err(EnvelopeError::Store)?;
    Ok(id)
}

/// The title a destination row gets when the carrier is content, not a
/// title. Derived deterministically from the first non-empty line — never
/// invented (D8: a row that cannot be named cannot be audited). Shared by
/// the MCP save path, so both writers title identically.
pub fn derive_title(content: &str) -> String {
    let first = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("imported memory");
    let t: String = first.chars().take(80).collect();
    if t.trim().is_empty() {
        "imported memory".into()
    } else {
        t
    }
}

/// The domain label: the namespace's first path segment. "project/x/y" ->
/// "project"; a bare "notes" -> "notes"; empty stays empty.
fn domain_from_namespace(namespace: &str) -> String {
    namespace.split('/').next().unwrap_or_default().to_string()
}

/// Anchor strings derived from the canonical content: distinctive
/// words in first-occurrence order, edge punctuation stripped, at least 4
/// characters, deduplicated, capped at [`MAX_ANCHORS`], each truncated to
/// [`MAX_ANCHOR_CHARS`]. Deterministic — the same content always yields the
/// same hints on every substrate, which is what makes them hints instead
/// of a second copy of the content.
fn derive_anchors(content: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for word in content.split_whitespace() {
        let trimmed: String = word
            .trim_matches(|c: char| !c.is_alphanumeric())
            .chars()
            .take(MAX_ANCHOR_CHARS)
            .collect();
        if trimmed.chars().count() < 4 {
            continue;
        }
        if seen.insert(trimmed.clone()) {
            out.push(trimmed);
            if out.len() == MAX_ANCHORS {
                break;
            }
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Parse a 64-character hex string into 32 bytes; `None` for anything else
/// (including a wrong length), so an opaque content_id passes through
/// unverified rather than being rejected for not being ours.
fn parse_hex64(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "substrate-envelope-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn minimal_envelope() -> SemanticEnvelope {
        SemanticEnvelope {
            version: ENVELOPE_VERSION,
            canonical_content: "federated memory substrate round trip payload".into(),
            metadata: EnvelopeMetadata {
                namespace: "project/envelope-lab".into(),
                scope: None,
                memory_type: MemType::Unknown,
                provenance: None,
                source_time: 0,
                importance: 0.5,
                access: Access::Ambient,
                content_id: None,
            },
            hints: SemanticHints::default(),
        }
    }

    #[test]
    fn round_trip_preserves_content_and_metadata_semantics() {
        let mut st = Store::open(&scratch("roundtrip"), 1).expect("open scratch store");
        let now = 1_760_000_000i64;
        let id = st.alloc_ids(1);
        let mut n = Node::new(
            id,
            "envelope round trip",
            "envelope round trip content about federated memory substrates",
            "project/envelope-lab",
            Class::Memory,
            "user:owner",
            now,
        );
        n.importance = 0.9;
        n.mem_type = MemType::Decision;
        n.source = Some("peer://node-a".into());
        n.organization = Some(Scope::new("tenant-a", "project-b").unwrap());
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let stored = st.get_node(id).unwrap().unwrap();

        let env = envelope_from_node(&stored);
        let id2 = apply_envelope(&mut st, &env, now + 60).unwrap();
        let back = st.get_node(id2).unwrap().unwrap();

        assert_ne!(id2, id, "the destination allocates its OWN id");
        assert_eq!(back.content, stored.content);
        assert_eq!(back.namespace, stored.namespace);
        assert_eq!(back.importance, stored.importance);
        assert_eq!(back.mem_type, stored.mem_type);
        assert_eq!(back.source, stored.source);
        assert_eq!(back.organization, stored.organization);
        assert_eq!(
            back.class, stored.class,
            "access restriction maps back to the same class"
        );
        assert_eq!(
            back.valid_from, stored.valid_from,
            "source_time survives as the destination row's valid_from"
        );
        // Destination-native facts are stamped HERE, never imported.
        assert!(
            back.importance_complement.is_some(),
            "put_node stamps complements automatically"
        );
        assert!(!back.is_phi_motif);
        assert!(back.representation.is_none(), "no source vector crosses");
        assert_eq!(
            back.actor, "envelope",
            "actor is destination-local attribution"
        );
    }

    #[test]
    fn envelope_strips_every_source_native_field() {
        let mut st = Store::open(&scratch("strip"), 1).expect("open scratch store");
        let _ = st.alloc_ids(6); // make the target id distinctive: 7
        let id = st.alloc_ids(1);
        assert_eq!(id, 7);
        let n = Node::new(
            id,
            "strip probe",
            "strip probe content for source-native field elimination",
            "project/envelope-lab",
            Class::Memory,
            "user:owner",
            1_760_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let stored = st.get_node(id).unwrap().unwrap();
        // put_node has stamped complements onto the stored row: exactly the
        // source-native artifact that must not survive the envelope.
        assert!(stored.importance_complement.is_some());

        let env = envelope_from_node(&stored);
        let v = serde_json::to_value(&env).unwrap();

        const FORBIDDEN: &[&str] = &[
            "id",
            "actor",
            "representation",
            "importance_complement",
            "trail_complement",
            "is_phi_motif",
            "topo_class",
            "dual_class",
            "stroke_closed",
            "content_hash",
            "superseded_by",
            "derived_from",
            "consolidated_into",
            "parent",
            "chunk_ix",
            "chunk_span",
            "reach",
            "reach_reason",
            "state",
            "valid_to",
            "memory",
            "reach_prior",
        ];
        for key in FORBIDDEN {
            assert_no_key(&v, key);
        }
        assert_no_numeric_value(&v, stored.id);
        // Belt and braces on the three the contract names explicitly.
        let s = v.to_string();
        assert!(!s.contains("importance_complement"));
        assert!(!s.contains("is_phi_motif"));
        assert!(!s.contains("\"id\""));
    }

    fn assert_no_key(v: &serde_json::Value, key: &str) {
        if let Some(obj) = v.as_object() {
            assert!(
                !obj.contains_key(key),
                "source-native key {key:?} leaked into the envelope: {v}"
            );
            for (_, x) in obj {
                assert_no_key(x, key);
            }
        }
        if let Some(arr) = v.as_array() {
            for x in arr {
                assert_no_key(x, key);
            }
        }
    }

    fn assert_no_numeric_value(v: &serde_json::Value, forbidden: u64) {
        if v.is_u64() {
            assert_ne!(
                v.as_u64().unwrap(),
                forbidden,
                "the source node id {forbidden} leaked into the envelope as a value"
            );
        }
        if let Some(obj) = v.as_object() {
            for (_, x) in obj {
                assert_no_numeric_value(x, forbidden);
            }
        }
        if let Some(arr) = v.as_array() {
            for x in arr {
                assert_no_numeric_value(x, forbidden);
            }
        }
    }

    #[test]
    fn poisoned_envelopes_are_rejected_without_allocating() {
        let mut st = Store::open(&scratch("poisoned"), 1).expect("open scratch store");
        let before = st.next_id();

        // importance out of [0, 1]
        for bad in [1.7f64, -0.01, f64::NAN] {
            let mut e = minimal_envelope();
            e.metadata.importance = bad;
            let err = apply_envelope(&mut st, &e, 0).unwrap_err();
            assert!(err.to_string().contains("importance"), "got: {err}");
        }
        // empty / whitespace-only content
        for bad in ["", "   "] {
            let mut e = minimal_envelope();
            e.canonical_content = bad.into();
            let err = apply_envelope(&mut st, &e, 0).unwrap_err();
            assert!(err.to_string().contains("content"), "got: {err}");
        }
        // empty namespace
        let mut e = minimal_envelope();
        e.metadata.namespace = "  ".into();
        assert!(apply_envelope(&mut st, &e, 0)
            .unwrap_err()
            .to_string()
            .contains("namespace"));
        // secret access: refused at the write path, before allocation
        let mut e = minimal_envelope();
        e.metadata.access = Access::Secret;
        assert!(apply_envelope(&mut st, &e, 0)
            .unwrap_err()
            .to_string()
            .contains("secret"));
        // unknown version
        let mut e = minimal_envelope();
        e.version = ENVELOPE_VERSION + 1;
        assert!(apply_envelope(&mut st, &e, 0)
            .unwrap_err()
            .to_string()
            .contains("version"));
        // content_id that does not match the content it claims to identify
        let mut e = minimal_envelope();
        e.metadata.content_id = Some("00".repeat(32));
        assert!(apply_envelope(&mut st, &e, 0)
            .unwrap_err()
            .to_string()
            .contains("content_id"));

        // No refusal consumed an id: "refuse first" is the ordering, and a
        // hole in the id space is the bug it prevents.
        assert_eq!(st.next_id(), before);
    }

    #[test]
    fn content_id_matching_the_content_is_accepted() {
        let mut st = Store::open(&scratch("cid-ok"), 1).expect("open scratch store");
        let mut e = minimal_envelope();
        let cid = hex(blake3::hash(e.canonical_content.as_bytes()).as_bytes());
        e.metadata.content_id = Some(cid);
        let id = apply_envelope(&mut st, &e, 0).expect("a matching content_id is not an error");
        assert!(st.get_node(id).unwrap().is_some());
    }

    #[test]
    fn invalid_anchors_are_rejected() {
        let mut st = Store::open(&scratch("anchors"), 1).expect("open scratch store");

        // nine anchors: one past the cap
        let mut e = minimal_envelope();
        e.hints.anchors = (0..9).map(|i| format!("anchor-{i}")).collect();
        let err = apply_envelope(&mut st, &e, 0).unwrap_err();
        assert!(err.to_string().contains("anchors"), "got: {err}");

        // one anchor past 64 characters
        let mut e = minimal_envelope();
        e.hints.anchors = vec!["a".repeat(MAX_ANCHOR_CHARS + 1)];
        let err = apply_envelope(&mut st, &e, 0).unwrap_err();
        assert!(err.to_string().contains("anchors"), "got: {err}");

        // whitespace-only anchor
        let mut e = minimal_envelope();
        e.hints.anchors = vec!["   ".into()];
        let err = apply_envelope(&mut st, &e, 0).unwrap_err();
        assert!(err.to_string().contains("anchors"), "got: {err}");

        // domain past 64 characters
        let mut e = minimal_envelope();
        e.hints.domain = "d".repeat(MAX_ANCHOR_CHARS + 1);
        assert!(apply_envelope(&mut st, &e, 0)
            .unwrap_err()
            .to_string()
            .contains("domain"));

        // exactly eight anchors of exactly 64 characters: legal
        let mut e = minimal_envelope();
        e.hints.anchors = (0..MAX_ANCHORS)
            .map(|_| "a".repeat(MAX_ANCHOR_CHARS))
            .collect();
        let id = apply_envelope(&mut st, &e, 0).expect("8 x 64-char anchors are within the cap");
        assert!(st.get_node(id).unwrap().is_some());
    }

    #[test]
    fn export_caps_anchors_at_eight_by_sixtyfour() {
        let n = Node::new(
            1,
            "anchor derivation",
            "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima",
            "project/anchor-lab",
            Class::Memory,
            "user:owner",
            0,
        );
        let env = envelope_from_node(&n);
        assert_eq!(env.hints.anchors.len(), MAX_ANCHORS);
        for a in &env.hints.anchors {
            assert!(a.chars().count() <= MAX_ANCHOR_CHARS);
        }
        // first-occurrence order, distinctive words only
        assert_eq!(env.hints.anchors[0], "alpha");
        assert_eq!(env.hints.anchors[7], "hotel");
        // domain label = namespace root
        assert_eq!(env.hints.domain, "project");
        // content_id is the blake3 hex of the content
        assert_eq!(
            env.metadata.content_id.as_deref(),
            Some(hex(blake3::hash(n.content.as_bytes()).as_bytes()).as_str())
        );

        // a single very long word is TRUNCATED to the cap, not emitted long
        let n2 = Node::new(
            2,
            "long word",
            &format!("{} tail", "x".repeat(100)),
            "notes",
            Class::Memory,
            "user:owner",
            0,
        );
        let env2 = envelope_from_node(&n2);
        assert!(env2
            .hints
            .anchors
            .iter()
            .all(|a| a.chars().count() <= MAX_ANCHOR_CHARS));
    }

    #[test]
    fn class_access_mapping_round_trips() {
        use Class::*;
        for (class, access) in [
            (Memory, Access::Ambient),
            (Reference, Access::OnDemand),
            (Telemetry, Access::Diagnostic),
            (Secret, Access::Secret),
        ] {
            assert_eq!(Access::from_class(class), access);
            assert_eq!(access.to_class(), class);
        }
        // Derived exports as ambient (its about-ness names source ids and
        // cannot cross); it does not round-trip to Derived, by design.
        assert_eq!(Access::from_class(Derived), Access::Ambient);
        assert_eq!(Access::Ambient.to_class(), Memory);
    }
}
