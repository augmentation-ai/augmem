//! Library face of the engine, so LABORATORY BINARIES can use the primitives
//! without copying them.
//!
//! Added for `bin/hdclab.rs` (the superposition / parallel
//! chain-of-thought experiment). It changes nothing about the `augmem`
//! binary: `main.rs` still declares its own `mod` tree and is compiled exactly
//! as before. This file only makes the same modules reachable as
//! `augmem::anthropy`, `augmem::hv`, ... from a second target.
//!
//! The rule this serves: a lab that copies the encoder is measuring a copy.
//! An experiment about `anthropy.rs` must import `anthropy.rs`.

pub mod acl;
pub mod ann;
pub mod anthropy;
pub mod backup;
pub mod block;
pub mod block_setup;
pub mod build_lanes;
pub mod channels;
pub mod chunk;
pub mod client_init;
pub mod coherence;
pub mod consolidation;
pub mod context;
/// v0.2.0 native per-page AEAD encryption at rest (`augmem.dbf v2`).
pub mod crypto;
/// W3-P2 typed bi-temporal edges (derived tables, proposals, edge-seeded lane).
pub mod edges;
pub mod encode;
pub mod envelope;
pub mod eureka;
pub mod evidence;
pub mod http_auth;
pub mod http_guard;
pub mod hv;
pub mod ident_split;
pub mod index;
pub mod ingest;
/// Build row I-14: the Tier-1 deterministic judge. Baked in natively like
/// the encoder — no sidecars, no API calls. See its header.
pub mod judge;
/// Opt-in OS Keychain & Android Keystore local key custody (ADR-0002).
pub mod keychain;
pub mod lab;
#[allow(dead_code)]
pub mod lab_v1;
pub mod labcal;
pub mod lane_clause;
/// THE KURAMOTO PHASE-COUPLING LANE. Pre-registered before this module existed. Boost-only fusion,
/// OFF by default, sidecar- persisted phases. Read the lane header before touching it.
pub mod lane_expand;
pub mod lane_kuramoto;
pub mod lane_prior;
pub mod lane_rerank;
pub mod lane_variant;
pub mod lanes_dedup;
pub mod lanes_f2f3;
pub mod lanes_reserved;
/// S2 second-stage scorer (standalone; SUBSTRATE_S2 flag; wired by exfn).
pub mod lanes_s2;
pub mod lanes_window;
pub mod lesson_memory;
pub mod lineage;
pub mod partial_slice;
pub mod recall_adjust;
pub mod rm2_diag;
pub mod rm3_ctx;

/// relations-populate: deterministic provenance edges into the relations table (flag
/// SUBSTRATE_RELATIONS_POPULATE, default off).
pub mod relations_populate;

pub mod augmemdb;
pub mod fresh;
pub mod governance;
pub mod inventory;
#[cfg(feature = "kalm")]
pub mod kalm_wire;
/// S2-dense second stage (nomic + optional adapter encoder only; flag-gated arms).
pub mod lanes_dense;
mod lanes_temporal;
/// Build row I-9: the engine speaks MCP itself, over stdio. See its header.
pub mod mcp;
pub mod memory_record;
pub mod myelination;
pub mod node;
pub mod organization;
pub mod organize_backfill;
pub mod owner;
pub mod paths;
pub mod paths_live;
pub mod ppr_relations;
pub mod propose;
pub mod provenance;
pub mod reach;
pub mod recall_feedback;
pub mod recall_meta;
pub mod resolve;
pub mod scoped;
pub mod scripted_tools;
pub mod session_trail;
pub mod shadow;
pub mod ship;
pub mod skills;
pub mod sleep;
pub mod source_date_overlay;
pub mod srs;
pub mod srs_prior;
pub mod store;
pub mod supersede;
/// Tags + file manifests + project links. Public: the
/// internals contract tests (tests/tagsfiles_contract.rs) exercise the tag
/// recipe seam and the project-linkage doctrine through the library face.
pub mod tagsfiles;
pub mod temporal_events;
pub mod tiers;
pub mod topology;
pub mod tune;
pub mod tuner;
pub mod turn_context;
pub mod twin;
pub mod twincensus;
pub mod twinkey;
pub mod twinlink;
pub mod vault_export;
pub mod vault_import;
pub mod verify;
pub mod wiki_sync;
pub mod wire;

pub mod navigation;

#[path = "../../v3/src/mod.rs"]
pub mod v3;
