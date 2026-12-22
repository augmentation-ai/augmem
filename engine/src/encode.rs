//! S-ENC: THE ENCODER SEAM. The model is an implementation detail; the seam is
//! the product.
//!
//! WHY THE SEAM IS THE DELIVERABLE AND THE MODEL IS NOT The live store has 61,376 served vectors
//! written by two different producers with no way to tell which wrote a given row. That was only
//! discovered because somebody built a ledger afterwards and attributed them. Mixed provenance you
//! cannot see is a particularly dangerous failure mode, and it is dangerous precisely because
//! nothing errors -- the index keeps answering, in two eras at once, and every measurement taken
//! across it is quietly meaningless.
//!
//! Here that is a schema field from row one. `Representation` has NO
//! constructor that takes bytes without an `EraId`, so a vector that cannot say
//! what made it is not a value this program can hold. `Index::build` refuses a
//! store containing two eras rather than serving a blend of them.
//!
//! ZERO NEW CRATES. `Cargo.toml`'s policy -- "no embedding model -> D3. No
//! MiniLM, no ONNX runtime, no tokenizer crate" -- is intact. The model runs
//! out of process (`encoder/encode_sidecar.py`), spawned as a child over
//! stdin/stdout via `std::process`. No port, no unit, no service to restart.
//! The policy said the REPRESENTATION is ours end to end; it is, because the
//! era record, the normalisation, the storage format and the retrieval are all
//! here, and only the matrix multiply is rented.
//!
//! THE CENTRING GUARANTEE, AND WHY IT IS A TYPE AND NOT A DEFAULT Measured on this deployment's own
//! ambient partition: granite-97m raw D_eff 0.893, centred 15.474 -- 17.32x from subtracting one
//! 384-float mean. Raw granite is ~3.8x WORSE than raw MiniLM; centred, it wins. The entire
//! difference between best-in-class and a serious regression is one subtraction, so it is not a
//! default, not a flag and not a warning: `Granite97mR2::new` takes `Centring` by value, not
//! `Option<Centring>`, and `Centring` has no `Default`, no `identity()` and no public fields. There
//! is no expressible program that produces an uncentred granite vector.
//!
//! NO RETRIEVAL CLAIM IS MADE IN THIS FILE. Every number quoted is geometry or
//! throughput. The instrument that would license a recall delta is being built
//! in lane local_e340e62d and had not landed when this was written.

use crate::store::{Result, StoreError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[cfg(feature = "native-nomic")]
#[path = "nomic_inprocess.rs"]
pub mod nomic_inprocess;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum EncodeError {
    Sidecar(String),
    Protocol(String),
    BadCentring(String),
    /// The one this module exists for.
    MixedEra {
        found: EraId,
        expected: EraId,
    },
    /// Defence in depth behind the type-level guarantee.
    UncentredForbidden(String),
    DimMismatch {
        got: usize,
        want: usize,
    },
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncodeError::Sidecar(s) => write!(f, "encoder sidecar: {s}"),
            EncodeError::Protocol(s) => write!(f, "encoder protocol: {s}"),
            EncodeError::BadCentring(s) => write!(f, "centring: {s}"),
            EncodeError::MixedEra { found, expected } => write!(
                f,
                "MIXED-ERA STORE: row written by era {found} in an index built for era \
                 {expected}. This is refused, not blended: a mixed-era index answers in \
                 two geometries at once and every number taken across it is meaningless. \
                 Re-encode the store, or build an index per era."
            ),
            EncodeError::UncentredForbidden(s) => write!(
                f,
                "refusing to construct an uncentred era for {s}: measured 17.3x worse \
                 effective dimension. Centring is mandatory for this model family."
            ),
            EncodeError::DimMismatch { got, want } => {
                write!(f, "dimension mismatch: got {got}, want {want}")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

impl From<EncodeError> for StoreError {
    fn from(e: EncodeError) -> Self {
        StoreError::Backend(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// base64 -- 40 lines, so the node record stays compact without a crate.
// 384 f32 is 1,536 bytes: 2,048 chars base64 against 3,072 hex or ~4,700 as a
// JSON number array. At ~100k chunk rows that difference is hundreds of MB.
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    let mut rev = [255u8; 256];
    for (i, c) in B64.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| *b != b'=' && !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for c in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            let v = rev[*b as usize];
            if v == 255 {
                return Err(format!("bad base64 byte {b:?}"));
            }
            n |= (v as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if c.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if c.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Era: the identity of everything that produced a vector
// ---------------------------------------------------------------------------

/// First 8 bytes of the blake3 of the canonical era record. Content-addressed,
/// so an era id can never disagree with the record it names -- unlike a
/// hand-assigned version number, which is exactly how two producers ended up
/// indistinguishable on the live store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EraId(pub [u8; 8]);

impl std::fmt::Display for EraId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl EraId {
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("era id must be 16 hex chars, got {}", s.len()));
        }
        let mut out = [0u8; 8];
        for i in 0..8 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
        }
        Ok(EraId(out))
    }
}

impl Serialize for EraId {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for EraId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        EraId::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pooling {
    Cls,
    Mean,
}

/// What was done to the model's raw pooled output before it was stored. Part of
/// the era, so two rows normalised differently can never collide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Normalisation {
    /// L2 only. Legal for MiniLM, REFUSED for granite -- see `EncoderEra::new`.
    L2Only,
    /// L2, subtract mu, L2 again. `mu_id` is the blake3 of the mean vector, so
    /// the exact constant is identifiable years later.
    CentredL2 { mu_id: String, mu_fit_n: u64 },
}

/// Everything that determines what a vector MEANS. If two vectors share an era
/// id they are comparable; if they do not, they are not, and no amount of
/// cosine arithmetic makes them so.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncoderEra {
    /// Upstream identity, e.g. `ibm-granite/granite-embedding-97m-multilingual-r2`.
    pub model: String,
    /// blake3 of the actual .onnx bytes on disk. The model NAME is a claim; this
    /// is the evidence.
    pub model_blake3: String,
    pub dim: u16,
    /// The cap actually applied at encode time, in THIS model's tokens.
    pub input_cap_tokens: u32,
    /// The model's own context window, for comparison against the cap.
    pub model_native_ctx: u32,
    pub pooling: Pooling,
    pub normalisation: Normalisation,
    /// What wrote the row: binary, version, subcommand.
    pub producer: String,
    /// WHICH BYTES WERE FED TO THE MODEL. Two vectors from the same model,
    /// cap and normalisation still mean different things if one embedded the
    /// body and the other embedded title+namespace+body. On the live store this
    /// is precisely the distinction between the two producers -- 7,063
    /// `envelope_text` rows and 54,076 `index_text` rows -- and it took a
    /// purpose-built attribution pass to recover it, because it was recorded
    /// nowhere. Here it is part of the era, so the two could never have shared
    /// an id in the first place.
    pub text_recipe: String,
    /// Set when the era was first constructed.
    pub created_utc: String,
}

/// Model families whose distortion is a single mean offset large enough that
/// shipping them uncentred is a measured regression rather than a preference.
fn requires_centring(model: &str) -> bool {
    model.contains("granite")
}

impl EncoderEra {
    /// The ONLY constructor. Refuses an uncentred era for a family that must be
    /// centred. This is belt to the type system's braces: `Granite97mR2::new`
    /// cannot be called without a `Centring` in the first place, and this
    /// catches an era assembled by hand or read back from a tampered store.
    pub fn new(
        model: impl Into<String>,
        model_blake3: impl Into<String>,
        dim: u16,
        input_cap_tokens: u32,
        model_native_ctx: u32,
        pooling: Pooling,
        normalisation: Normalisation,
        producer: impl Into<String>,
        text_recipe: impl Into<String>,
        created_utc: impl Into<String>,
    ) -> std::result::Result<Self, EncodeError> {
        let model = model.into();
        if requires_centring(&model) && matches!(normalisation, Normalisation::L2Only) {
            return Err(EncodeError::UncentredForbidden(model));
        }
        Ok(EncoderEra {
            model,
            model_blake3: model_blake3.into(),
            dim,
            input_cap_tokens,
            model_native_ctx,
            pooling,
            normalisation,
            producer: producer.into(),
            text_recipe: text_recipe.into(),
            created_utc: created_utc.into(),
        })
    }

    /// THE TEXT RECIPE, in one place so the encoder and the query side cannot
    /// drift apart. A query embedded differently from the corpus is comparing
    /// two geometries and will look like a bad model rather than a bug.
    pub fn build_text(title: &str, namespace: &str, content: &str) -> String {
        format!("{title}\n{namespace}\n{content}")
    }

    pub const TEXT_RECIPE: &'static str = "title\\nnamespace\\ncontent";

    // -----------------------------------------------------------------
    // A1: the SYMMETRIC, field-prefixed recipe. Documents: `title: ..\nns: ..\ncontent: ..`;
    // queries: `query: ..`. The legacy recipe above is untouched — existing eras keep their
    // identity; this mints a NEW era id for stores encoded under the prefixed recipe, and
    // `build_query_text` is the ONLY way queries are shaped under that recipe (the two sides cannot
    // drift apart because both constructors live here, beside the const).
    // -----------------------------------------------------------------
    pub const PREFIXED_TEXT_RECIPE: &'static str = "prefixed:title/ns/content|query";

    pub fn build_doc_text_prefixed(title: &str, namespace: &str, content: &str) -> String {
        format!("title: {title}\nns: {namespace}\ncontent: {content}")
    }

    pub fn build_query_text_prefixed(query: &str) -> String {
        format!("query: {query}")
    }

    // -----------------------------------------------------------------
    // MANUAL TAGS IN THE ENCODE RECIPE. The lexical index already consumes tags as title-field
    // tokens; the DENSE arm must not silently disagree about what a node says.
    //
    // RECIPE INCLUSION IS AN ERA CHANGE, NOT A PATCH. `text_recipe` is inside
    // `canonical_identity()`, so tags can only enter the bytes a NEW recipe
    // admits. Stuffing tags into the existing recipe would feed the model
    // different bytes under the same era id -- exactly the two-producers
    // disaster this module was built to make impossible (7,063 envelope_text
    // rows indistinguishable from 54,076 index_text rows on the live store).
    // Under the legacy and prefixed recipes the dispatch below drops tags on
    // purpose: an existing era's vectors must keep meaning what they meant.
    //
    // Tag-write-triggered RE-ENCODE DETECTION (input digest beyond the era,
    // audit TFP-07/R6) is deliberately NOT here: that is P4's retrieval-input
    // contract (index/encode selection, canonical input digest, descendant
    // invalidation), owned by agent1 against stable P1/P3 contracts. This change
    // only guarantees the bytes are correct once an encode runs under the
    // tags recipe.
    // -----------------------------------------------------------------
    pub const TAGS_TEXT_RECIPE: &'static str = "title\\nnamespace\\ncontent|tags";

    /// Doc text under the tags recipe: the node's ordinary recipe text plus
    /// its manual tags, appended as one `tags:` line. Zero tags produce
    /// byte-identical text to the legacy recipe -- the recipe still mints its
    /// own era, so nothing mixes.
    pub fn build_doc_text_tags(
        title: &str,
        namespace: &str,
        content: &str,
        tags: &[String],
    ) -> String {
        if tags.is_empty() {
            return Self::build_text(title, namespace, content);
        }
        format!("{title}\n{namespace}\n{content}\ntags: {}", tags.join(" "))
    }

    /// Pure recipe selection: the env parser and the tests agree on the exact
    /// recipe strings, without either mutating process-global env.
    pub fn recipe_from_str(sel: &str) -> &'static str {
        match sel {
            "prefixed" => Self::PREFIXED_TEXT_RECIPE,
            "tags" => Self::TAGS_TEXT_RECIPE,
            "nomic" => NOMIC_TEXT_RECIPE,
            _ => Self::TEXT_RECIPE,
        }
    }

    /// A1: the recipe an encoder run minted its era with. Env-selected
    /// (`AUGMEM_TEXT_RECIPE=prefixed|tags|nomic`, legacy `SUBSTRATE_TEXT_RECIPE`),
    /// config-not-rebuild, and because `text_recipe` is inside `canonical_identity()`
    /// the selected run mints a NEW era id automatically — no store can silently mix
    /// the two, the Index MixedEra refusal and the grade-time era check both still hold.
    /// When unset and `EncoderChoice::from_env()` resolves to `Nomic` (explicit or
    /// auto-discovered), returns `NOMIC_TEXT_RECIPE` automatically.
    pub fn recipe_from_env() -> &'static str {
        if let Some(val) = env_any(&["AUGMEM_TEXT_RECIPE", "SUBSTRATE_TEXT_RECIPE"]) {
            Self::recipe_from_str(&val)
        } else if EncoderChoice::from_env() == EncoderChoice::Nomic {
            NOMIC_TEXT_RECIPE
        } else {
            Self::TEXT_RECIPE
        }
    }

    /// Dispatchers: the ONLY sanctioned ways to shape doc/query text for
    /// encoding. Both sides read the same env, so a run encodes its corpus
    /// and its queries under one recipe or refuses at the era check.
    ///
    /// The `tags` selection deliberately degrades to the legacy shape HERE:
    /// this signature has no tag list. Tags enter through
    /// `doc_text_for_node` (tagsfiles.rs), the only caller that can read the
    /// node's tag side table. Query side: a query carries no tags, so the
    /// tags-empty doc shape (`build_text`, two empty field lines) is the
    /// correct query shape under that recipe.
    pub fn doc_text(title: &str, namespace: &str, content: &str) -> String {
        match Self::recipe_from_env() {
            Self::PREFIXED_TEXT_RECIPE => {
                EncoderEra::build_doc_text_prefixed(title, namespace, content)
            }
            // N4: docs keep the A1 field shape; the child prepends the task
            // prefix. Under this recipe the two must never diverge, and the
            // sentinel for queries is the only role marker in the system.
            NOMIC_TEXT_RECIPE => EncoderEra::build_doc_text_prefixed(title, namespace, content),
            // tags recipe without a tag list is the legacy shape; see above.
            _ => EncoderEra::build_text(title, namespace, content),
        }
    }

    pub fn query_text(query: &str) -> String {
        match Self::recipe_from_env() {
            Self::PREFIXED_TEXT_RECIPE => EncoderEra::build_query_text_prefixed(query),
            // N4: the SENTINEL. The transport recognises exactly this prefix
            // and routes the line as role=query; the child re-applies
            // "search_query: " so the model bytes match the era's recipe.
            NOMIC_TEXT_RECIPE => format!("search_query: {query}"),
            // The LEGACY query shape — two empty field lines. Kept as the
            // defect control for the A1 arm; nothing else should use it.
            // Also the tags-recipe query shape: a query has no tags, and
            // `build_doc_text_tags` with no tags is byte-identical to this.
            _ => EncoderEra::build_text("", "", query),
        }
    }

    /// Re-check an era read back from disk. Called by `Index::build`, so a
    /// tampered row is caught at the point it would otherwise be served.
    pub fn validate(&self) -> std::result::Result<(), EncodeError> {
        if requires_centring(&self.model) && matches!(self.normalisation, Normalisation::L2Only) {
            return Err(EncodeError::UncentredForbidden(self.model.clone()));
        }
        Ok(())
    }

    /// The full record, as stored. Includes the run-provenance fields.
    pub fn canonical(&self) -> String {
        serde_json::to_string(self).expect("era is plain data")
    }

    /// THE IDENTITY SUBSET -- and the distinction this draws is the whole point.
    ///
    /// An era id answers exactly one question: ARE TWO VECTORS COMPARABLE? That
    /// depends on the model, its actual bytes, the dimension, the cap, the
    /// pooling, the normalisation and which text was fed in. It does NOT depend
    /// on which subcommand wrote the row or what time it was.
    ///
    /// FOUND THE HARD WAY. The first version hashed the whole
    /// record, `producer` and `created_utc` included. `created_utc` is the
    /// current epoch second, so EVERY INVOCATION MINTED A NEW ERA: `augmem
    /// encode` wrote era ed56906cf0d942f1 and `augmem query --semantic`
    /// built era 6b38e6303c75773d from the same model, same cap, same mean --
    /// and the query refused itself. The refusal was correct behaviour on a
    /// wrong definition, which is the good way round for that to fail: it
    /// stopped, loudly, instead of returning a slate nobody could have known
    /// was meaningless.
    ///
    /// `producer` and `created_utc` are still RECORDED on the era and still
    /// readable -- they are provenance. They are simply not identity. Those are
    /// different questions and the first version conflated them.
    pub fn canonical_identity(&self) -> String {
        serde_json::json!({
            "model": self.model,
            "model_blake3": self.model_blake3,
            "dim": self.dim,
            "input_cap_tokens": self.input_cap_tokens,
            "model_native_ctx": self.model_native_ctx,
            "pooling": self.pooling,
            "normalisation": self.normalisation,
            "text_recipe": self.text_recipe,
        })
        .to_string()
    }

    pub fn id(&self) -> EraId {
        let h = blake3::hash(self.canonical_identity().as_bytes());
        let mut out = [0u8; 8];
        out.copy_from_slice(&h.as_bytes()[..8]);
        EraId(out)
    }

    /// True when nothing this era encoded could have been truncated.
    pub fn cap_is_inert(&self) -> bool {
        self.input_cap_tokens >= self.model_native_ctx
    }
}

// ---------------------------------------------------------------------------
// Representation: a vector that can say what made it
// ---------------------------------------------------------------------------

/// A stored vector AND its provenance, inseparably.
///
/// Fields are private and there is no `new(bytes)`. The only ways to obtain one
/// are `Encoder::encode` (which stamps its own era) and deserialisation of a
/// row that already had one. That is the whole mechanism: "if a row can't say
/// what made it, the design is wrong" becomes "a row that can't say what made
/// it is not constructible".
#[derive(Debug, Clone, PartialEq)]
pub struct Representation {
    era: EraId,
    dim: u16,
    /// f32 little-endian, `dim` of them.
    bytes: Vec<u8>,
}

impl Representation {
    fn from_parts(era: EraId, v: &[f32]) -> Self {
        let mut bytes = Vec::with_capacity(v.len() * 4);
        for x in v {
            bytes.extend_from_slice(&x.to_le_bytes());
        }
        Representation {
            era,
            dim: v.len() as u16,
            bytes,
        }
    }

    /// NATIVE-SAVE: production constructor for the wire /save path. The vector comes from the SAME
    /// resident encoder queries use (encode_query_with_retry), so era-stamping is identical to a
    /// store built by `encode`; this only re-assembles the parts.
    pub fn from_encoder_vector(era: EraId, v: &[f32]) -> Self {
        Self::from_parts(era, v)
    }

    /// Test-only constructor. Production code obtains Representations exclusively through
    /// `Encoder::encode` (era-stamped at birth); tests need arbitrary fixtures without a live
    /// sidecar. .
    #[cfg(test)]
    pub fn test_vector(era: EraId, v: &[f32]) -> Self {
        Self::from_parts(era, v)
    }

    pub fn era(&self) -> EraId {
        self.era
    }

    pub fn dim(&self) -> u16 {
        self.dim
    }

    pub fn to_f32(&self) -> Vec<f32> {
        self.bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    }

    /// Visit the f32 values in order without allocating a Vec.
    pub fn for_each_f32(&self, mut f: impl FnMut(f32)) {
        for c in self.bytes.chunks_exact(4) {
            f(f32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        }
    }

    pub fn bytes_len(&self) -> usize {
        self.bytes.len()
    }
}

/// THE `--only-missing` PREDICATE. Does a unit whose stored vector carries
/// `have` still need encoding under era `want`?
///
/// Extracted from the CLI so it is testable, because the wrong answer here is
/// silent in both directions: too eager and an incremental encode rewrites the
/// partition it promised to leave alone; too conservative and a store keeps stale
/// vectors from a superseded model while reporting a completed encode.
///
/// `None` -- no vector at all -- needs encoding. A vector from a DIFFERENT era
/// also needs encoding: `EraId` is content-addressed over everything that
/// affects comparability, so a mismatch means the stored vector is not
/// comparable with the ones this run is producing. Only an exact match skips.
pub fn needs_encoding(have: Option<EraId>, want: EraId) -> bool {
    have != Some(want)
}

#[derive(Serialize, Deserialize)]
struct RepWire {
    /// era id, hex
    e: String,
    d: u16,
    /// base64 of f32 little-endian
    v: String,
}

impl Serialize for Representation {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        RepWire {
            e: self.era.to_string(),
            d: self.dim,
            v: b64_encode(&self.bytes),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for Representation {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let w = RepWire::deserialize(d)?;
        let era = EraId::parse(&w.e).map_err(serde::de::Error::custom)?;
        let bytes = b64_decode(&w.v).map_err(serde::de::Error::custom)?;
        if bytes.len() != w.d as usize * 4 {
            return Err(serde::de::Error::custom(format!(
                "representation claims dim {} but carries {} bytes",
                w.d,
                bytes.len()
            )));
        }
        Ok(Representation {
            era,
            dim: w.d,
            bytes,
        })
    }
}

pub fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let mut dot = 0f64;
    for i in 0..a.len().min(b.len()) {
        dot += a[i] as f64 * b[i] as f64;
    }
    dot
}

// ---------------------------------------------------------------------------
// Centring: the 384-float subtraction, as a value that cannot be forged blank
// ---------------------------------------------------------------------------

/// Why centring and not whitening. Granite's anisotropy is almost entirely ONE mean offset:
/// centring alone takes D_eff 0.893 -> 15.474 (17.32x), where full ZCA reaches 90.849. ZCA is
/// better on that statistic, and is still NOT what ships, because a 384x384 matrix is a versioned
/// artefact that drifts with the corpus and has to be refitted and re-derived across every stored
/// vector when it does. A 384-float subtraction is a constant you can print. The cheap fix buys 17x
/// of the ~102x; the expensive one buys the rest and a maintenance liability.
///
/// There is deliberately NO `Default`, NO `identity()`, NO `zeros()` and no
/// public field. `fit` refuses a degenerate mean. The only other route is
/// `load`, which reads a file some earlier `fit` wrote.
#[derive(Debug, Clone, PartialEq)]
pub struct Centring {
    mu: Vec<f32>,
    id: String,
    fit_n: u64,
}

/// Below this, the mean is an estimate of nothing. Chosen as the smallest
/// round number above the n=1,000 eval halves the geometry lane used.
pub const MIN_CENTRING_FIT_N: usize = 1_000;

impl Centring {
    /// Fit mu as the mean of L2-normalised pooled vectors, which is the
    /// convention `whiten.py`'s `Whitener` uses (`mu = F.mean(0)` over vectors
    /// that `encode()` already normalised). Matching it is what lets the
    /// published D_eff numbers describe this pipeline rather than a lookalike.
    pub fn fit(vecs: &[Vec<f32>]) -> std::result::Result<Self, EncodeError> {
        if vecs.len() < MIN_CENTRING_FIT_N {
            return Err(EncodeError::BadCentring(format!(
                "refusing to fit a mean on {} vectors; minimum is {MIN_CENTRING_FIT_N}. \
                 A mean fitted on too few rows is a random direction with a confident name.",
                vecs.len()
            )));
        }
        let dim = vecs[0].len();
        let mut mu = vec![0f64; dim];
        for v in vecs {
            if v.len() != dim {
                return Err(EncodeError::DimMismatch {
                    got: v.len(),
                    want: dim,
                });
            }
            for (i, x) in v.iter().enumerate() {
                mu[i] += *x as f64;
            }
        }
        let n = vecs.len() as f64;
        let mu: Vec<f32> = mu.into_iter().map(|s| (s / n) as f32).collect();
        let norm: f64 = mu
            .iter()
            .map(|x| (*x as f64) * (*x as f64))
            .sum::<f64>()
            .sqrt();
        if !norm.is_finite() || norm < 1e-6 {
            return Err(EncodeError::BadCentring(format!(
                "fitted mean has norm {norm:e}, which is indistinguishable from no centring \
                 at all. Refusing to hand back a Centring that does nothing."
            )));
        }
        Ok(Centring {
            id: blake3_hex_f32(&mu),
            mu,
            fit_n: vecs.len() as u64,
        })
    }

    pub fn save(&self, p: &Path) -> std::io::Result<()> {
        let body = serde_json::json!({
            "mu_id": self.id, "fit_n": self.fit_n, "dim": self.mu.len(),
            "mu_b64": b64_encode(&f32s_to_le(&self.mu)),
        });
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, serde_json::to_string_pretty(&body).unwrap())
    }

    pub fn load(p: &Path) -> std::result::Result<Self, EncodeError> {
        let s = std::fs::read_to_string(p)
            .map_err(|e| EncodeError::BadCentring(format!("{}: {e}", p.display())))?;
        let v: serde_json::Value =
            serde_json::from_str(&s).map_err(|e| EncodeError::BadCentring(e.to_string()))?;
        let raw = b64_decode(v["mu_b64"].as_str().unwrap_or_default())
            .map_err(EncodeError::BadCentring)?;
        let mu: Vec<f32> = raw
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let id = blake3_hex_f32(&mu);
        let claimed = v["mu_id"].as_str().unwrap_or_default();
        if claimed != id {
            return Err(EncodeError::BadCentring(format!(
                "mu file {} claims id {claimed} but its bytes hash to {id}",
                p.display()
            )));
        }
        Ok(Centring {
            mu,
            id,
            fit_n: v["fit_n"].as_u64().unwrap_or(0),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn fit_n(&self) -> u64 {
        self.fit_n
    }

    pub fn dim(&self) -> usize {
        self.mu.len()
    }

    /// Subtract mu, then re-L2. Exactly `Whitener.apply(E, alpha=0,
    /// center=True, renorm=True)`.
    pub fn apply(&self, v: &mut [f32]) {
        for (i, x) in v.iter_mut().enumerate() {
            *x -= self.mu[i];
        }
        let n: f64 = v
            .iter()
            .map(|x| (*x as f64) * (*x as f64))
            .sum::<f64>()
            .sqrt();
        let n = if n < 1e-12 { 1.0 } else { n };
        for x in v.iter_mut() {
            *x = (*x as f64 / n) as f32;
        }
    }

    pub fn normalisation(&self) -> Normalisation {
        Normalisation::CentredL2 {
            mu_id: self.id.clone(),
            mu_fit_n: self.fit_n,
        }
    }
}

fn f32s_to_le(v: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn blake3_hex_f32(v: &[f32]) -> String {
    blake3::hash(&f32s_to_le(v)).to_hex().to_string()
}

pub fn blake3_file_hex(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

/// THE TAG-AWARE DOC TEXT. The only sanctioned way to build a node's encoder input when manual tags
/// may participate:
///
/// * tags recipe  -> the node's text plus its manual tags (`tags:` line), so
///   a tag written through the public tool reaches the encoder and a
///   semantic query for the tag can hit.
/// * other recipes -> exactly `EncoderEra::doc_text` (which ignores tags by
///   design): an existing era's vectors must keep meaning what they meant
///   when they were written. Feeding a tagged corpus to an untagged recipe
///   under the same era id is the two-producers disaster in miniature.
///
/// An unreadable tag table degrades to no tags (the index build's rule):
/// retrieval without tags is the status quo ante, not a hidden failure.
pub fn doc_text_for_node(
    store: &crate::store::Store,
    n: &crate::node::Node,
    recipe: &'static str,
) -> String {
    if recipe != EncoderEra::TAGS_TEXT_RECIPE {
        return EncoderEra::doc_text(&n.title, &n.namespace, &n.content);
    }
    let tags = crate::tagsfiles::tags_of_node(store, n.id).unwrap_or_default();
    EncoderEra::build_doc_text_tags(&n.title, &n.namespace, &n.content, &tags)
}

// ---------------------------------------------------------------------------
// The sidecar: a child process, not a service
// ---------------------------------------------------------------------------

/// Where a model lives and how to run it. Everything here is config, which is
/// the point: swapping granite for MiniLM is a different `ModelSpec`, not a
/// different build.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    pub model: String,
    pub dir: PathBuf,
    pub onnx_rel: String,
    pub pooling: Pooling,
    pub dim: u16,
    pub native_ctx: u32,
    pub cap_tokens: u32,
    pub python: PathBuf,
    pub sidecar: PathBuf,
    pub threads: u16,
}

impl ModelSpec {
    pub fn onnx_path(&self) -> PathBuf {
        self.dir.join(&self.onnx_rel)
    }
}

pub struct Sidecar {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    dim: usize,
    pub tok_max_seen: u32,
    pub tok_sum: u64,
    pub rows: u64,
    pub encode_secs: f64,
    /// Rows whose tokenisation reached the cap and were therefore TRUNCATED.
    ///
    /// FOUND. The sidecar has counted this from the first version
    /// (`self.n_at_cap`, reported per batch as `n_at_cap`) and the Rust side
    /// simply never read the field, so `augmem encode`'s receipt reported
    /// `truncated_rows: UNKNOWN-CAP-REACHED` about a number it was being
    /// handed on every batch. Worse, it wrote that bare token UNQUOTED into
    /// the JSON receipt, so `encode.json` was not parseable and the watcher
    /// that was supposed to fill the encode report failed silently and left the
    /// section reading "the encode did not write encode.json" — which was
    /// false. A receipt that cannot say what it did is the same defect as a
    /// row that cannot say what made it.
    pub n_at_cap: u64,
}

impl Sidecar {
    pub fn spawn(spec: &ModelSpec) -> std::result::Result<Self, EncodeError> {
        let mut child = Command::new(&spec.python)
            .arg(&spec.sidecar)
            .arg(format!("--model-dir={}", spec.dir.display()))
            .arg(format!("--onnx={}", spec.onnx_rel))
            .arg(format!(
                "--pooling={}",
                match spec.pooling {
                    Pooling::Cls => "cls",
                    Pooling::Mean => "mean",
                }
            ))
            .arg(format!("--dim={}", spec.dim))
            .arg(format!("--cap={}", spec.cap_tokens))
            .arg(format!("--threads={}", spec.threads))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| EncodeError::Sidecar(format!("spawn {}: {e}", spec.python.display())))?;
        let stdin = child.stdin.take().expect("piped");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped"));
        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .map_err(|e| EncodeError::Sidecar(format!("no ready line: {e}")))?;
        let v: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| EncodeError::Protocol(format!("ready line {line:?}: {e}")))?;
        if v["ready"] != serde_json::Value::Bool(true) {
            return Err(EncodeError::Sidecar(format!(
                "sidecar did not come up: {line}"
            )));
        }
        Ok(Sidecar {
            child,
            stdin,
            stdout,
            dim: spec.dim as usize,
            tok_max_seen: 0,
            tok_sum: 0,
            rows: 0,
            encode_secs: 0.0,
            n_at_cap: 0,
        })
    }

    /// Raw L2-normalised pooled vectors. NOT centred -- the sidecar does not
    /// know how. Callers in this module are the only ones who see this, and
    /// every one of them applies a `Centring` before a `Representation` exists.
    fn embed_raw(&mut self, texts: &[&str]) -> std::result::Result<Vec<Vec<f32>>, EncodeError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let req = serde_json::json!({ "op": "encode", "texts": texts });
        writeln!(self.stdin, "{req}").map_err(|e| EncodeError::Sidecar(e.to_string()))?;
        self.stdin
            .flush()
            .map_err(|e| EncodeError::Sidecar(e.to_string()))?;

        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .map_err(|e| EncodeError::Sidecar(format!("reading header: {e}")))?;
        let h: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| EncodeError::Protocol(format!("header {line:?}: {e}")))?;
        if let Some(err) = h["error"].as_str() {
            return Err(EncodeError::Sidecar(err.to_string()));
        }
        let n = h["n"].as_u64().unwrap_or(0) as usize;
        let dim = h["dim"].as_u64().unwrap_or(0) as usize;
        let nbytes = h["bytes"].as_u64().unwrap_or(0) as usize;
        if dim != self.dim {
            return Err(EncodeError::DimMismatch {
                got: dim,
                want: self.dim,
            });
        }
        let expected_bytes = n
            .checked_mul(dim)
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| EncodeError::Protocol(format!("header overflows size for {n}x{dim}")))?;
        if nbytes != expected_bytes {
            return Err(EncodeError::Protocol(format!(
                "header says {nbytes} bytes for {n}x{dim}"
            )));
        }
        let mut raw = vec![0u8; nbytes];
        self.stdout
            .read_exact(&mut raw)
            .map_err(|e| EncodeError::Sidecar(format!("reading {nbytes} payload bytes: {e}")))?;

        self.tok_max_seen = self
            .tok_max_seen
            .max(h["tok_max"].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32);
        self.tok_sum += h["tok_sum"].as_u64().unwrap_or(0);
        self.rows += n as u64;
        self.encode_secs += h["secs"].as_f64().unwrap_or(0.0);
        self.n_at_cap += h["n_at_cap"].as_u64().unwrap_or(0);

        Ok(raw
            .chunks_exact(dim * 4)
            .map(|row| {
                row.chunks_exact(4)
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect()
            })
            .collect())
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "{{\"op\":\"quit\"}}");
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// The Encoder trait, and the two implementations whose CONSTRUCTORS carry the
// guarantee
// ---------------------------------------------------------------------------

pub trait Encoder: Send {
    fn era(&self) -> &EncoderEra;
    fn era_id(&self) -> EraId {
        self.era().id()
    }
    /// The only source of `Representation` in the program.
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError>;
    /// Throughput and truncation telemetry, for the mechanism report.
    fn stats(&self) -> EncStats;
}

/// WAS A BARE 4-TUPLE until a later revision. Two of its four members were `u64`
/// counts with no names at the call site, which is how `tok_sum` and `rows`
/// get swapped by an edit that reads correctly. Naming them also made room for
/// `n_at_cap` without a silent arity change.
#[derive(Debug, Clone, Copy, Default)]
pub struct EncStats {
    pub rows: u64,
    pub encode_secs: f64,
    pub tok_max_seen: u32,
    pub tok_sum: u64,
    /// Rows that reached the cap and were truncated. KNOWN, not inferred.
    pub n_at_cap: u64,
}

/// Private on purpose. `Seam` is the shared machinery; it is NOT constructible
/// from outside this module, so the only doors into an encoder are the two
/// public constructors below, and one of them demands a `Centring` by value.
struct Seam {
    sidecar: Sidecar,
    era: EncoderEra,
    era_id: EraId,
    centring: Option<Centring>,
}

impl Seam {
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        let mut raw = self.sidecar.embed_raw(texts)?;
        for v in raw.iter_mut() {
            if let Some(c) = &self.centring {
                c.apply(v);
            }
        }
        Ok(raw
            .iter()
            .map(|v| Representation::from_parts(self.era_id, v))
            .collect())
    }
}

/// THE DEFAULT. `centring` is `Centring`, not `Option<Centring>`, and that is
/// the entire enforcement mechanism: there is no value of type `Centring` that
/// means "none", so there is no call to this function that yields an uncentred
/// granite encoder, so there is no uncentred granite `Representation` anywhere
/// downstream. Not a default someone can override. Not a warning. Unrepresentable.
pub struct Granite97mR2(Seam);

impl Granite97mR2 {
    pub fn new(
        spec: &ModelSpec,
        centring: Centring,
        producer: &str,
        now_utc: &str,
    ) -> std::result::Result<Self, EncodeError> {
        if centring.dim() != spec.dim as usize {
            return Err(EncodeError::DimMismatch {
                got: centring.dim(),
                want: spec.dim as usize,
            });
        }
        let hash = blake3_file_hex(&spec.onnx_path()).map_err(|e| {
            EncodeError::Sidecar(format!("hashing {}: {e}", spec.onnx_path().display()))
        })?;
        let era = EncoderEra::new(
            spec.model.clone(),
            hash,
            spec.dim,
            spec.cap_tokens,
            spec.native_ctx,
            spec.pooling,
            centring.normalisation(),
            producer,
            EncoderEra::recipe_from_env(),
            now_utc,
        )?;
        let era_id = era.id();
        Ok(Granite97mR2(Seam {
            sidecar: Sidecar::spawn(spec)?,
            era,
            era_id,
            centring: Some(centring),
        }))
    }
}

impl Encoder for Granite97mR2 {
    fn era(&self) -> &EncoderEra {
        &self.0.era
    }
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        self.0.encode(texts)
    }
    fn stats(&self) -> EncStats {
        let s = &self.0.sidecar;
        EncStats {
            rows: s.rows,
            encode_secs: s.encode_secs,
            tok_max_seen: s.tok_max_seen,
            tok_sum: s.tok_sum,
            n_at_cap: s.n_at_cap,
        }
    }
}

/// THE MINILM ERA, MINTED IN ONE PLACE. The sidecar-backed `MiniLmL6` and the native-binary-backed
/// `NativeMiniLm` MUST mint byte-identical eras or era-skip breaks and a 655k re-encode follows.
/// Everything that feeds `canonical_identity()` -- model, model_blake3, dim, cap, ctx, pooling,
/// normalisation, text_recipe -- is derived here from the SAME `ModelSpec` (`EncoderChoice::Native`
/// maps to the identical MiniLM spec), so the two transports cannot drift apart by construction.
/// `producer` and `created_utc` are provenance-only and deliberately differ.
fn minilm_era(
    spec: &ModelSpec,
    centring: Option<&Centring>,
    producer: &str,
    now_utc: &str,
) -> std::result::Result<EncoderEra, EncodeError> {
    let hash = blake3_file_hex(&spec.onnx_path()).map_err(|e| {
        EncodeError::Sidecar(format!("hashing {}: {e}", spec.onnx_path().display()))
    })?;
    let norm = match centring {
        Some(c) => c.normalisation(),
        None => Normalisation::L2Only,
    };
    EncoderEra::new(
        spec.model.clone(),
        hash,
        spec.dim,
        spec.cap_tokens,
        spec.native_ctx,
        spec.pooling,
        norm,
        producer,
        EncoderEra::recipe_from_env(),
        now_utc,
    )
}

/// THE FALLBACK, behind config. MiniLM's centring gain is 1.54x, not 17x, so
/// centring is genuinely optional here and the `Option` is honest rather than
/// lax. Kept wired and kept tested so that reverting is a config change and not
/// a rebuild -- which is the seam earning its keep, and the reason the granite
/// licence question below is survivable.
pub struct MiniLmL6(Seam);

impl MiniLmL6 {
    pub fn new(
        spec: &ModelSpec,
        centring: Option<Centring>,
        producer: &str,
        now_utc: &str,
    ) -> std::result::Result<Self, EncodeError> {
        let era = minilm_era(spec, centring.as_ref(), producer, now_utc)?;
        let era_id = era.id();
        Ok(MiniLmL6(Seam {
            sidecar: Sidecar::spawn(spec)?,
            era,
            era_id,
            centring,
        }))
    }
}

impl Encoder for MiniLmL6 {
    fn era(&self) -> &EncoderEra {
        &self.0.era
    }
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        self.0.encode(texts)
    }
    fn stats(&self) -> EncStats {
        let s = &self.0.sidecar;
        EncStats {
            rows: s.rows,
            encode_secs: s.encode_secs,
            tok_max_seen: s.tok_max_seen,
            tok_sum: s.tok_sum,
            n_at_cap: s.n_at_cap,
        }
    }
}

/// A THIRD IMPLEMENTATION, WITH NO MODEL AT ALL.
///
/// Vectors are a deterministic hash of the text: identical text gives an
/// identical vector, different text gives an effectively orthogonal one. It has
/// no semantics whatsoever and is useless for retrieval quality.
///
/// It exists for two reasons, and neither is padding. First, the retrieval
/// PLUMBING -- rank chunks, dedup to parents, refuse a mixed era, count
/// coverage -- is logic that should be tested without a 390 MB ONNX file and 8
/// CPU threads being present, so `selftest` can prove it anywhere, every run,
/// in milliseconds. Second, it is the cheapest possible evidence that the seam
/// is a real seam: a claim that the model is swappable is worth exactly as much
/// as the number of models that have actually been swapped in, and this is the
/// third.
///
/// NOT reachable from `EncoderChoice`, so it cannot be configured into a real
/// store by accident, and its era names itself so a row it wrote is obvious.
pub struct HashEncoder {
    era: EncoderEra,
    era_id: EraId,
    dim: usize,
    rows: u64,
}

impl HashEncoder {
    pub fn new(dim: usize) -> Self {
        let era = EncoderEra::new(
            "test/hash-encoder-NOT-A-MODEL",
            "n/a",
            dim as u16,
            u32::MAX,
            u32::MAX,
            Pooling::Cls,
            Normalisation::L2Only,
            "augmem selftest",
            EncoderEra::TEXT_RECIPE,
            "epoch:0",
        )
        .expect("the hash encoder is not a granite");
        let era_id = era.id();
        HashEncoder {
            era,
            era_id,
            dim,
            rows: 0,
        }
    }

    /// A distinct era with the same behaviour, for exercising the mixed-era
    /// refusal -- which otherwise could only be tested by having two models.
    /// Varies an IDENTITY field (the cap), not a provenance field. Changing
    /// `producer` here would no longer mint a new era -- which is the whole
    /// point of the identity/provenance split -- and the mixed-era test would
    /// have silently stopped testing anything.
    pub fn new_other_era(dim: usize) -> Self {
        let mut e = Self::new(dim);
        e.era.input_cap_tokens = 4096;
        e.era_id = e.era.id();
        e
    }
}

impl Encoder for HashEncoder {
    fn era(&self) -> &EncoderEra {
        &self.era
    }
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        let mut out = Vec::with_capacity(texts.len());
        for t in texts {
            let mut v = vec![0f32; self.dim];
            // Expand blake3 into `dim` floats by hashing (text, block) pairs.
            let mut i = 0;
            let mut block = 0u32;
            while i < self.dim {
                let mut h = blake3::Hasher::new();
                h.update(t.as_bytes());
                h.update(&block.to_le_bytes());
                for c in h.finalize().as_bytes().chunks_exact(4) {
                    if i >= self.dim {
                        break;
                    }
                    let u = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                    v[i] = (u as f64 / u32::MAX as f64) as f32 - 0.5;
                    i += 1;
                }
                block += 1;
            }
            let n: f64 = v
                .iter()
                .map(|x| (*x as f64) * (*x as f64))
                .sum::<f64>()
                .sqrt();
            for x in v.iter_mut() {
                *x = (*x as f64 / n.max(1e-12)) as f32;
            }
            self.rows += 1;
            out.push(Representation::from_parts(self.era_id, &v));
        }
        Ok(out)
    }
    fn stats(&self) -> EncStats {
        // No model, no tokenizer, therefore no cap and NOTHING TO TRUNCATE.
        // n_at_cap = 0 here is a fact about this encoder, not a missing value.
        EncStats {
            rows: self.rows,
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Config: which model, chosen at run time
// ---------------------------------------------------------------------------

pub const MODELS_ROOT: &str = "models";
pub const DEFAULT_PYTHON: &str = "/var/lib/augmem/models/.venv/bin/python";
pub const DEFAULT_SIDECAR: &str = "/var/lib/augmem/base/engine/encoder/encode_sidecar.py";
pub const DEFAULT_MU: &str = "/var/lib/augmem/models/gran97/mu.ambient.json";

/// Licence note for the granite R2 encoder. The IBM model card for `granite-embedding-97m-multilingual-r2`
/// (checked 2026-12-05) declares Apache-2.0 and a 180K-token tokenizer derived from the GPT-OSS
/// tokenizer (Apache-2.0); the larger 311M sibling uses a 262K-token tokenizer derived from Gemma 3,
/// which is subject to the Gemma Terms of Use. Check the card for the exact checkpoint you load.
/// Other encoders are selectable (for example `SUBSTRATE_ENCODER=nomic`, see MODELS.md, or `minilm`);
/// changing encoder is a configuration change plus a re-encode of the store.
pub const BLOCKER_ENC_LICENCE: &str =
    "ENCODER-LICENCE-NOTE: confirm the model and tokenizer licences of the granite checkpoint you load \
     (the 97M card declares Apache-2.0 with a GPT-OSS-derived tokenizer; the 311M sibling's \
     Gemma-derived tokenizer is under the Gemma Terms of Use). Alternatives: AUGMEM_ENCODER=nomic or minilm.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderChoice {
    /// granite-embedding-97m-multilingual-r2, centred. The engine default when `SUBSTRATE_ENCODER` is unset (the Python client selects `nomic`).
    Granite,
    /// all-MiniLM-L6-v2 at cap 256. The fallback.
    MiniLm,
    /// N2: all-MiniLM-L6-v2 via the NATIVE candle binary (`SUBSTRATE_NATIVE_ENCODER`, default the
    /// encoder-lab build) instead of the Python sidecar. Same model, same cap, same pooling, same
    /// normalisation, therefore THE SAME ERA ID BY CONSTRUCTION -- see `minilm_era`. Era-skip
    /// treats native-written and sidecar-written rows as one era, which is the entire point of the
    /// graft: swapping transport must not mint a new era and force a 655k re-encode.
    Native,
    /// N4: nomic-embed-text-v1.5, 768-d, through the SAME native binary's `encode-nomic` serving
    /// mode (task-prefixed, adapter optional). A DIFFERENT MODEL, therefore a different era by
    /// construction -- no graft, no shared rows with any MiniLM era. era fields: cap 512 (measured, not the advertised 8192), masked mean-pool, L2-only
    /// (centring is mandatory for granite alone), task prefixes applied by the child per line role.
    Nomic,
    /// No encoder. What v2 was before today.
    None,
}

/// Return the first non-empty environment variable from `names`.
/// Allows `AUGMEM_*` primary names while keeping legacy names silently compatible.
pub fn env_any(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(v) = std::env::var(name) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Read `AUGMEM_<suffix>` first, falling back silently to the legacy env prefix
/// for backward compatibility without surfacing legacy names in user output.
pub(crate) fn env_augmem_or_legacy(suffix: &str) -> Option<String> {
    let primary = format!("AUGMEM_{suffix}");
    if let Ok(v) = std::env::var(&primary) {
        if !v.is_empty() {
            return Some(v);
        }
    }
    let legacy = format!("SUBSTRATE_{suffix}");
    std::env::var(&legacy).ok().filter(|v| !v.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredNomic {
    pub dir: PathBuf,
    pub weights: PathBuf,
    pub tokenizer: PathBuf,
}

fn discover_nomic_in_roots(roots: &[PathBuf]) -> Option<DiscoveredNomic> {
    for root in roots {
        let dir = root.join("nomic-embed-text-v1.5");
        let weights = dir.join("model.safetensors");
        let tokenizer = dir.join("tokenizer.json");
        if weights.is_file() && tokenizer.is_file() {
            return Some(DiscoveredNomic {
                dir,
                weights,
                tokenizer,
            });
        }
    }
    None
}

/// Auto-discover local `nomic-embed-text-v1.5` weights under:
/// `[$AUGMEM_MODELS, <exe_dir>/models, ./models, ~/.augmem/models]`.
pub fn discover_nomic_models() -> Option<DiscoveredNomic> {
    let mut roots: Vec<PathBuf> = Vec::with_capacity(4);
    if let Some(dir) = env_any(&["AUGMEM_MODELS"]) {
        roots.push(PathBuf::from(dir));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            roots.push(parent.join("models"));
        }
    }
    roots.push(PathBuf::from("models"));
    if let Some(home) = env_any(&["HOME", "USERPROFILE"]) {
        roots.push(PathBuf::from(home).join(".augmem").join("models"));
    }
    discover_nomic_in_roots(&roots)
}

pub fn resolve_nomic_weights() -> String {
    if let Some(p) = env_any(&[
        "AUGMEM_MODEL_PATH",
        "AUGMEM_NATIVE_WEIGHTS",
        "SUBSTRATE_NATIVE_WEIGHTS",
    ]) {
        return p;
    }
    if let Some(found) = discover_nomic_models() {
        return found.weights.to_string_lossy().into_owned();
    }
    NOMIC_WEIGHTS.into()
}

pub fn resolve_nomic_tokenizer() -> String {
    if let Some(p) = env_any(&[
        "AUGMEM_TOKENIZER_PATH",
        "AUGMEM_NATIVE_TOKENIZER",
        "SUBSTRATE_NATIVE_TOKENIZER",
    ]) {
        return p;
    }
    if let Some(found) = discover_nomic_models() {
        return found.tokenizer.to_string_lossy().into_owned();
    }
    NOMIC_TOKENIZER.into()
}

/// Auto-discover the bundled Nomic LoRA adapter (`augmem-t11-adapter.safetensors`)
/// unless explicitly disabled (`AUGMEM_NO_ADAPTER=1`) or overridden via
/// `AUGMEM_NOMIC_ADAPTER` / `NOMIC_ADAPTER`. Refuses symlinked adapter files.
pub fn resolve_nomic_adapter() -> Option<PathBuf> {
    if let Some(off) = env_any(&["AUGMEM_NO_ADAPTER"]) {
        if matches!(
            off.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ) {
            return None;
        }
    }
    if let Some(explicit) = env_any(&["AUGMEM_NOMIC_ADAPTER", "NOMIC_ADAPTER"]) {
        let path = PathBuf::from(explicit);
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_file() && meta.len() > 0 {
                return Some(path);
            }
        }
        return None;
    }
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(6);
    if let Some(dir) = env_any(&["AUGMEM_MODELS"]) {
        let base = PathBuf::from(dir);
        candidates.push(base.join("adapters").join("augmem-t11-adapter.safetensors"));
        if let Some(parent) = base.parent() {
            candidates.push(
                parent
                    .join("adapters")
                    .join("augmem-t11-adapter.safetensors"),
            );
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(
                parent
                    .join("adapters")
                    .join("augmem-t11-adapter.safetensors"),
            );
        }
    }
    candidates.push(PathBuf::from("adapters").join("augmem-t11-adapter.safetensors"));
    if let Some(home) = env_any(&["HOME", "USERPROFILE"]) {
        let aug_home = PathBuf::from(home).join(".augmem");
        candidates.push(
            aug_home
                .join("adapters")
                .join("augmem-t11-adapter.safetensors"),
        );
        candidates.push(
            aug_home
                .join("models")
                .join("adapters")
                .join("augmem-t11-adapter.safetensors"),
        );
    }
    for cand in candidates {
        if let Ok(meta) = std::fs::symlink_metadata(&cand) {
            if meta.file_type().is_file() && meta.len() > 0 {
                return Some(cand);
            }
        }
    }
    None
}

pub fn resolve_nomic_transport() -> String {
    if let Some(t) = env_any(&["AUGMEM_NOMIC_TRANSPORT", "SUBSTRATE_NOMIC_TRANSPORT"]) {
        return t;
    }
    if cfg!(feature = "native-nomic")
        && (discover_nomic_models().is_some()
            || env_any(&[
                "AUGMEM_MODEL_PATH",
                "AUGMEM_NATIVE_WEIGHTS",
                "AUGMEM_ENCODER",
            ])
            .is_some())
    {
        return "inprocess".into();
    }
    "child".into()
}

impl EncoderChoice {
    pub fn from_env() -> Self {
        match env_any(&["AUGMEM_ENCODER", "SUBSTRATE_ENCODER"]) {
            None => {
                if cfg!(feature = "native-nomic") && discover_nomic_models().is_some() {
                    EncoderChoice::Nomic
                } else {
                    EncoderChoice::Granite
                }
            }
            Some(val) => match val.as_str() {
                "granite" | "default" => EncoderChoice::Granite,
                "minilm" => EncoderChoice::MiniLm,
                "native" => EncoderChoice::Native,
                "nomic" => EncoderChoice::Nomic,
                "none" | "off" => EncoderChoice::None,
                other => {
                    eprintln!("AUGMEM_ENCODER={other:?} is not a known choice; using granite");
                    EncoderChoice::Granite
                }
            },
        }
    }

    pub fn spec(&self) -> Option<ModelSpec> {
        let threads: u16 = env_any(&["AUGMEM_ENCODER_THREADS", "SUBSTRATE_ENCODER_THREADS"])
            .and_then(|s| s.parse().ok())
            .unwrap_or(6);
        let python = PathBuf::from(
            env_any(&["AUGMEM_ENCODER_PYTHON", "SUBSTRATE_ENCODER_PYTHON"])
                .unwrap_or_else(|| DEFAULT_PYTHON.into()),
        );
        let sidecar = PathBuf::from(
            env_any(&["AUGMEM_ENCODER_SIDECAR", "SUBSTRATE_ENCODER_SIDECAR"])
                .unwrap_or_else(|| DEFAULT_SIDECAR.into()),
        );
        let dim_override: Option<u16> = env_any(&["AUGMEM_DIM"]).and_then(|s| s.parse().ok());
        match self {
            // THE CAP IS SET FROM A MEASUREMENT OF THIS CORPUS, NOT FROM THE
            // MODEL'S ADVERTISED CONTEXT, and the first attempt to do otherwise
            // is why.
            //
            // Setting cap = native_ctx = 32768 looked free: `cap_is_inert()`
            // returned true, nothing could ever be truncated, and the whole
            // truncation question went away. It ran for twenty minutes and then
            // asked onnxruntime for a 490,851,042,048-byte buffer. ModernBERT's
            // global attention is O(L^2) per head, so a 32k window is not a free
            // option you decline to use -- it is a loaded gun the corpus gets to
            // fire. (The sidecar now bounds attention memory independently, so
            // this cap is a corpus judgement rather than the only thing standing
            // between the host and an OOM.)
            //
            // MEASURED, granite tokens over all 59,504 v2 scoring units:
            //     mean 320.8  p50 294  p90 473  p99 871  p99.9 1465  max 25,281
            //     >512: 4,488 (7.54%)   >1024: 328 (0.55%)   >2048: 6 (0.010%)
            // 2048 is the next power of two above p99.9 and truncates SIX rows
            // out of 59,504. Those six are not prose: v2 chunks at 126
            // WHITESPACE tokens, which does not bound encoder tokens at all when
            // a single "token" is a 100 KB unbroken JSON payload. That mismatch
            // is the finding, and it is the thing `chunk.rs` told the next agent
            // to go and measure once an encoder existed. It now has been.
            //
            // For scale against what this replaces: the live path's 128-wordpiece
            // cap truncated 96.7% of tokens. This truncates 0.010% of rows.
            EncoderChoice::Granite => Some(ModelSpec {
                model: "ibm-granite/granite-embedding-97m-multilingual-r2".into(),
                dir: PathBuf::from(MODELS_ROOT).join("gran97"),
                onnx_rel: "onnx/model.onnx".into(),
                pooling: Pooling::Cls,
                dim: dim_override.unwrap_or(384),
                native_ctx: 32768,
                cap_tokens: 2048,
                python,
                sidecar,
                threads,
            }),
            EncoderChoice::MiniLm | EncoderChoice::Native => Some(ModelSpec {
                model: "sentence-transformers/all-MiniLM-L6-v2".into(),
                dir: PathBuf::from("models/all-MiniLM-L6-v2-onnx"),
                onnx_rel: "model.onnx".into(),
                pooling: Pooling::Mean,
                dim: dim_override.unwrap_or(384),
                native_ctx: 512,
                // 256 is the peak of the measured cap sweep -- D_eff 2.947 at
                // 128, 4.308 at 256, 3.493 at 512. Longer is NOT better here.
                cap_tokens: 256,
                python,
                sidecar,
                threads,
            }),
            EncoderChoice::Nomic => Some(ModelSpec {
                model: "nomic-ai/nomic-embed-text-v1.5".into(),
                // An absolute onnx_rel overrides dir in Path::join. Bind the
                // era to the very same asset passed to the runtime.
                dir: PathBuf::new(),
                onnx_rel: resolve_nomic_weights(),
                pooling: Pooling::Mean,
                dim: dim_override.unwrap_or(768),
                native_ctx: 8192,
                // 512 = the MEASURED setting of the sealed instrument (the
                // staged record's explicit instruction: do NOT label 8192).
                cap_tokens: 512,
                python,
                sidecar,
                threads,
            }),
            EncoderChoice::None => None,
        }
    }
}

pub fn mu_path() -> PathBuf {
    PathBuf::from(
        env_any(&["AUGMEM_ENCODER_MU", "SUBSTRATE_ENCODER_MU"])
            .unwrap_or_else(|| DEFAULT_MU.into()),
    )
}

// ---------------------------------------------------------------------------
// N2: the native transport -- same era, same seam, no Python.
// ---------------------------------------------------------------------------

/// Where the native binary lives.
pub const DEFAULT_NATIVE_ENCODER: &str =
    "/var/lib/augmem/lab/encoder-lab/candle/target/release/native-encoder";

/// The candle `native-encoder` as a long-lived child process. NOT the sidecar's
/// framed protocol: the binary is a line-stream -- it reads one JSONL request
/// line per input line and writes one JSONL response line per output line,
/// flushing per line, so a single child serves every batch of the run.
///
/// The ERA is minted by `minilm_era`, the same helper `MiniLmL6` uses, over the
/// same `ModelSpec`: `EncoderChoice::Native` and `EncoderChoice::MiniLm`
/// therefore produce IDENTICAL `EraId`s and `--only-missing` treats rows written
/// by either transport as one era. That is the graft's contract -- a transport
/// swap must not look like a model change.
pub struct NativeMiniLm {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    era: EncoderEra,
    era_id: EraId,
    centring: Option<Centring>,
    dim: usize,
    stats: EncStats,
}

impl NativeMiniLm {
    pub fn new(
        spec: &ModelSpec,
        centring: Option<Centring>,
        producer: &str,
        now_utc: &str,
    ) -> std::result::Result<Self, EncodeError> {
        if let Some(c) = &centring {
            if c.dim() != spec.dim as usize {
                return Err(EncodeError::DimMismatch {
                    got: c.dim(),
                    want: spec.dim as usize,
                });
            }
        }
        // The era is minted from the SAME spec+centring the sidecar arm uses --
        // that is the whole graft. Only `producer` (provenance) says "native".
        let era = minilm_era(spec, centring.as_ref(), producer, now_utc)?;
        let era_id = era.id();
        let bin = env_any(&["AUGMEM_NATIVE_ENCODER", "SUBSTRATE_NATIVE_ENCODER"])
            .unwrap_or_else(|| DEFAULT_NATIVE_ENCODER.into());
        let mut cmd = Command::new(&bin);
        cmd.arg("encode")
            .env("CAP", spec.cap_tokens.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(w) = env_any(&[
            "AUGMEM_MODEL_PATH",
            "AUGMEM_NATIVE_WEIGHTS",
            "SUBSTRATE_NATIVE_WEIGHTS",
        ]) {
            cmd.arg(w);
            if let Some(t) = env_any(&[
                "AUGMEM_TOKENIZER_PATH",
                "AUGMEM_NATIVE_TOKENIZER",
                "SUBSTRATE_NATIVE_TOKENIZER",
            ]) {
                cmd.arg(t);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| EncodeError::Sidecar(format!("spawn native encoder {bin}: {e}")))?;
        let stdin = child.stdin.take().expect("piped");
        let stdout = BufReader::new(child.stdout.take().expect("piped"));
        Ok(NativeMiniLm {
            child,
            stdin: Some(stdin),
            stdout,
            era,
            era_id,
            centring,
            dim: spec.dim as usize,
            stats: EncStats::default(),
        })
    }

    /// One request line in, one response line out. Errors if the child died
    /// (EOF on stdout) -- a transport that cannot say what it did is the same
    /// defect as a receipt that cannot.
    fn exchange(&mut self, texts: &[&str]) -> std::result::Result<Vec<Vec<f32>>, EncodeError> {
        let t0 = std::time::Instant::now();
        // DEADLOCK FIX: writing ALL request lines before reading ANY response deadlocks at batch >=
        // ~9 — each response line is ~8KB (768 f32), the 64KB stdout pipe fills after ~8, the child
        // blocks in pipe_write, the engine is still blocked writing stdin: mutual hang, wchar
        // frozen at 64975 (measured twice on the lab encode). Fix: hand the request lines to a
        // writer thread so the engine reads responses WHILE the child consumes requests. Line-per-
        // line protocol otherwise unchanged.
        let reqs: Vec<String> = texts
            .iter()
            .enumerate()
            .map(|(i, t)| {
                // BYTE-CAP: LME-class corpora carry rare multi-MB turns. The native encoder
                // tokenizes the WHOLE text before capping at 512 tokens, so one ~30MB turn costs
                // 30+ min of CPU and looks like a pipe wedge (measured twice: encode frozen at unit
                // 1081, child 29min CPU, 0 rows committed). The 512-token cap only ever reads
                // ~2-6KB of text, so a 128KB byte cap cannot change any vector — it only bounds
                // tokenize time. Truncate on a UTF-8 char boundary.
                const MAX_BYTES: usize = 128 * 1024;
                let t = if t.len() > MAX_BYTES {
                    let mut end = MAX_BYTES;
                    while end > 0 && !t.is_char_boundary(end) {
                        end -= 1;
                    }
                    &t[..end]
                } else {
                    *t
                };
                serde_json::json!({ "id": i, "text": t }).to_string()
            })
            .collect();
        let writer = {
            // ChildStdin is not Cloneable; take() it and hand ownership to the
            // writer thread. exchange() may never touch self.stdin after this
            // (the child is line-fed exclusively by the thread).
            let mut stdin = self.stdin.take().expect("native stdin already taken");
            std::thread::spawn(move || {
                use std::io::Write;
                for r in &reqs {
                    if writeln!(stdin, "{r}").is_err() {
                        break;
                    }
                }
                let _ = stdin.flush();
            })
        };
        let mut out = Vec::with_capacity(texts.len());
        for _ in 0..texts.len() {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| EncodeError::Sidecar(format!("native stdout: {e}")))?;
            if n == 0 {
                return Err(EncodeError::Sidecar(
                    "native encoder closed its stdout mid-batch".into(),
                ));
            }
            let v: serde_json::Value = serde_json::from_str(line.trim())
                .map_err(|e| EncodeError::Protocol(format!("native line {line:?}: {e}")))?;
            let vec: Vec<f32> = serde_json::from_value(
                v.get("vec")
                    .cloned()
                    .ok_or_else(|| EncodeError::Protocol(format!("no vec: {line:?}")))?,
            )
            .map_err(|e| EncodeError::Protocol(format!("vec: {e}")))?;
            if vec.len() != self.dim {
                return Err(EncodeError::DimMismatch {
                    got: vec.len(),
                    want: self.dim,
                });
            }
            let tok = v["tok"].as_u64().unwrap_or(0);
            self.stats.tok_sum += tok;
            self.stats.tok_max_seen = self.stats.tok_max_seen.max(tok as u32);
            if v["at_cap"].as_bool().unwrap_or(false) {
                self.stats.n_at_cap += 1;
            }
            out.push(vec);
        }
        // Reap the writer thread. A panic or early break here means the child
        // stopped accepting; surface it rather than silently losing rows.
        if writer.join().is_err() {
            return Err(EncodeError::Sidecar(
                "native stdin writer thread failed mid-batch".into(),
            ));
        }
        self.stats.rows += texts.len() as u64;
        self.stats.encode_secs += t0.elapsed().as_secs_f64();
        Ok(out)
    }
}

impl Drop for NativeMiniLm {
    fn drop(&mut self) {
        // No quit op in the binary: dropping stdin gives it EOF, which ends its
        // read loop. Kill first so drop never blocks on a wedged child.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Encoder for NativeMiniLm {
    fn era(&self) -> &EncoderEra {
        &self.era
    }
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let mut raw = self.exchange(texts)?;
        for v in raw.iter_mut() {
            if let Some(c) = &self.centring {
                c.apply(v);
            }
        }
        Ok(raw
            .iter()
            .map(|v| Representation::from_parts(self.era_id, v))
            .collect())
    }
    fn stats(&self) -> EncStats {
        self.stats
    }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// N4: the nomic transport. Same child binary as NativeMiniLm, but the `encode-nomic` serving mode:
// 768-d, task-prefixed -- the child prepends "search_document: " to every line by default and
// "search_query: " to lines carrying {"role":"query"}; the optional dense adapter is fused in-child
// via NOMIC_ADAPTER (strict tensors, scale 0.5).
//
// The engine side is role-blind (the Encoder trait has one encode()), so the
// ONE convention keeping the asymmetric prefixes honest is a SENTINEL:
// `query_text()` under the nomic recipe returns "search_query: {q}", and the
// transport strips exactly that prefix while sending the line WITH
// role=query. Final bytes fed to the model are therefore "search_query: {q}"
// -- byte-identical to the sealed instrument's measured query recipe -- while
// docs flow through doc_text_for_node's nomic shape and get the child's
// document prefix. Recipe is era-bound and env-independent: NomicChild::new
// REFUSES to mint if SUBSTRATE_TEXT_RECIPE is not "nomic", so an unset env
// can never write legacy-shaped bytes under a nomic-recipe era.
// ---------------------------------------------------------------------------

pub const NOMIC_WEIGHTS: &str = "models/nomic-embed-text-v1.5/model.safetensors";
pub const NOMIC_TOKENIZER: &str = "models/nomic-embed-text-v1.5/tokenizer.json";

/// Era-side adapter identity: when NOMIC_ADAPTER is set, its blake3 is folded
/// into model_blake3 alongside the base weights hash. A stock era and a
/// stock+adapter era are DIFFERENT eras and must never share vectors (staged
/// record rule); folding the hash in makes the era id say so arithmetically.
pub fn nomic_model_blake3(base: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(base.as_bytes());
    if let Some(ap) = resolve_nomic_adapter() {
        let ah = blake3_file_hex(&ap).unwrap_or_else(|_| "ADAPTER-UNREADABLE".into());
        h.update(ah.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

/// The full recorded recipe: task prefixes (applied by the child per role)
/// over the A1 field shape for docs, raw query under search_query:. Determined
/// by the era alone; SUBSTRATE_TEXT_RECIPE=nomic selects the same string for
/// the text builders, and the constructor below enforces the match.
pub const NOMIC_TEXT_RECIPE: &str = "nomic-task-prefixed:search_document|search_query+A1-fields";

struct RecentQueryVector {
    key: blake3::Hash,
    finished: std::time::Instant,
    repr: Representation,
    tokens: u64,
    at_cap: u64,
}

pub struct NomicChild {
    reuse_queries: bool,
    recent_query: Option<RecentQueryVector>,
    child: std::process::Child,
    /// PERSISTENT WRITER: one long-lived feeder thread owns the child's stdin for the process
    /// lifetime. Per-batch take() drops ChildStdin when the batch thread ends -- which CLOSES the
    /// pipe, so the second exchange() finds None and panics (measured: "nomic stdin already taken"
    /// on batch 2). A channel keeps the pipe open forever.
    stdin_tx: Option<std::sync::mpsc::Sender<Vec<String>>>,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    era: EncoderEra,
    era_id: EraId,
    dim: usize,
    stats: EncStats,
    // Any partial/invalid exchange makes positional stream alignment untrustworthy.
    poisoned: bool,
}

fn nomic_era(
    spec: &ModelSpec,
    producer: &str,
    now_utc: &str,
) -> std::result::Result<EncoderEra, EncodeError> {
    let base_hash = blake3_file_hex(&spec.onnx_path()).map_err(|e| {
        EncodeError::Sidecar(format!("hashing {}: {e}", spec.onnx_path().display()))
    })?;
    let era = EncoderEra::new(
        spec.model.clone(),
        nomic_model_blake3(&base_hash),
        spec.dim,
        spec.cap_tokens,
        spec.native_ctx,
        spec.pooling,
        Normalisation::L2Only,
        producer,
        NOMIC_TEXT_RECIPE,
        now_utc,
    )?;
    Ok(era)
}

// Use the same identity as the encoder, without loading model weights into a runtime.
pub fn configured_era() -> Option<EraId> {
    let choice = EncoderChoice::from_env();
    if choice == EncoderChoice::Nomic {
        let spec = choice.spec()?;
        return nomic_era(&spec, "board", "epoch:0")
            .ok()
            .map(|era| era.id());
    }
    open_encoder(choice, "board", "epoch:0")
        .ok()
        .flatten()
        .map(|enc| enc.era_id())
}

impl NomicChild {
    /// TEST SEAM (cfg(test) only): wrap an already-built Command (a protocol
    /// fake, never a model) in the SAME struct + persistent writer thread
    /// `new` builds, so exchange() runs against real OS pipes.
    #[cfg(test)]
    pub(crate) fn spawn_for_test(
        mut cmd: std::process::Command,
        dim: usize,
    ) -> std::result::Result<Self, EncodeError> {
        let era = EncoderEra::new(
            "test/nomic-fake",
            "fake",
            dim as u16,
            256,
            512,
            Pooling::Mean,
            Normalisation::L2Only,
            "test",
            NOMIC_TEXT_RECIPE,
            "epoch:0",
        )?;
        let era_id = era.id();
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| EncodeError::Sidecar(format!("spawn test child: {e}")))?;
        let mut stdin = child.stdin.take().expect("piped");
        let stdout = std::io::BufReader::new(child.stdout.take().expect("piped"));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<String>>();
        std::thread::spawn(move || {
            use std::io::Write;
            while let Ok(batch) = rx.recv() {
                for r in &batch {
                    if writeln!(stdin, "{r}").is_err() {
                        return;
                    }
                }
                if stdin.flush().is_err() {
                    return;
                }
            }
        });
        Ok(NomicChild {
            child,
            stdin_tx: Some(tx),
            stdout,
            era,
            era_id,
            dim,
            stats: EncStats::default(),
            reuse_queries: false,
            recent_query: None,
            poisoned: false,
        })
    }

    pub fn new(
        spec: &ModelSpec,
        producer: &str,
        now_utc: &str,
    ) -> std::result::Result<Self, EncodeError> {
        // Fail-closed recipe binding: the era says nomic-task-prefixed, so the
        // text builders must be on the same recipe or the bytes would lie.
        if EncoderEra::recipe_from_env() != NOMIC_TEXT_RECIPE {
            return Err(EncodeError::Sidecar(format!(
                "AUGMEM_ENCODER=nomic requires AUGMEM_TEXT_RECIPE=nomic (got {:?}); refusing to mint an era whose recipe the builders will not produce",
                EncoderEra::recipe_from_env()
            )));
        }
        let era = nomic_era(spec, producer, now_utc)?;
        let era_id = era.id();
        let bin = env_any(&["AUGMEM_NATIVE_ENCODER", "SUBSTRATE_NATIVE_ENCODER"])
            .unwrap_or_else(|| DEFAULT_NATIVE_ENCODER.into());
        let weights = spec.onnx_path();
        let tok = resolve_nomic_tokenizer();
        let mut cmd = std::process::Command::new(&bin);
        cmd.arg("encode-nomic")
            .arg(&weights)
            .arg(&tok)
            .env("CAP", spec.cap_tokens.to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        // delta-write: the live-ingest encoder is a SECOND child, separate from
        // the query encoder, so document encodes never hold the query
        // encoder's mutex. It runs reniced and with a capped rayon pool so a
        // write burst cannot take every core from /query. Same binary, same
        // weights, same adapter, same era (asserted by the caller).
        if INGEST_CHILD.with(|f| f.get()) {
            let threads = env_any(&[
                "AUGMEM_INGEST_ENCODER_THREADS",
                "SUBSTRATE_INGEST_ENCODER_THREADS",
            ])
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(4)
            .max(1);
            let nice: i32 = env_any(&[
                "AUGMEM_INGEST_ENCODER_NICE",
                "SUBSTRATE_INGEST_ENCODER_NICE",
            ])
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);
            cmd.env("RAYON_NUM_THREADS", threads.to_string());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                // SAFETY: nice(2) is async-signal-safe and touches no Rust state.
                unsafe {
                    cmd.pre_exec(move || {
                        let _ = libc::nice(nice);
                        Ok(())
                    });
                }
            }
        }
        // NOMIC_ADAPTER flows through the environment untouched: the child
        // fuses it, and nomic_model_blake3 above already folded its hash into
        // the era id, so vectors and adapter can never disagree silently.
        let mut child = cmd
            .spawn()
            .map_err(|e| EncodeError::Sidecar(format!("spawn nomic encoder {bin}: {e}")))?;
        let mut stdin = child.stdin.take().expect("piped");
        let stdout = std::io::BufReader::new(child.stdout.take().expect("piped"));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<String>>();
        std::thread::spawn(move || {
            use std::io::Write;
            while let Ok(batch) = rx.recv() {
                for r in &batch {
                    if writeln!(stdin, "{r}").is_err() {
                        return;
                    }
                }
                if stdin.flush().is_err() {
                    return;
                }
            }
            // channel closed = encoder dropped; EOF ends the child's read loop
        });
        Ok(NomicChild {
            child,
            stdin_tx: Some(tx),
            stdout,
            era,
            era_id,
            dim: spec.dim as usize,
            stats: EncStats::default(),
            reuse_queries: std::env::var("AUG_MEMORY_QUERY_VECTOR_REUSE").as_deref() == Ok("1"),
            recent_query: None,
            poisoned: false,
        })
    }

    /// N2 JSONL, one line per text, responses in order. The "search_query: "
    /// sentinel routes a line to role=query with the payload stripped, so the
    /// child re-adds the prefix and the final model bytes are exactly the
    /// recipe the era records.
    fn exchange(&mut self, texts: &[&str]) -> std::result::Result<Vec<Vec<f32>>, EncodeError> {
        if self.poisoned {
            return Err(EncodeError::Protocol(
                "nomic stream requires reopen after failed exchange".into(),
            ));
        }
        self.poisoned = true;
        let t0 = std::time::Instant::now();
        let mut reqs: Vec<String> = Vec::with_capacity(texts.len());
        for (i, t) in texts.iter().enumerate() {
            let req = if let Some(q) = t.strip_prefix("search_query: ") {
                serde_json::json!({ "id": i, "text": q, "role": "query" })
            } else {
                serde_json::json!({ "id": i, "text": t })
            };
            reqs.push(req.to_string());
        }
        // DEADLOCK FIX: NomicChild had the same write-all-then-read bug as NativeMiniLm — batch >=
        // ~9 fills the child's 64KB stdout pipe, child blocks in pipe_write, engine blocks in stdin
        // write: mutual hang (wchar frozen ~64-65KB, measured on the lab encode three times). Same
        // cure: a writer thread feeds stdin while the engine reads responses concurrently.
        // ChildStdin is not Cloneable; take() it into the thread. exchange() must never touch
        // self.stdin after this point.
        self.stdin_tx
            .as_ref()
            .expect("nomic stdin writer channel gone")
            .send(reqs)
            .map_err(|e| EncodeError::Sidecar(format!("nomic stdin writer: {e}")))?;
        let mut out = Vec::with_capacity(texts.len());
        for expected_id in 0..texts.len() {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| EncodeError::Sidecar(format!("nomic stdout: {e}")))?;
            if n == 0 {
                return Err(EncodeError::Sidecar(
                    "nomic encoder closed its stdout mid-batch".into(),
                ));
            }
            let v: serde_json::Value = serde_json::from_str(line.trim())
                .map_err(|e| EncodeError::Protocol(format!("nomic line {line:?}: {e}")))?;
            if v.get("id").and_then(|id| id.as_u64()) != Some(expected_id as u64) {
                return Err(EncodeError::Protocol(format!(
                    "nomic response id mismatch: expected {expected_id}"
                )));
            }
            let vec: Vec<f32> = serde_json::from_value(
                v.get("vec")
                    .cloned()
                    .ok_or_else(|| EncodeError::Protocol(format!("no vec: {line:?}")))?,
            )
            .map_err(|e| EncodeError::Protocol(format!("vec: {e}")))?;
            if vec.len() != self.dim {
                return Err(EncodeError::DimMismatch {
                    got: vec.len(),
                    want: self.dim,
                });
            }
            if vec.iter().any(|x| !x.is_finite()) {
                return Err(EncodeError::Protocol(
                    "non-finite nomic encoder vector".into(),
                ));
            }
            let tok = v["tok"].as_u64().unwrap_or(0);
            self.stats.tok_sum += tok;
            self.stats.tok_max_seen = self.stats.tok_max_seen.max(tok as u32);
            if v["at_cap"].as_bool().unwrap_or(false) {
                self.stats.n_at_cap += 1;
            }
            out.push(vec);
        }
        self.stats.rows += texts.len() as u64;
        self.stats.encode_secs += t0.elapsed().as_secs_f64();
        self.poisoned = false;
        Ok(out)
    }
}

impl Drop for NomicChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Encoder for NomicChild {
    fn era(&self) -> &EncoderEra {
        &self.era
    }
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        // One validated query vector per resident model/era. The child mutex already
        // serializes exchanges. Never memoize documents, batches, or failed output.
        let key =
            if self.reuse_queries && texts.len() == 1 && texts[0].starts_with("search_query: ") {
                Some(blake3::hash(texts[0].as_bytes()))
            } else {
                None
            };
        let started = std::time::Instant::now();
        if let (Some(key), Some(last)) = (key, &self.recent_query) {
            if key == last.key
                && last.finished.elapsed() < std::time::Duration::from_secs(1)
                && !self.poisoned
                && matches!(self.child.try_wait(), Ok(None))
            {
                self.stats.rows += 1;
                self.stats.tok_sum += last.tokens;
                self.stats.n_at_cap += last.at_cap;
                let repr = last.repr.clone();
                self.stats.encode_secs += started.elapsed().as_secs_f64();
                return Ok(vec![repr]);
            }
        }
        self.recent_query = None;
        let before = self.stats;
        let raw = self.exchange(texts)?;
        let out: Vec<_> = raw
            .iter()
            .map(|v| Representation::from_parts(self.era_id, v))
            .collect();
        if let Some(key) = key {
            if raw[0].iter().any(|x| *x != 0.0) {
                self.recent_query = Some(RecentQueryVector {
                    key,
                    finished: std::time::Instant::now(),
                    repr: out[0].clone(),
                    tokens: self.stats.tok_sum - before.tok_sum,
                    at_cap: self.stats.n_at_cap - before.n_at_cap,
                });
            }
        }
        Ok(out)
    }
    fn stats(&self) -> EncStats {
        self.stats
    }
}

#[cfg(test)]
mod query_vector_reuse_tests {
    use super::*;

    fn encoder() -> NomicChild {
        let mut cmd = std::process::Command::new("python3");
        cmd.args([
            "-u",
            "-c",
            r#"import json, sys
for i, line in enumerate(sys.stdin, 1):
    r = json.loads(line)
    print(json.dumps(dict(id=r['id'], vec=[float(i), 1.0], tok=2, at_cap=True)), flush=True)
"#,
        ]);
        NomicChild::spawn_for_test(cmd, 2).unwrap()
    }

    #[test]
    fn query_vector_reuse_preserves_era_counters_and_excludes_documents_and_batches() {
        let mut enc = encoder();
        let one = &["search_query: alpha"][..];
        assert_ne!(enc.encode(one).unwrap(), enc.encode(one).unwrap());
        enc.reuse_queries = true;
        let a = enc.encode(one).unwrap();
        assert_eq!(a, enc.encode(one).unwrap());
        assert_eq!(
            (enc.stats.rows, enc.stats.tok_sum, enc.stats.n_at_cap),
            (4, 8, 4)
        );
        let b = enc.encode(&["search_query: beta"]).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, enc.encode(one).unwrap());
        assert_ne!(
            enc.encode(&["alpha"]).unwrap(),
            enc.encode(&["alpha"]).unwrap()
        );
        let batch = &["search_query: alpha", "search_query: beta"][..];
        assert_ne!(enc.encode(batch).unwrap(), enc.encode(batch).unwrap());
        assert!(enc.recent_query.is_none());
    }

    #[test]
    fn query_vector_reuse_expires_and_never_masks_a_dead_encoder() {
        let mut enc = encoder();
        enc.reuse_queries = true;
        let one = &["search_query: alpha"][..];
        let first = enc.encode(one).unwrap();
        enc.recent_query.as_mut().unwrap().finished -= std::time::Duration::from_secs(2);
        assert_ne!(first, enc.encode(one).unwrap());
        enc.child.kill().unwrap();
        enc.child.wait().unwrap();
        assert!(enc.encode(one).is_err());
        assert!(enc.recent_query.is_none());
    }
}

/// Given the era a store's index was built in, which `EncoderChoice` can
/// rebuild it? Granite eras need the granite arm. MiniLM-family eras can be
/// rebuilt by EITHER transport (they mint the same era id). DEFAULT SINCE
/// (native-encoder-landed): Native — the candle binary is pure
/// Rust (no Python/.venv in the serve path), measured within 0.9x of the
/// sidecar (202/s vs 222/s on the 1000-text bench; 28/s vs 50/s on the
/// cap-heavy canon slice under load), and era-identical by the N2 graft.
/// `SUBSTRATE_ENCODER=minilm` still forces the sidecar — the fallback is a
/// config change, not a rebuild, which is the whole reason the seam exists.
pub fn choice_for_era(era: &EncoderEra) -> EncoderChoice {
    if era.model.contains("granite") {
        EncoderChoice::Granite
    } else if era.model.contains("nomic") {
        EncoderChoice::Nomic
    } else if EncoderChoice::from_env() == EncoderChoice::MiniLm {
        EncoderChoice::MiniLm
    } else {
        EncoderChoice::Native
    }
}

/// Build the configured encoder. The granite arm will FAIL, loudly, if the mean vector is missing
/// -- it will not quietly fall back to uncentred. LAB HELPER: embed a list of texts with the
/// environment-configured encoder and return raw f32 vectors. Used by the p4d command to get REAL dense
/// vectors for its pool. Lab-only caller.
pub fn embed_texts_for_lab(texts: &[String]) -> std::result::Result<Vec<Vec<f32>>, EncodeError> {
    let choice = EncoderChoice::from_env();
    if matches!(choice, EncoderChoice::None) {
        return Err(EncodeError::Sidecar(
            "embed_texts_for_lab: AUGMEM_ENCODER=none -- no vectors".into(),
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let now_utc = format!("{}", now);
    let mut enc = open_encoder(choice, "lab:p4d", &now_utc)?
        .ok_or_else(|| EncodeError::Sidecar("no encoder".into()))?;
    let refs: Vec<&str> = texts.iter().map(|s| s.as_str()).collect();
    // batch through exchange in chunks of 8 (flows; larger is fine too)
    let mut out = Vec::with_capacity(texts.len());
    for chunk in refs.chunks(8) {
        let reps = enc.encode(chunk)?;
        for r in reps {
            out.push(r.to_f32());
        }
    }
    Ok(out)
}

/// delta-write: set only while `open_encoder_for_ingest` is spawning, so the
/// nomic child it creates (and only that one) is reniced and thread-capped.
thread_local! {
    static INGEST_CHILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// delta-write: open an encoder for LIVE INGEST. Identical to `open_encoder`
/// (same choice, same era, same weights) except that a nomic child is spawned
/// with SUBSTRATE_INGEST_ENCODER_NICE (default 10) and
/// RAYON_NUM_THREADS=SUBSTRATE_INGEST_ENCODER_THREADS (default 4).
pub fn open_encoder_for_ingest(
    choice: EncoderChoice,
    producer: &str,
    now_utc: &str,
) -> std::result::Result<Option<Box<dyn Encoder>>, EncodeError> {
    INGEST_CHILD.with(|f| f.set(true));
    let r = open_encoder(choice, producer, now_utc);
    INGEST_CHILD.with(|f| f.set(false));
    r
}

/// delta-write: the document text a NEW node is encoded from. Equal to
/// `doc_text_for_node` for a node with no tags (a node being ingested has
/// none yet — tags are written by a separate command after it exists), so the
/// live path needs no store handle and can encode OUTSIDE the store lock.
pub fn doc_text_for_new_node(n: &crate::node::Node, recipe: &'static str) -> String {
    if recipe != EncoderEra::TAGS_TEXT_RECIPE {
        return EncoderEra::doc_text(&n.title, &n.namespace, &n.content);
    }
    EncoderEra::build_doc_text_tags(&n.title, &n.namespace, &n.content, &[])
}

pub fn open_encoder(
    choice: EncoderChoice,
    producer: &str,
    now_utc: &str,
) -> std::result::Result<Option<Box<dyn Encoder>>, EncodeError> {
    let spec = match choice.spec() {
        Some(s) => s,
        None => return Ok(None),
    };
    match choice {
        EncoderChoice::Granite => {
            let p = mu_path();
            let c = Centring::load(&p).map_err(|e| {
                EncodeError::BadCentring(format!(
                    "{e}\n  granite REQUIRES a fitted mean and there is no uncentred fallback. \
                     Fit one with `augmem encode --fit-mu` first."
                ))
            })?;
            Ok(Some(Box::new(Granite97mR2::new(
                &spec, c, producer, now_utc,
            )?)))
        }
        EncoderChoice::MiniLm => {
            let c = Centring::load(&mu_path()).ok();
            Ok(Some(Box::new(MiniLmL6::new(&spec, c, producer, now_utc)?)))
        }
        EncoderChoice::Native => {
            // Same optional centring as the MiniLM sidecar arm: the native
            // binary returns raw L2-normalised vectors and centring is applied
            // here, on this side of the seam, exactly as for the sidecar.
            let c = Centring::load(&mu_path()).ok();
            Ok(Some(Box::new(NativeMiniLm::new(
                &spec, c, producer, now_utc,
            )?)))
        }
        EncoderChoice::Nomic => match resolve_nomic_transport().as_str() {
            "child" => Ok(Some(Box::new(NomicChild::new(&spec, producer, now_utc)?))),
            #[cfg(feature = "native-nomic")]
            "inprocess" => Ok(Some(Box::new(nomic_inprocess::NomicInProcess::new(
                &spec,
                producer,
                now_utc,
                INGEST_CHILD.with(|f| f.get()),
            )?))),
            other => Err(EncodeError::Protocol(format!(
                "unsupported Nomic transport {other:?}; inprocess requires native-nomic"
            ))),
        },
        EncoderChoice::None => Ok(None),
    }
}

/// Fit a mean from a text sample using the configured model, with NO centring
/// applied -- the one place raw vectors are legitimately handled, because
/// fitting the correction is how the correction comes to exist. Note that it
/// returns a `Centring`, never a `Representation`: no storable vector is
/// produced on this path.
pub fn fit_centring_from_texts(
    spec: &ModelSpec,
    texts: &[&str],
    batch: usize,
) -> std::result::Result<Centring, EncodeError> {
    let mut sc = Sidecar::spawn(spec)?;
    let mut all: Vec<Vec<f32>> = Vec::with_capacity(texts.len());
    for c in texts.chunks(batch) {
        all.extend(sc.embed_raw(c)?);
    }
    Centring::fit(&all)
}

pub fn now_utc() -> String {
    // Seconds since epoch is enough to date an era and costs no dependency.
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("epoch:{s}")
}

pub fn era_table_key(id: EraId) -> Vec<u8> {
    let mut k = b"era:".to_vec();
    k.extend_from_slice(&id.0);
    k
}

pub fn store_era(store: &mut crate::store::Store, era: &EncoderEra) -> Result<()> {
    store.put_raw("meta", &era_table_key(era.id()), era.canonical().as_bytes())?;
    // DURABILITY FIX: `put_raw` only STAGES a write on the native floor; without a commit the era
    // record vanished when the handle closed, leaving "vectors in era X but no era record" on every
    // later open. LMDB auto-commits on drop, which is why the slice proof never tripped this. Era
    // record and commit are one operation.
    store.commit()
}

pub fn load_era(store: &crate::store::Store, id: EraId) -> Result<Option<EncoderEra>> {
    match store.get_raw("meta", &era_table_key(id))? {
        None => Ok(None),
        Some(b) => {
            let era: EncoderEra = serde_json::from_slice(&b)
                .map_err(|e| StoreError::Backend(format!("era {id}: {e}")))?;
            era.validate().map_err(StoreError::from)?;
            Ok(Some(era))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests. These are the guarantee's receipts -- the ones that matter are the
// REFUSALS, because a guarantee nobody tried to break is a comment.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn mu_fixture(dim: usize, n: usize) -> Vec<Vec<f32>> {
        // n distinct unit vectors with a deliberate shared offset, so the mean
        // is far from zero -- which is the granite situation in miniature.
        (0..n)
            .map(|i| {
                let mut v = vec![0f32; dim];
                v[i % dim] = 1.0;
                for x in v.iter_mut() {
                    *x += 0.5;
                }
                let nrm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                v.iter().map(|x| x / nrm).collect()
            })
            .collect()
    }

    #[test]
    fn b64_roundtrips_every_length_class() {
        for n in [0usize, 1, 2, 3, 4, 5, 6, 383, 384, 1536] {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 % 256) as u8).collect();
            let enc = b64_encode(&data);
            assert_eq!(
                b64_decode(&enc).unwrap(),
                data,
                "roundtrip failed at len {n}"
            );
        }
    }

    #[test]
    fn era_id_is_content_addressed_and_normalisation_is_part_of_it() {
        let mk = |norm: Normalisation| {
            EncoderEra::new(
                "test/model",
                "deadbeef",
                384,
                256,
                512,
                Pooling::Mean,
                norm,
                "test",
                "t",
                "epoch:0",
            )
            .unwrap()
        };
        let a = mk(Normalisation::L2Only);
        let b = mk(Normalisation::CentredL2 {
            mu_id: "abc".into(),
            mu_fit_n: 1000,
        });
        assert_eq!(
            a.id(),
            mk(Normalisation::L2Only).id(),
            "id must be deterministic"
        );
        assert_ne!(
            a.id(),
            b.id(),
            "centred and uncentred MUST NOT share an era id -- that is exactly the \
             collision that makes a mixed index invisible"
        );
    }

    /// THE IDENTITY/PROVENANCE SPLIT. Regression test for the bug the era guard
    /// caught on itself: hashing `created_utc` meant every invocation minted a
    /// new era and `query --semantic` refused the store its own `encode` had
    /// just written.
    #[test]
    fn era_id_ignores_who_wrote_it_and_when() {
        let mk = |producer: &str, when: &str| {
            EncoderEra::new(
                "m",
                "h",
                384,
                2048,
                32768,
                Pooling::Cls,
                Normalisation::CentredL2 {
                    mu_id: "mu".into(),
                    mu_fit_n: 4000,
                },
                producer,
                "title\\nnamespace\\ncontent",
                when,
            )
            .unwrap()
        };
        assert_eq!(
            mk("augmem encode", "epoch:1").id(),
            mk("augmem query", "epoch:999999").id(),
            "producer and created_utc are PROVENANCE, not identity -- two vectors \
             from the same model, cap, pooling, normalisation and text recipe ARE \
             comparable regardless of which subcommand wrote them or when"
        );
        // ...but they are still recorded and still readable.
        assert_eq!(mk("augmem encode", "epoch:1").producer, "augmem encode");
    }

    /// NEGTEST for the above: a rule that ignores everything is not a rule.
    /// Each of these genuinely changes what a vector MEANS, so each must change
    /// the era id.
    #[test]
    fn era_id_changes_when_anything_that_affects_comparability_changes() {
        let base = EncoderEra::new(
            "m",
            "h",
            384,
            2048,
            32768,
            Pooling::Cls,
            Normalisation::CentredL2 {
                mu_id: "mu".into(),
                mu_fit_n: 4000,
            },
            "p",
            "title\\nnamespace\\ncontent",
            "epoch:0",
        )
        .unwrap();
        let mut v = base.clone();
        v.model = "other".into();
        assert_ne!(v.id(), base.id(), "model must change the era");
        let mut v = base.clone();
        v.model_blake3 = "different-bytes".into();
        assert_ne!(
            v.id(),
            base.id(),
            "different model BYTES must change the era"
        );
        let mut v = base.clone();
        v.dim = 768;
        assert_ne!(v.id(), base.id(), "dimension must change the era");
        let mut v = base.clone();
        v.input_cap_tokens = 512;
        assert_ne!(v.id(), base.id(), "cap must change the era");
        let mut v = base.clone();
        v.pooling = Pooling::Mean;
        assert_ne!(v.id(), base.id(), "pooling must change the era");
        let mut v = base.clone();
        v.text_recipe = "content-only".into();
        assert_ne!(v.id(), base.id(), "text recipe must change the era");
        let mut v = base.clone();
        v.normalisation = Normalisation::CentredL2 {
            mu_id: "OTHER-MU".into(),
            mu_fit_n: 4000,
        };
        assert_ne!(
            v.id(),
            base.id(),
            "a DIFFERENT MEAN VECTOR must change the era"
        );
    }

    #[test]
    fn uncentred_granite_era_cannot_be_constructed() {
        let e = EncoderEra::new(
            "ibm-granite/granite-embedding-97m-multilingual-r2",
            "deadbeef",
            384,
            32768,
            32768,
            Pooling::Cls,
            Normalisation::L2Only,
            "test",
            "t",
            "epoch:0",
        );
        assert!(
            matches!(e, Err(EncodeError::UncentredForbidden(_))),
            "an uncentred granite era was constructed; the guarantee is broken"
        );
    }

    #[test]
    fn uncentred_granite_era_is_refused_when_read_back_too() {
        // Simulates a hand-edited or corrupted store: the struct is built by
        // deserialisation, bypassing `new`. `validate` is the second door.
        let json = r#"{"model":"ibm-granite/granite-embedding-97m-multilingual-r2",
            "model_blake3":"x","dim":384,"input_cap_tokens":32768,
            "model_native_ctx":32768,"pooling":"cls",
            "normalisation":{"kind":"l2_only"},"producer":"t","text_recipe":"t","created_utc":"epoch:0"}"#;
        let era: EncoderEra = serde_json::from_str(json).unwrap();
        assert!(
            matches!(era.validate(), Err(EncodeError::UncentredForbidden(_))),
            "a tampered uncentred granite era passed validation"
        );
    }

    #[test]
    fn centred_granite_era_is_fine() {
        let e = EncoderEra::new(
            "ibm-granite/granite-embedding-97m-multilingual-r2",
            "deadbeef",
            384,
            32768,
            32768,
            Pooling::Cls,
            Normalisation::CentredL2 {
                mu_id: "abc".into(),
                mu_fit_n: 8000,
            },
            "test",
            "t",
            "epoch:0",
        )
        .expect("centred granite must be constructible");
        assert!(
            e.cap_is_inert(),
            "cap 32768 against ctx 32768 means nothing truncates"
        );
        e.validate().unwrap();
    }

    #[test]
    fn minilm_uncentred_is_allowed_because_its_gain_is_1_54x_not_17x() {
        EncoderEra::new(
            "sentence-transformers/all-MiniLM-L6-v2",
            "d",
            384,
            256,
            512,
            Pooling::Mean,
            Normalisation::L2Only,
            "test",
            "t",
            "epoch:0",
        )
        .expect("MiniLM may ship uncentred; that is a measured difference, not laxity");
    }

    #[test]
    fn centring_refuses_too_few_vectors() {
        let v = mu_fixture(384, 10);
        assert!(matches!(
            Centring::fit(&v),
            Err(EncodeError::BadCentring(_))
        ));
    }

    #[test]
    fn centring_refuses_a_mean_that_does_nothing() {
        // Antipodal pairs -> mean is exactly zero -> "centring" that is a no-op
        // dressed as a correction. Refused rather than returned.
        let mut v: Vec<Vec<f32>> = Vec::new();
        for i in 0..MIN_CENTRING_FIT_N {
            let mut a = vec![0f32; 384];
            a[i % 384] = 1.0;
            let b: Vec<f32> = a.iter().map(|x| -x).collect();
            v.push(a);
            v.push(b);
        }
        assert!(matches!(
            Centring::fit(&v),
            Err(EncodeError::BadCentring(_))
        ));
    }

    #[test]
    fn centring_subtracts_then_renormalises_to_unit() {
        let v = mu_fixture(384, MIN_CENTRING_FIT_N + 7);
        let c = Centring::fit(&v).unwrap();
        assert_eq!(c.dim(), 384);
        assert_eq!(c.fit_n(), (MIN_CENTRING_FIT_N + 7) as u64);
        let mut x = v[3].clone();
        c.apply(&mut x);
        let n: f64 = x
            .iter()
            .map(|a| (*a as f64) * (*a as f64))
            .sum::<f64>()
            .sqrt();
        assert!(
            (n - 1.0).abs() < 1e-4,
            "centred vector must be unit norm, got {n}"
        );
    }

    #[test]
    fn centring_reduces_mean_pairwise_cosine() {
        // The mechanism in one assertion: a shared offset inflates every
        // unrelated-pair cosine, and subtracting it takes that inflation away.
        let v = mu_fixture(384, MIN_CENTRING_FIT_N + 100);
        let c = Centring::fit(&v).unwrap();
        let raw: f64 = cosine(&v[0], &v[1]);
        let mut a = v[0].clone();
        let mut b = v[1].clone();
        c.apply(&mut a);
        c.apply(&mut b);
        let cen: f64 = cosine(&a, &b);
        assert!(
            cen < raw,
            "centring did not reduce unrelated-pair cosine ({cen} !< {raw})"
        );
    }

    #[test]
    fn centring_file_detects_tampering() {
        let v = mu_fixture(384, MIN_CENTRING_FIT_N);
        let c = Centring::fit(&v).unwrap();
        let p = std::env::temp_dir().join(format!("mu-test-{}.json", std::process::id()));
        c.save(&p).unwrap();
        let back = Centring::load(&p).unwrap();
        assert_eq!(back.id(), c.id());
        assert_eq!(back.fit_n(), c.fit_n());

        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        doc["mu_id"] = serde_json::Value::String("0".repeat(64));
        std::fs::write(&p, doc.to_string()).unwrap();
        assert!(
            matches!(Centring::load(&p), Err(EncodeError::BadCentring(_))),
            "a mu file whose bytes disagree with its id must be refused"
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn representation_carries_its_era_through_serde() {
        let era = EraId::parse("0123456789abcdef").unwrap();
        let r = Representation::from_parts(era, &[0.5, -0.25, 0.125]);
        let s = serde_json::to_string(&r).unwrap();
        let back: Representation = serde_json::from_str(&s).unwrap();
        assert_eq!(
            back.era(),
            era,
            "a vector that forgot its era is the bug this prevents"
        );
        assert_eq!(back.dim(), 3);
        assert_eq!(back.to_f32(), vec![0.5, -0.25, 0.125]);
    }

    #[test]
    fn representation_rejects_a_row_whose_dim_disagrees_with_its_bytes() {
        let bad = r#"{"e":"0123456789abcdef","d":384,"v":"AAAA"}"#;
        assert!(serde_json::from_str::<Representation>(bad).is_err());
    }

    #[test]
    fn era_id_hex_roundtrips() {
        let id = EraId([1, 2, 3, 4, 5, 6, 7, 255]);
        assert_eq!(id.to_string(), "01020304050607ff");
        assert_eq!(EraId::parse("01020304050607ff").unwrap(), id);
        assert!(EraId::parse("short").is_err());
    }

    // --- --only-missing, added with the conversations ingest ------

    #[test]
    fn only_missing_encodes_a_unit_that_has_no_vector() {
        let want = EraId::parse("0123456789abcdef").unwrap();
        assert!(
            needs_encoding(None, want),
            "a row with no representation is exactly the row an incremental encode is for"
        );
    }

    #[test]
    fn only_missing_skips_a_unit_already_encoded_in_this_era() {
        let want = EraId::parse("0123456789abcdef").unwrap();
        assert!(
            !needs_encoding(Some(want), want),
            "re-encoding an identical era rewrites a partition the run promised to leave alone"
        );
    }

    #[test]
    fn only_missing_re_encodes_a_unit_whose_vector_is_from_another_era() {
        // The load-bearing case. A stale vector is PRESENT, so a
        // presence-based test would skip it and the store would keep
        // incomparable vectors while reporting a completed encode.
        let want = EraId::parse("0123456789abcdef").unwrap();
        let stale = EraId::parse("fedcba9876543210").unwrap();
        assert_ne!(want, stale);
        assert!(
            needs_encoding(Some(stale), want),
            "a vector from a superseded era is stale, not reusable -- the test is the era, not the bytes"
        );
    }

    #[test]
    fn only_missing_agrees_with_a_full_encode_on_an_unencoded_store() {
        // The equivalence that makes the flag safe to use: on a store where
        // nothing carries the target era, --only-missing selects EVERY unit,
        // so it degenerates to the default behaviour rather than to a subset.
        let want = EraId::parse("0123456789abcdef").unwrap();
        let other = EraId::parse("fedcba9876543210").unwrap();
        let store: Vec<Option<EraId>> = vec![None, Some(other), None, Some(other)];
        assert_eq!(
            store.iter().filter(|h| needs_encoding(**h, want)).count(),
            store.len(),
            "on a store with no vectors in this era, --only-missing must encode all of it"
        );
    }

    // --- N2: the native graft must not mint a new era ----------

    /// THE GRAFT'S CORE INVARIANT. `EncoderChoice::Native` exists so the same
    /// MiniLM era can be produced by either transport; if this test fails,
    /// `--only-missing` would re-encode 655k rows and query/grade would refuse
    /// stores the other transport wrote.
    #[test]
    fn native_and_minilm_map_to_the_identical_spec_and_era() {
        let n = EncoderChoice::Native.spec().expect("native spec");
        let m = EncoderChoice::MiniLm.spec().expect("minilm spec");
        // Everything that feeds the era identity must be identical.
        assert_eq!(
            n.model, m.model,
            "model is identity; a native-only name would mint a new era"
        );
        assert_eq!(
            n.onnx_path(),
            m.onnx_path(),
            "era hashes the ONNX bytes; paths must match"
        );
        assert_eq!(
            (n.dim, n.cap_tokens, n.native_ctx),
            (m.dim, m.cap_tokens, m.native_ctx)
        );
        assert_eq!(n.pooling, m.pooling);
        if !n.onnx_path().exists() {
            eprintln!(
                "SKIP ({} absent): era equality needs the ONNX to hash",
                n.onnx_path().display()
            );
            return;
        }
        let centring = Normalisation::CentredL2 {
            mu_id: "mu".into(),
            mu_fit_n: 4000,
        };
        // Mint through the SAME helper both constructors use, differing only in
        // provenance (producer/created_utc), which must NOT change the id.
        let e1 = EncoderEra::new(
            m.model.clone(),
            blake3_file_hex(&m.onnx_path()).unwrap(),
            m.dim,
            m.cap_tokens,
            m.native_ctx,
            m.pooling,
            centring.clone(),
            "augmem/0.1.0 encode (native)",
            EncoderEra::TEXT_RECIPE,
            "epoch:native",
        )
        .unwrap();
        let e2 = EncoderEra::new(
            n.model.clone(),
            blake3_file_hex(&n.onnx_path()).unwrap(),
            n.dim,
            n.cap_tokens,
            n.native_ctx,
            n.pooling,
            centring,
            "augmem/0.1.0 encode",
            EncoderEra::TEXT_RECIPE,
            "epoch:sidecar",
        )
        .unwrap();
        assert_eq!(
            e1.id(),
            e2.id(),
            "native and sidecar transports MUST share one era id -- era-skip treats them as one"
        );
    }

    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Env-mutating, so scenarios acquire ENV_TEST_LOCK (cargo test runs tests
    /// on parallel threads; two tests flipping encoder env vars would race).
    #[test]
    fn native_choice_parses_and_routes_from_env() {
        let _guard = ENV_TEST_LOCK.lock().unwrap();
        std::env::remove_var("AUGMEM_ENCODER");
        std::env::remove_var("AUGMEM_MODELS");
        std::env::set_var("SUBSTRATE_ENCODER", "native");
        assert_eq!(EncoderChoice::from_env(), EncoderChoice::Native);
        let g = EncoderEra::new(
            "ibm-granite/granite-embedding-97m-multilingual-r2",
            "h",
            384,
            2048,
            32768,
            Pooling::Cls,
            Normalisation::CentredL2 {
                mu_id: "m".into(),
                mu_fit_n: 4000,
            },
            "t",
            "t",
            "epoch:0",
        )
        .unwrap();
        assert_eq!(
            choice_for_era(&g),
            EncoderChoice::Granite,
            "granite eras have no native arm"
        );
        let m = EncoderEra::new(
            "sentence-transformers/all-MiniLM-L6-v2",
            "h",
            384,
            256,
            512,
            Pooling::Mean,
            Normalisation::L2Only,
            "t",
            "t",
            "epoch:0",
        )
        .unwrap();
        assert_eq!(
            choice_for_era(&m),
            EncoderChoice::Native,
            "configured native wins for MiniLM eras"
        );
        std::env::set_var("SUBSTRATE_ENCODER", "minilm");
        assert_eq!(
            choice_for_era(&m),
            EncoderChoice::MiniLm,
            "SUBSTRATE_ENCODER=minilm still forces the sidecar (the fallback)"
        );
        std::env::remove_var("SUBSTRATE_ENCODER");
        assert_eq!(
            choice_for_era(&m),
            EncoderChoice::Native,
            "default transport for MiniLM eras is now NATIVE (2026-09-22)"
        );
    }

    #[test]
    fn augmem_env_precedence_and_nomic_auto_discovery() {
        let _guard = ENV_TEST_LOCK.lock().unwrap();
        let vars = [
            "AUGMEM_ENCODER",
            "SUBSTRATE_ENCODER",
            "AUGMEM_TEXT_RECIPE",
            "SUBSTRATE_TEXT_RECIPE",
            "AUGMEM_MODELS",
            "AUGMEM_MODEL_PATH",
            "AUGMEM_NATIVE_WEIGHTS",
            "SUBSTRATE_NATIVE_WEIGHTS",
            "AUGMEM_TOKENIZER_PATH",
            "AUGMEM_NATIVE_TOKENIZER",
            "SUBSTRATE_NATIVE_TOKENIZER",
            "AUGMEM_DIM",
            "AUGMEM_NOMIC_TRANSPORT",
            "SUBSTRATE_NOMIC_TRANSPORT",
        ];
        for k in vars {
            std::env::remove_var(k);
        }

        // 1. Primary AUGMEM_ENCODER overrides legacy SUBSTRATE_ENCODER
        std::env::set_var("SUBSTRATE_ENCODER", "minilm");
        assert_eq!(EncoderChoice::from_env(), EncoderChoice::MiniLm);
        std::env::set_var("AUGMEM_ENCODER", "nomic");
        assert_eq!(EncoderChoice::from_env(), EncoderChoice::Nomic);
        assert_eq!(
            EncoderEra::recipe_from_env(),
            NOMIC_TEXT_RECIPE,
            "selecting nomic implies NOMIC_TEXT_RECIPE automatically"
        );

        // 2. AUGMEM_DIM override works on spec()
        std::env::set_var("AUGMEM_DIM", "512");
        assert_eq!(EncoderChoice::Nomic.spec().unwrap().dim, 512);
        std::env::remove_var("AUGMEM_DIM");
        assert_eq!(EncoderChoice::Nomic.spec().unwrap().dim, 768);

        // 3. discover_nomic_in_roots respects search order and skips incomplete dirs
        let base = std::env::temp_dir().join(format!("augmem-disc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let r1 = base.join("r1");
        let r2 = base.join("r2");
        let r3 = base.join("r3");
        std::fs::create_dir_all(r1.join("nomic-embed-text-v1.5")).unwrap();
        std::fs::write(
            r1.join("nomic-embed-text-v1.5/model.safetensors"),
            b"only-weights",
        )
        .unwrap();
        std::fs::create_dir_all(r2.join("nomic-embed-text-v1.5")).unwrap();
        std::fs::write(r2.join("nomic-embed-text-v1.5/model.safetensors"), b"w2").unwrap();
        std::fs::write(r2.join("nomic-embed-text-v1.5/tokenizer.json"), b"t2").unwrap();
        std::fs::create_dir_all(r3.join("nomic-embed-text-v1.5")).unwrap();
        std::fs::write(r3.join("nomic-embed-text-v1.5/model.safetensors"), b"w3").unwrap();
        std::fs::write(r3.join("nomic-embed-text-v1.5/tokenizer.json"), b"t3").unwrap();

        let found = discover_nomic_in_roots(&[r1.clone(), r2.clone(), r3.clone()]).unwrap();
        assert_eq!(found.dir, r2.join("nomic-embed-text-v1.5"));

        // 4. Zero-config auto-discovery via AUGMEM_MODELS with NO encoder env vars set
        for k in vars {
            std::env::remove_var(k);
        }
        std::env::set_var("AUGMEM_MODELS", &r2);
        if cfg!(feature = "native-nomic") {
            assert_eq!(EncoderChoice::from_env(), EncoderChoice::Nomic);
            assert_eq!(EncoderEra::recipe_from_env(), NOMIC_TEXT_RECIPE);
            assert_eq!(
                resolve_nomic_weights(),
                r2.join("nomic-embed-text-v1.5/model.safetensors")
                    .to_string_lossy()
            );
            assert_eq!(
                resolve_nomic_tokenizer(),
                r2.join("nomic-embed-text-v1.5/tokenizer.json")
                    .to_string_lossy()
            );
            assert_eq!(resolve_nomic_transport(), "inprocess");
        }

        // Cleanup env and temp dir
        for k in vars {
            std::env::remove_var(k);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    // ---- ENC1: NomicChild identity + quarantine + finite contract ----
    // Real OS pipes to a python protocol fake (tests/fixtures), NOT a model.
    fn fake_child(mode: &str) -> NomicChild {
        let mut c = std::process::Command::new("python3");
        c.arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/fake_nomic_child.py"
        ))
        .arg(mode);
        NomicChild::spawn_for_test(c, 2).expect("spawn fake nomic child")
    }

    #[test]
    fn nomic_ordered_batches_return_aligned_vectors() {
        let mut e = fake_child("ordered");
        let a = e.exchange(&["search_query: first", "second"]).unwrap();
        assert_eq!(a, vec![vec![1.0, 0.0], vec![2.0, 0.0]]);
        let b = e.exchange(&["third"]).unwrap();
        assert_eq!(b, vec![vec![3.0, 0.0]]);
    }

    /// Must be an Err, and the stream must then be quarantined.
    #[test]
    fn nomic_swapped_batch_is_rejected_not_misaligned() {
        let mut e = fake_child("swapped");
        let r = e.exchange(&["first", "second"]);
        assert!(r.is_err(), "swapped replies must not be attached: {r:?}");
    }

    #[test]
    fn nomic_failed_exchange_quarantines_stream_until_reopen() {
        let mut e = fake_child("swapped");
        assert!(e.exchange(&["first", "second"]).is_err());
        // Without quarantine this next exchange reads the leftover reply
        // lines of the failed batch and returns them as NEW text's vector.
        let next = e.exchange(&["third"]);
        assert!(next.is_err(), "poisoned stream must refuse reuse: {next:?}");
        // a freshly opened child is healthy
        let mut fresh = fake_child("ordered");
        assert_eq!(fresh.exchange(&["third"]).unwrap(), vec![vec![3.0, 0.0]]);
    }

    #[test]
    fn nomic_nonfinite_components_rejected_after_dim_check() {
        // serde_json turns 1e39 into f32 inf; it must never reach the store.
        let mut e = fake_child("overflow");
        let r = e.exchange(&["first"]);
        assert!(r.is_err(), "inf vector must be rejected: {r:?}");
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("non-finite"), "wrong rejection: {msg}");
    }
}
