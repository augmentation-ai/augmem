//! Native Nomic implementation of the existing representation seam.
//! The explicit compatibility profile is release configuration, not authority.
//! A profile can only describe tested immutable assets and this exact source.
use super::*;
use augmem_nomic::{Role, Runtime};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

// Only this measured tokenizer may retain the historical tokenizer-less era
// schema. A new tokenizer needs a new era design and a corpus re-encode.
const LEGACY_TOKENIZER_BLAKE3: &str =
    "6e933bf59db40b8b2a0de480fe5006662770757e1e1671eb7e48ff6a5f00b0b4";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AssetIdentity {
    pub weights_blake3: String,
    pub tokenizer_blake3: String,
    pub adapter_blake3: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityProfile {
    pub schema: String,
    pub assets: AssetIdentity,
    pub implementation_blake3: String,
    pub numerical_receipt_blake3: String,
    pub expected_era: String,
    pub model: String,
    pub cap_tokens: u32,
    pub dim: u16,
    pub native_ctx: u32,
    pub recipe: String,
}

/// Source and dependency identity travels with the compiled bridge. Profile
/// mismatch fails startup rather than silently reusing stored vectors.
pub fn implementation_blake3() -> String {
    let mut h = blake3::Hasher::new();
    for (name, bytes) in [
        ("bridge", include_str!("nomic_inprocess.rs")),
        ("seam", include_str!("encode.rs")),
        ("runtime", include_str!("../../encoder/rust/src/lib.rs")),
        ("model", include_str!("../../encoder/rust/src/model.rs")),
        ("lock", include_str!("../Cargo.lock")),
        ("engine_manifest", include_str!("../Cargo.toml")),
        (
            "runtime_manifest",
            include_str!("../../encoder/rust/Cargo.toml"),
        ),
    ] {
        h.update(name.as_bytes());
        h.update(&[0]);
        h.update(bytes.as_bytes());
        h.update(&[0]);
    }
    h.update(if cfg!(feature = "kalm") {
        b"kalm:on"
    } else {
        b"kalm:off"
    });
    h.finalize().to_hex().to_string()
}

fn bad(message: impl ToString) -> EncodeError {
    EncodeError::Protocol(message.to_string())
}
fn hash(path: &Path) -> std::result::Result<String, EncodeError> {
    blake3_file_hex(path).map_err(|e| bad(format!("Nomic asset {}: {e}", path.display())))
}
pub fn asset_identity(
    weights: &Path,
    tokenizer: &Path,
    adapter: Option<&Path>,
) -> std::result::Result<AssetIdentity, EncodeError> {
    Ok(AssetIdentity {
        weights_blake3: hash(weights)?,
        tokenizer_blake3: hash(tokenizer)?,
        adapter_blake3: adapter.map(hash).transpose()?,
    })
}

pub fn legacy_era(
    spec: &ModelSpec,
    assets: &AssetIdentity,
    producer: &str,
    now: &str,
) -> std::result::Result<EncoderEra, EncodeError> {
    if assets.tokenizer_blake3 != LEGACY_TOKENIZER_BLAKE3 {
        return Err(bad("unqualified tokenizer cannot reuse the legacy Nomic era; a new tokenizer requires a new representation era"));
    }
    // Identical to the child-era recipe, using resolved assets rather than an
    // environment reread that could hash one file and encode with another.
    let mut h = blake3::Hasher::new();
    h.update(assets.weights_blake3.as_bytes());
    if let Some(adapter) = &assets.adapter_blake3 {
        h.update(adapter.as_bytes());
    }
    EncoderEra::new(
        &spec.model,
        h.finalize().to_hex().to_string(),
        spec.dim,
        spec.cap_tokens,
        spec.native_ctx,
        spec.pooling,
        Normalisation::L2Only,
        producer,
        NOMIC_TEXT_RECIPE,
        now,
    )
}

type FileIdentity = (u64, u64, u64, i64, i64, i64, i64);
struct AssetFile {
    file: std::fs::File,
    path: PathBuf,
    identity: FileIdentity,
}
impl AssetFile {
    fn identity(file: &std::fs::File) -> std::io::Result<FileIdentity> {
        let m = file.metadata()?;
        if !m.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "model asset is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            Ok((
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            ))
        }
        #[cfg(not(unix))]
        {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
                .unwrap_or((0, 0));
            let ct = m
                .created()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
                .unwrap_or((0, 0));
            Ok((0, 0, m.len(), mt.0, mt.1, ct.0, ct.1))
        }
    }
    fn open(path: &Path) -> std::result::Result<Self, EncodeError> {
        let file = std::fs::File::open(path).map_err(bad)?;
        let identity = Self::identity(&file).map_err(bad)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            identity,
        })
    }
    fn check(&self) -> std::result::Result<(), EncodeError> {
        if Self::identity(&self.file).map_err(bad)? != self.identity {
            return Err(bad("loaded Nomic asset changed; runtime must reopen"));
        }
        Ok(())
    }
    fn path(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.path.clone()
        }
    }
    fn hash(&self) -> std::result::Result<String, EncodeError> {
        self.check()?;
        // Reopen the held inode, not a possibly replaced external pathname.
        let result = hash(&self.path())?;
        self.check()?;
        Ok(result)
    }
}
struct AssetFiles {
    weights: AssetFile,
    tokenizer: AssetFile,
    adapter: Option<AssetFile>,
}
impl AssetFiles {
    fn open(
        weights: &Path,
        tokenizer: &Path,
        adapter: Option<&Path>,
    ) -> std::result::Result<Self, EncodeError> {
        Ok(Self {
            weights: AssetFile::open(weights)?,
            tokenizer: AssetFile::open(tokenizer)?,
            adapter: adapter.map(AssetFile::open).transpose()?,
        })
    }
    fn identity(&self) -> std::result::Result<AssetIdentity, EncodeError> {
        Ok(AssetIdentity {
            weights_blake3: self.weights.hash()?,
            tokenizer_blake3: self.tokenizer.hash()?,
            adapter_blake3: self.adapter.as_ref().map(AssetFile::hash).transpose()?,
        })
    }
    fn check(&self) -> std::result::Result<(), EncodeError> {
        self.weights.check()?;
        self.tokenizer.check()?;
        if let Some(a) = &self.adapter {
            a.check()?;
        }
        Ok(())
    }
}

impl CompatibilityProfile {
    pub fn validate(
        &self,
        assets: &AssetIdentity,
        spec: &ModelSpec,
        era: &EncoderEra,
    ) -> std::result::Result<(), EncodeError> {
        let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if self.schema != "augmem.nomic-compatibility/1"
            || self.assets != *assets
            || self.implementation_blake3 != implementation_blake3()
            || !hex64(&self.numerical_receipt_blake3)
            || self.expected_era != era.id().to_string()
            || self.model != spec.model
            || self.cap_tokens != spec.cap_tokens
            || self.dim != spec.dim
            || self.native_ctx != spec.native_ctx
            || self.recipe != NOMIC_TEXT_RECIPE
            || spec.dim != 768
            || spec.cap_tokens != 512
            || spec.native_ctx != 8192
            || !matches!(spec.pooling, Pooling::Mean)
        {
            return Err(bad(
                "Nomic compatibility profile mismatch; refusing existing-era reuse",
            ));
        }
        Ok(())
    }
}

pub struct NomicInProcess {
    runtime: Runtime,
    pool: rayon::ThreadPool,
    era: EncoderEra,
    stats: EncStats,
    poisoned: bool,
    assets: AssetFiles,
}
impl NomicInProcess {
    pub fn new(
        spec: &ModelSpec,
        producer: &str,
        now: &str,
        ingest: bool,
    ) -> std::result::Result<Self, EncodeError> {
        if EncoderEra::recipe_from_env() != NOMIC_TEXT_RECIPE {
            return Err(bad("inprocess Nomic requires AUGMEM_TEXT_RECIPE=nomic"));
        }
        let compat_path = super::env_any(&[
            "AUGMEM_NOMIC_COMPATIBILITY",
            "SUBSTRATE_NOMIC_COMPATIBILITY",
        ]);
        let compat_pin = super::env_any(&[
            "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3",
            "SUBSTRATE_NOMIC_COMPATIBILITY_BLAKE3",
        ]);
        let explicit_profile = match (compat_path, compat_pin) {
            (Some(profile_path), Some(pin)) => {
                let bytes = std::fs::read(&profile_path).map_err(bad)?;
                if blake3::hash(&bytes).to_hex().as_str() != pin {
                    return Err(bad("compatibility profile bytes do not match external pin"));
                }
                let profile: CompatibilityProfile = serde_json::from_slice(&bytes).map_err(bad)?;
                Some(profile)
            }
            (Some(_), None) => return Err(bad("missing external compatibility profile pin")),
            (None, Some(_)) => {
                return Err(bad(
                    "missing explicit AUGMEM_NOMIC_COMPATIBILITY for compatibility pin",
                ))
            }
            (None, None) => None,
        };
        let weights = spec.onnx_path();
        let tokenizer = PathBuf::from(super::resolve_nomic_tokenizer());
        let adapter = super::env_any(&["AUGMEM_NOMIC_ADAPTER", "NOMIC_ADAPTER"]).map(PathBuf::from);
        let files = AssetFiles::open(&weights, &tokenizer, adapter.as_deref())?;
        let assets = files.identity()?;
        let era = legacy_era(spec, &assets, producer, now)?;
        if let Some(profile) = explicit_profile {
            profile.validate(&assets, spec, &era)?;
        }
        let (key_primary, key_legacy) = if ingest {
            (
                "AUGMEM_INGEST_ENCODER_THREADS",
                "SUBSTRATE_INGEST_ENCODER_THREADS",
            )
        } else {
            (
                "AUGMEM_QUERY_ENCODER_THREADS",
                "SUBSTRATE_QUERY_ENCODER_THREADS",
            )
        };
        let threads = match super::env_any(&[key_primary, key_legacy]) {
            Some(v) => v
                .parse::<usize>()
                .map_err(|_| bad(format!("invalid {key_primary}")))?,
            None => {
                if ingest {
                    2
                } else {
                    4
                }
            }
        };
        if !(1..=32).contains(&threads) {
            return Err(bad(format!("{key_primary} must be in 1..=32")));
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(move |i| format!("nomic-{}-{i}", if ingest { "ingest" } else { "query" }))
            .build()
            .map_err(bad)?;
        let runtime = pool
            .install(|| {
                Runtime::load(
                    &files.weights.path(),
                    &files.tokenizer.path(),
                    files.adapter.as_ref().map(AssetFile::path).as_deref(),
                    spec.cap_tokens as usize,
                )
            })
            .map_err(bad)?;
        if files.identity()? != assets {
            return Err(bad("Nomic assets changed while loading"));
        }
        Ok(Self {
            runtime,
            pool,
            era,
            stats: EncStats::default(),
            poisoned: false,
            assets: files,
        })
    }
    pub fn thread_count(&self) -> usize {
        self.pool.current_num_threads()
    }
}
impl Encoder for NomicInProcess {
    fn era(&self) -> &EncoderEra {
        &self.era
    }
    fn stats(&self) -> EncStats {
        self.stats
    }
    fn encode(&mut self, texts: &[&str]) -> std::result::Result<Vec<Representation>, EncodeError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        if self.poisoned {
            return Err(bad(
                "native Nomic runtime requires reopen after failed encode",
            ));
        }
        self.poisoned = true;
        self.assets.check()?;
        let started = std::time::Instant::now();
        let mut out = Vec::with_capacity(texts.len());
        let mut stats = self.stats;
        for text in texts {
            // Preserve the existing trait's exact query sentinel convention.
            let (text, role) = match text.strip_prefix("search_query: ") {
                Some(q) => (q, Role::Query),
                None => (*text, Role::Document),
            };
            let encoded = self
                .pool
                .install(|| self.runtime.encode(text, role))
                .map_err(bad)?;
            let tok = encoded.token_ids.len();
            stats.tok_sum += tok as u64;
            stats.tok_max_seen = stats.tok_max_seen.max(tok as u32);
            stats.n_at_cap += encoded.at_cap as u64;
            out.push(Representation::from_parts(self.era.id(), &encoded.vector));
        }
        stats.rows += texts.len() as u64;
        stats.encode_secs += started.elapsed().as_secs_f64();
        self.assets.check()?;
        self.stats = stats;
        self.poisoned = false;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_binds_tokenizer_adapter_recipe_source_and_era() {
        let spec = EncoderChoice::Nomic.spec().unwrap();
        let assets = AssetIdentity {
            weights_blake3: "1".repeat(64),
            tokenizer_blake3: LEGACY_TOKENIZER_BLAKE3.into(),
            adapter_blake3: Some("3".repeat(64)),
        };
        let era = legacy_era(&spec, &assets, "fixture", "epoch:0").unwrap();
        let p = CompatibilityProfile {
            schema: "augmem.nomic-compatibility/1".into(),
            assets: assets.clone(),
            implementation_blake3: implementation_blake3(),
            numerical_receipt_blake3: "a".repeat(64),
            expected_era: era.id().to_string(),
            model: spec.model.clone(),
            cap_tokens: 512,
            dim: 768,
            native_ctx: 8192,
            recipe: NOMIC_TEXT_RECIPE.into(),
        };
        p.validate(&assets, &spec, &era).unwrap();
        for i in 0..7 {
            let mut q = p.clone();
            match i {
                0 => q.assets.tokenizer_blake3 = "4".repeat(64),
                1 => q.assets.adapter_blake3 = None,
                2 => q.implementation_blake3 = "5".repeat(64),
                3 => q.recipe = "changed".into(),
                4 => q.cap_tokens = 256,
                5 => q.expected_era = "0000000000000000".into(),
                _ => q.numerical_receipt_blake3.clear(),
            }
            assert!(q.validate(&assets, &spec, &era).is_err(), "mutation {i}");
        }
        let mut changed = assets.clone();
        changed.tokenizer_blake3 = "2".repeat(64);
        assert!(legacy_era(&spec, &changed, "fixture", "epoch:0").is_err());
    }
    #[test]
    fn held_asset_inode_survives_path_swap_and_rejects_in_place_edits() {
        let root = std::env::temp_dir().join(format!(
            "nomic-assets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let p = root.join("asset");
        std::fs::write(&p, b"original").unwrap();
        let held = AssetFile::open(&p).unwrap();
        let expected = held.hash().unwrap();
        // Replacement changes the name binding; the held descriptor still
        // loads the original bytes. Its ctime can change, so open a fresh seam
        // on the preserved inode to exercise edits independently.
        std::fs::rename(&p, root.join("preserved")).unwrap();
        std::fs::write(&p, b"replacement").unwrap();
        assert_eq!(hash(&held.path()).unwrap(), expected);
        let preserved = AssetFile::open(&root.join("preserved")).unwrap();
        std::fs::write(root.join("preserved"), b"modified-longer").unwrap();
        assert!(preserved.check().is_err());
    }
}

/// augmem: build a compatibility profile for locally downloaded Nomic assets
/// (SUBSTRATE_NATIVE_WEIGHTS / SUBSTRATE_NATIVE_TOKENIZER / optional NOMIC_ADAPTER),
/// write it to `out`, and return its BLAKE3 pin for SUBSTRATE_NOMIC_COMPATIBILITY_BLAKE3.
/// The numerical receipt is the BLAKE3 of the f32 embedding of a fixed probe sentence.
pub fn write_profile(out: &Path) -> std::result::Result<String, EncodeError> {
    let spec = EncoderChoice::Nomic
        .spec()
        .ok_or_else(|| bad("no Nomic model spec"))?;
    let weights = spec.onnx_path();
    let tokenizer = PathBuf::from(super::resolve_nomic_tokenizer());
    let adapter = super::env_any(&["AUGMEM_NOMIC_ADAPTER", "NOMIC_ADAPTER"]).map(PathBuf::from);
    let files = AssetFiles::open(&weights, &tokenizer, adapter.as_deref())?;
    let assets = files.identity()?;
    let era = legacy_era(&spec, &assets, "augmem-profile", "epoch:0")?;
    let runtime = Runtime::load(
        &files.weights.path(),
        &files.tokenizer.path(),
        files.adapter.as_ref().map(AssetFile::path).as_deref(),
        spec.cap_tokens as usize,
    )
    .map_err(bad)?;
    let probe = runtime
        .encode(
            "augmem numerical receipt probe: the quick brown fox jumps over the lazy dog.",
            Role::Document,
        )
        .map_err(bad)?;
    let mut h = blake3::Hasher::new();
    for x in &probe.vector {
        h.update(&x.to_le_bytes());
    }
    let profile = CompatibilityProfile {
        schema: "augmem.nomic-compatibility/1".into(),
        assets,
        implementation_blake3: implementation_blake3(),
        numerical_receipt_blake3: h.finalize().to_hex().to_string(),
        expected_era: era.id().to_string(),
        model: spec.model.clone(),
        cap_tokens: spec.cap_tokens,
        dim: spec.dim,
        native_ctx: spec.native_ctx,
        recipe: NOMIC_TEXT_RECIPE.into(),
    };
    let bytes = serde_json::to_vec_pretty(&profile).map_err(bad)?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(bad)?;
        }
    }
    std::fs::write(out, &bytes).map_err(bad)?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}
