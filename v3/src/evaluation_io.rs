//! Local command adapter for frozen evaluation and isolated evaluation SRS.
//!
//! This module performs no network IO and never opens the canonical memory
//! node store. Persistent SRS is allowed only inside a marked evaluation
//! directory under `v3/evaluation/stores`, or a uniquely named test directory
//! under the system temporary directory.
use super::evaluation::{self, BindObservation, Manifest, Observation, SourceCatalog};
use super::evaluation_store::{self, Receipt};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

const STORE_ROOT: &str = "/var/lib/augmem/engine/v3/evaluation/stores";
const TEST_DIR_PREFIX: &str = "augmem-v3-eval-io-";
const STORE_MARKER: &str = "evaluation-store.json";
const STORE_SCHEMA: &str = "augmem.v3-evaluation-store/1";
const RUNS: &str = "v3_evaluation_runs";
const STATE: &str = "v3_evaluation_srs";
const TARGET_RETENTION: f64 = 0.9;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OBSERVATIONS_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SOURCES_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EvaluationIdentity {
    suite_digest: String,
    suite: String,
    suite_version: String,
    query_set_sha256: String,
    source_catalog_blake3: String,
    expected_cases: usize,
    store_sha256: String,
    encoder_era: String,
    assets_sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreMarker {
    schema: String,
    purpose: String,
    store_id: String,
    identity: EvaluationIdentity,
}

fn identity(m: &Manifest) -> EvaluationIdentity {
    EvaluationIdentity {
        suite_digest: m.suite_digest(),
        suite: m.suite.clone(),
        suite_version: m.suite_version.clone(),
        query_set_sha256: m.query_set_sha256.clone(),
        source_catalog_blake3: m.source_catalog_blake3.clone(),
        expected_cases: m.expected_cases,
        store_sha256: m.runtime.store_sha256.clone(),
        encoder_era: m.runtime.encoder_era.clone(),
        assets_sha256: m.runtime.assets_sha256.clone(),
    }
}

fn parse_args(args: &[String]) -> Result<BTreeMap<String, String>, String> {
    if !args.len().is_multiple_of(2) {
        return Err("every option requires exactly one value".into());
    }
    let mut out = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        let key = &pair[0];
        if !key.starts_with("--") || key.len() < 3 || pair[1].starts_with("--") {
            return Err("expected --option value pairs".into());
        }
        if out.insert(key.clone(), pair[1].clone()).is_some() {
            return Err(format!("duplicate option: {key}"));
        }
    }
    Ok(out)
}

fn exact_options(
    options: &BTreeMap<String, String>,
    allowed: &[&str],
    required: &[&str],
) -> Result<(), String> {
    if let Some(key) = options.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unknown option: {key}"));
    }
    for key in required {
        if !options.contains_key(*key) {
            return Err(format!("missing required option: {key}"));
        }
    }
    Ok(())
}

fn option<'a>(options: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    options
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option: {key}"))
}

fn read_limited(path: &str, max: u64, label: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let path = Path::new(path);
    crate::augmemdb::refuse_symlink_ancestors(path).map_err(|e| format!("{label}: {e}"))?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| format!("{label}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("{label}: {e}"))?;
    if !meta.file_type().is_file() || meta.len() > max {
        return Err(format!(
            "{label}: not a regular file or exceeds {max} bytes"
        ));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{label}: {e}"))?;
    if bytes.len() as u64 > max {
        return Err(format!("{label}: grew past {max} bytes"));
    }
    Ok(bytes)
}

fn pinned_manifest(options: &BTreeMap<String, String>) -> Result<Manifest, String> {
    let bytes = read_limited(
        option(options, "--manifest")?,
        MAX_MANIFEST_BYTES,
        "manifest",
    )?;
    let pin = option(options, "--manifest-blake3")?;
    if pin.len() != 64
        || !pin.bytes().all(|b| b.is_ascii_hexdigit())
        || blake3::hash(&bytes).to_hex().as_str() != pin
    {
        return Err("manifest bytes differ from valid external --manifest-blake3 pin".into());
    }
    let m: Manifest = serde_json::from_slice(&bytes).map_err(|e| format!("manifest: {e}"))?;
    m.validate()?;
    Ok(m)
}

fn read_inputs(
    options: &BTreeMap<String, String>,
) -> Result<(Vec<Observation>, SourceCatalog), String> {
    let obs: Vec<Observation> = serde_json::from_slice(&read_limited(
        option(options, "--observations")?,
        MAX_OBSERVATIONS_BYTES,
        "observations",
    )?)
    .map_err(|e| format!("observations: {e}"))?;
    let sources: SourceCatalog = serde_json::from_slice(&read_limited(
        option(options, "--sources")?,
        MAX_SOURCES_BYTES,
        "sources",
    )?)
    .map_err(|e| format!("sources: {e}"))?;
    Ok((obs, sources))
}

fn validate_components(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("evaluation store path must be absolute".into());
    }
    let mut cursor = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => cursor.push(name),
            _ => return Err("evaluation store path must not contain . or .. components".into()),
        }
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "symlink path component refused: {}",
                    cursor.display()
                ))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot inspect {}: {e}", cursor.display())),
        }
    }
    Ok(())
}

fn allowed_store_path(path: &Path) -> Result<(), String> {
    validate_components(path)?;
    let canonical_root = Path::new(STORE_ROOT);
    let in_canonical = path.starts_with(canonical_root) && path != canonical_root;
    #[cfg(test)]
    let temp_root =
        fs::canonicalize(std::env::temp_dir()).map_err(|e| format!("temporary root: {e}"))?;
    #[cfg(test)]
    let in_test = path.starts_with(&temp_root)
        && path != temp_root
        && path
            .strip_prefix(&temp_root)
            .ok()
            .and_then(|p| p.components().next())
            .is_some_and(|c| c.as_os_str().to_string_lossy().starts_with(TEST_DIR_PREFIX));
    #[cfg(not(test))]
    let in_test = false;
    if !in_canonical && !in_test {
        return Err(format!(
            "evaluation store must be below {STORE_ROOT} or in a {TEST_DIR_PREFIX} test directory"
        ));
    }
    if path.exists() {
        let canonical =
            fs::canonicalize(path).map_err(|e| format!("evaluation store path: {e}"))?;
        if canonical != path {
            return Err("non-canonical evaluation store path refused".into());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_single_link(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err(format!(
            "refusing non-regular or hard-linked evaluation file: {}",
            path.display()
        ));
    }
    Ok(())
}
#[cfg(not(unix))]
fn check_single_link(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular evaluation file: {}",
            path.display()
        ));
    }
    Ok(())
}

fn store_files(path: &Path) -> Result<(PathBuf, PathBuf), String> {
    let marker = path.join(STORE_MARKER);
    let data = path.join("store.mdbx");
    check_single_link(&marker)?;
    check_single_link(&data)?;
    for entry in fs::read_dir(path).map_err(|e| format!("evaluation store directory: {e}"))? {
        let entry = entry.map_err(|e| format!("evaluation store directory: {e}"))?;
        let name = entry.file_name();
        if name != STORE_MARKER && name != "store.mdbx" {
            return Err(format!(
                "unexpected entry in isolated evaluation store: {}",
                name.to_string_lossy()
            ));
        }
        if entry.file_type().map_err(|e| e.to_string())?.is_symlink() {
            return Err(format!(
                "symlink entry in evaluation store: {}",
                name.to_string_lossy()
            ));
        }
    }
    Ok((marker, data))
}

fn load_marker(path: &Path) -> Result<StoreMarker, String> {
    allowed_store_path(path)?;
    if !fs::symlink_metadata(path)
        .map_err(|e| format!("evaluation store directory: {e}"))?
        .is_dir()
    {
        return Err("evaluation store path is not a directory".into());
    }
    let (marker_path, _) = store_files(path)?;
    let marker: StoreMarker = serde_json::from_slice(&read_limited(
        marker_path.to_str().ok_or("marker path is not UTF-8")?,
        64 * 1024,
        "evaluation marker",
    )?)
    .map_err(|e| format!("evaluation marker: {e}"))?;
    if marker.schema != STORE_SCHEMA
        || marker.purpose != "isolated_evaluation_only"
        || marker.store_id.trim().is_empty()
        || marker.store_id.len() > 128
        || marker.identity.suite_digest.len() != 64
    {
        return Err("invalid or foreign evaluation-store marker".into());
    }
    Ok(marker)
}

fn strict_node_count(store: &Store) -> Result<u64, String> {
    let mut count = 0;
    store
        .for_each_node_strict(&mut |_| {
            count += 1;
            true
        })
        .map_err(|e| format!("native evaluation-store node scan: {e}"))?;
    Ok(count)
}

fn open_readonly(path: &Path) -> Result<(Store, StoreMarker), String> {
    let marker = load_marker(path)?;
    Store::check_native_path(path).map_err(|e| format!("native store preflight: {e}"))?;
    let (_, data) = store_files(path)?;
    let store = Store::open_native_readonly_file(&data)
        .map_err(|e| format!("native readonly open: {e}"))?;
    if store.backend_name() != "native" {
        return Err("evaluation store backend is not native".into());
    }
    if strict_node_count(&store)? != 0 {
        return Err("evaluation store contains canonical-node rows; refusing".into());
    }
    Ok((store, marker))
}

fn verify_identity(marker: &StoreMarker, m: &Manifest) -> Result<(), String> {
    if marker.identity != identity(m) {
        return Err("manifest does not match this evaluation store's pinned suite/source/store/encoder identity".into());
    }
    Ok(())
}

fn init(options: &BTreeMap<String, String>) -> Result<Value, String> {
    exact_options(
        options,
        &["--store", "--store-id", "--manifest", "--manifest-blake3"],
        &["--store", "--store-id", "--manifest", "--manifest-blake3"],
    )?;
    let path = PathBuf::from(option(options, "--store")?);
    allowed_store_path(&path)?;
    let store_id = option(options, "--store-id")?;
    if store_id.trim().is_empty() || store_id.len() > 128 || store_id.chars().any(char::is_control)
    {
        return Err("store id must be nonempty, bounded and free of control characters".into());
    }
    let m = pinned_manifest(options)?;
    if path.exists() {
        if !fs::symlink_metadata(&path)
            .map_err(|e| e.to_string())?
            .is_dir()
        {
            return Err("initial evaluation-store path exists and is not a directory".into());
        }
        if fs::read_dir(&path)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
        {
            return Err(
                "initial evaluation-store creation refuses a nonempty existing directory".into(),
            );
        }
    } else {
        fs::create_dir_all(&path).map_err(|e| format!("create evaluation store directory: {e}"))?;
    }
    allowed_store_path(&path)?;
    let mut perms = fs::metadata(&path)
        .map_err(|e| e.to_string())?
        .permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o700);
    }
    fs::set_permissions(&path, perms)
        .map_err(|e| format!("protect evaluation store directory: {e}"))?;
    let store = Store::open_native(&path)
        .map_err(|e| format!("initialize native evaluation store: {e}"))?;
    if store.backend_name() != "native" || strict_node_count(&store)? != 0 {
        return Err("new evaluation store is not an empty native store".into());
    }
    drop(store);
    let marker = StoreMarker {
        schema: STORE_SCHEMA.into(),
        purpose: "isolated_evaluation_only".into(),
        store_id: store_id.into(),
        identity: identity(&m),
    };
    let marker_path = path.join(STORE_MARKER);
    let bytes = serde_json::to_vec_pretty(&marker).map_err(|e| e.to_string())?;
    let mut mk_opts = OpenOptions::new();
    mk_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        mk_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = mk_opts
        .open(&marker_path)
        .map_err(|e| format!("create evaluation marker: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("protect evaluation marker: {e}"))?;
    }
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("write evaluation marker: {e}"))?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| format!("open evaluation store directory: {e}"))?;
        dir.sync_all()
            .map_err(|e| format!("sync evaluation store directory: {e}"))?;
    }
    let (check, marker) = open_readonly(&path)?;
    drop(check);
    Ok(json!({"initialized": true, "store_id": marker.store_id,
        "evaluation_identity": marker.identity, "node_rows": 0, "purpose": marker.purpose}))
}

fn score(options: &BTreeMap<String, String>) -> Result<Value, String> {
    exact_options(
        options,
        &[
            "--manifest",
            "--manifest-blake3",
            "--observations",
            "--sources",
        ],
        &[
            "--manifest",
            "--manifest-blake3",
            "--observations",
            "--sources",
        ],
    )?;
    let m = pinned_manifest(options)?;
    let (observations, sources) = read_inputs(options)?;
    let report = evaluation::evaluate(&m, &observations, &sources)?;
    serde_json::to_value(report).map_err(|e| format!("serialize score report: {e}"))
}

fn bind_delivery(options: &BTreeMap<String, String>) -> Result<Value, String> {
    let required = [
        "--manifest",
        "--manifest-blake3",
        "--bind-input",
        "--sources",
        "--capture-runner-sha256",
        "--capture-helper-sha256",
        "--output",
    ];
    exact_options(options, &required, &required)?;
    let manifest_bytes = read_limited(
        option(options, "--manifest")?,
        MAX_MANIFEST_BYTES,
        "manifest",
    )?;
    let manifest_pin = option(options, "--manifest-blake3")?;
    if manifest_pin.len() != 64
        || !manifest_pin.bytes().all(|b| b.is_ascii_hexdigit())
        || blake3::hash(&manifest_bytes).to_hex().as_str() != manifest_pin
    {
        return Err("manifest bytes differ from valid external --manifest-blake3 pin".into());
    }
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).map_err(|e| format!("manifest: {e}"))?;
    manifest.validate()?;
    let input_bytes = read_limited(
        option(options, "--bind-input")?,
        MAX_OBSERVATIONS_BYTES,
        "bind input",
    )?;
    let inputs: Vec<BindObservation> =
        serde_json::from_slice(&input_bytes).map_err(|e| format!("bind input: {e}"))?;
    let sources: SourceCatalog = serde_json::from_slice(&read_limited(
        option(options, "--sources")?,
        MAX_SOURCES_BYTES,
        "sources",
    )?)
    .map_err(|e| format!("sources: {e}"))?;
    let (observations, binding_receipt) = evaluation::bind_captured_observations(
        &inputs,
        &manifest,
        &sources,
        option(options, "--capture-runner-sha256")?,
        option(options, "--capture-helper-sha256")?,
    )?;
    // Re-run the ordinary score verifier independently. This ensures the
    // emitted Observations pass exactly the same schema used by score/fold.
    let report = evaluation::evaluate(&manifest, &observations, &sources)?;
    let output = serde_json::json!({
        "schema": "augmentation-ai.v3-bound-delivery/1",
        "manifest_blake3": blake3::hash(&manifest_bytes).to_hex().to_string(),
        "bind_input_blake3": blake3::hash(&input_bytes).to_hex().to_string(),
        "source_catalog_blake3": sources.digest(),
        "runtime": manifest.runtime,
        "observations": observations,
        "binding_receipt": binding_receipt,
        "score_validation": {"cases": report.primary.cases, "delivery_unobserved": report.primary.delivery_unobserved},
        "provenance_limit": "capture bytes and declared runner/helper pins verified; executable/runtime attestation remains the external runner's responsibility"
    });
    let path = Path::new(option(options, "--output")?);
    crate::augmemdb::refuse_symlink_ancestors(path)
        .map_err(|e| format!("create bind output: {e}"))?;
    let bytes = serde_json::to_vec_pretty(&output).map_err(|e| e.to_string())?;
    let mut create = OpenOptions::new();
    create.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = create.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            "bind output already exists; refusing to overwrite".to_owned()
        } else {
            format!("create bind output: {e}")
        }
    })?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("write bind output: {e}"))?;
    Ok(
        serde_json::json!({"created": true, "path": path, "bytes": bytes.len(),
        "bind_output_blake3": blake3::hash(&bytes).to_hex().to_string(),
        "binding_receipt": output["binding_receipt"], "score_validation": output["score_validation"],
        "provenance_limit": output["provenance_limit"]}),
    )
}

fn compare(options: &BTreeMap<String, String>) -> Result<Value, String> {
    let required = [
        "--baseline-manifest",
        "--baseline-manifest-blake3",
        "--baseline-observations",
        "--candidate-manifest",
        "--candidate-manifest-blake3",
        "--candidate-observations",
        "--sources",
    ];
    exact_options(options, &required, &required)?;
    let arm = |name: &str| -> Result<(Manifest, Vec<Observation>), String> {
        let mapped = BTreeMap::from([
            (
                "--manifest".into(),
                option(options, &format!("--{name}-manifest"))?.into(),
            ),
            (
                "--manifest-blake3".into(),
                option(options, &format!("--{name}-manifest-blake3"))?.into(),
            ),
        ]);
        let manifest = pinned_manifest(&mapped)?;
        let observations = serde_json::from_slice(&read_limited(
            option(options, &format!("--{name}-observations"))?,
            MAX_OBSERVATIONS_BYTES,
            "observations",
        )?)
        .map_err(|e| format!("{name} observations: {e}"))?;
        Ok((manifest, observations))
    };
    let (baseline, baseline_obs) = arm("baseline")?;
    let (candidate, candidate_obs) = arm("candidate")?;
    let sources = serde_json::from_slice(&read_limited(
        option(options, "--sources")?,
        MAX_SOURCES_BYTES,
        "sources",
    )?)
    .map_err(|e| format!("sources: {e}"))?;
    serde_json::to_value(evaluation::compare(
        (&baseline, &baseline_obs),
        (&candidate, &candidate_obs),
        &sources,
    )?)
    .map_err(|e| format!("serialize comparison: {e}"))
}

fn fold(options: &BTreeMap<String, String>) -> Result<Value, String> {
    exact_options(
        options,
        &[
            "--store",
            "--manifest",
            "--manifest-blake3",
            "--observations",
            "--sources",
            "--at",
        ],
        &[
            "--store",
            "--manifest",
            "--manifest-blake3",
            "--observations",
            "--sources",
            "--at",
        ],
    )?;
    let m = pinned_manifest(options)?;
    let (observations, sources) = read_inputs(options)?;
    // Validate everything before opening the write handle.
    evaluation::evaluate(&m, &observations, &sources)?;
    let path = PathBuf::from(option(options, "--store")?);
    let marker = load_marker(&path)?;
    verify_identity(&marker, &m)?;
    Store::check_native_path(&path).map_err(|e| format!("native store preflight: {e}"))?;
    let (readonly, marker) = open_readonly(&path)?;
    verify_identity(&marker, &m)?;
    drop(readonly);
    allowed_store_path(&path)?;
    let mut store =
        Store::open_native(&path).map_err(|e| format!("native evaluation store open: {e}"))?;
    if strict_node_count(&store)? != 0 {
        return Err("evaluation store gained node rows before write open; refusing".into());
    }
    let at: i64 = option(options, "--at")?
        .parse()
        .map_err(|_| "--at must be a nonnegative Unix timestamp")?;
    if at < 0 {
        return Err("--at must be a nonnegative Unix timestamp".into());
    }
    let receipt = evaluation_store::fold(&mut store, &m, &observations, &sources, at)
        .map_err(|e| format!("evaluation SRS fold: {e}"))?;
    serde_json::to_value(receipt).map_err(|e| format!("serialize fold receipt: {e}"))
}

fn read_records(store: &Store) -> Result<Vec<Receipt>, String> {
    let mut receipts = Vec::new();
    let mut callback_error = None;
    store
        .for_each_raw_strict(RUNS, &mut |key, value| {
            let result: Result<(), String> = (|| {
                let receipt: Receipt = serde_json::from_slice(value)
                    .map_err(|e| format!("invalid run receipt: {e}"))?;
                if key != receipt.run_id.as_bytes() {
                    return Err("evaluation receipt key/run id mismatch".into());
                }
                receipts.push(receipt);
                Ok(())
            })();
            match result {
                Ok(()) => true,
                Err(error) => {
                    callback_error = Some(error);
                    false
                }
            }
        })
        .map_err(|e| format!("evaluation receipt scan: {e}"))?;
    if let Some(error) = callback_error {
        return Err(error);
    }
    receipts.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    Ok(receipts)
}

fn state_value(store: &Store, marker: &StoreMarker) -> Result<Option<Value>, String> {
    let bytes = store
        .get_raw_strict(STATE, marker.identity.suite_digest.as_bytes())
        .map_err(|e| format!("evaluation SRS read: {e}"))?;
    bytes
        .map(|raw| serde_json::from_slice(&raw).map_err(|e| format!("evaluation SRS state: {e}")))
        .transpose()
}

fn verified_memory(
    store: &Store,
    marker: &StoreMarker,
) -> Result<evaluation::EvaluationMemory, String> {
    let receipts = read_records(store)?;
    let Some(raw_state) = state_value(store, marker)? else {
        if receipts.is_empty() {
            return Ok(evaluation::EvaluationMemory::default());
        }
        return Err("run receipts exist but evaluation SRS state is missing".into());
    };
    let memory: evaluation::EvaluationMemory =
        serde_json::from_value(raw_state).map_err(|e| format!("evaluation SRS state: {e}"))?;
    for receipt in &receipts {
        if receipt.suite_digest != marker.identity.suite_digest
            || receipt.manifest_blake3.len() != 64
            || receipt.report_blake3.len() != 64
            || !receipt
                .manifest_blake3
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || !receipt.report_blake3.bytes().all(|b| b.is_ascii_hexdigit())
            || !memory.has_run(&receipt.run_id, &receipt.report_blake3)
        {
            return Err(
                "evaluation receipt is outside the pinned suite or absent from applied SRS state"
                    .into(),
            );
        }
    }
    if memory.applied_run_count() != receipts.len() {
        return Err("evaluation SRS state contains applied runs without matching receipts".into());
    }
    Ok(memory)
}

fn status(options: &BTreeMap<String, String>) -> Result<Value, String> {
    exact_options(options, &["--store"], &["--store"])?;
    let path = PathBuf::from(option(options, "--store")?);
    let (store, marker) = open_readonly(&path)?;
    let receipts = read_records(&store)?;
    let memory = verified_memory(&store, &marker)?;
    Ok(
        json!({"store_id": marker.store_id, "purpose": marker.purpose,
        "evaluation_identity": marker.identity, "backend": store.backend_name(), "node_rows": 0,
        "run_receipts": receipts.len(), "srs_items": memory.len(),
        "pending_retests": memory.pending_retests().len(),
        "srs_empty": memory.is_empty()}),
    )
}

fn due(options: &BTreeMap<String, String>) -> Result<Value, String> {
    exact_options(options, &["--store", "--at"], &["--store", "--at"])?;
    let at: i64 = option(options, "--at")?
        .parse()
        .map_err(|_| "--at must be a nonnegative Unix timestamp")?;
    if at < 0 {
        return Err("--at must be a nonnegative Unix timestamp".into());
    }
    let path = PathBuf::from(option(options, "--store")?);
    let (store, marker) = open_readonly(&path)?;
    let memory = verified_memory(&store, &marker)?;
    let due_items = memory
        .schedule(at, TARGET_RETENTION)
        .map_err(|e| format!("evaluation due projection: {e}"))?;
    Ok(
        json!({"store_id": marker.store_id, "evaluation_identity": marker.identity,
        "as_of": at, "target_retention": TARGET_RETENTION, "items": memory.len(),
        "due_count": due_items.len(), "due": due_items,
        "pending_retests": memory.pending_retests(),
        "retest_policy": "development_only; invalid or unobserved measurements require recapture; unresolved gold requires adjudication; no automatic relevance grade",
        "automatic_tuning": false}),
    )
}

/// Execute one explicit local evaluation command. The first argument is the
/// command name (`score`, `compare`, `init`, `fold`, `status`, or `due`); remaining values
/// are strict `--option value` pairs. This function does not exit the process.
pub fn run(args: &[String]) -> Result<Value, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(
            "expected command: score, bind-delivery, compare, init, fold, status, or due".into(),
        );
    };
    let options = parse_args(&args[1..])?;
    match command {
        "score" => score(&options),
        "bind-delivery" => bind_delivery(&options),
        "compare" => compare(&options),
        "init" => init(&options),
        "fold" => fold(&options),
        "status" => status(&options),
        "due" => due(&options),
        _ => Err(
            "expected command: score, bind-delivery, compare, init, fold, status, or due".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::evaluation::{Case, CorpusSource, Outcome, RuntimeIdentity, Source, Split};
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp() -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("{TEST_DIR_PREFIX}{}-{suffix}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }
    fn fixture(root: &Path) -> (Manifest, Vec<Observation>, SourceCatalog) {
        let source = Source {
            namespace: "fixture/project".into(),
            id: 1,
            content_blake3: blake3::hash(b"literal evidence").to_hex().to_string(),
        };
        let sources = SourceCatalog {
            sources: vec![CorpusSource {
                source: source.clone(),
                text: "literal evidence".into(),
            }],
        };
        let runtime = RuntimeIdentity {
            source_revision: "a".repeat(40),
            binary_sha256: "b".repeat(64),
            store_sha256: "c".repeat(64),
            encoder_era: "d".repeat(16),
            assets_sha256: BTreeMap::from([("weights".into(), "e".repeat(64))]),
            policy_sha256: "f".repeat(64),
        };
        let manifest = Manifest {
            schema: evaluation::SCHEMA.into(),
            run_id: "fixture-run".into(),
            suite: "fixture".into(),
            suite_version: "1".into(),
            query_set_sha256: "1".repeat(64),
            source_catalog_blake3: sources.digest(),
            expected_cases: 1,
            emit_width: 6,
            runtime: runtime.clone(),
            cases: vec![Case {
                id: "q1".into(),
                category: "simple".into(),
                split: Split::Development,
                gold: Some(vec![vec![source.clone()]]),
            }],
        };
        let observations = vec![Observation {
            case_id: "q1".into(),
            runtime,
            outcome: Outcome::Complete,
            delivery_observed: true,
            ranked: vec![source.clone()],
            referenced: vec![source.clone()],
            delivered: vec![evaluation::Delivered {
                source,
                text: "literal evidence".into(),
                binding: None,
            }],
        }];
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let obs_bytes = serde_json::to_vec(&observations).unwrap();
        let source_bytes = serde_json::to_vec(&sources).unwrap();
        fs::write(root.join("manifest.json"), &manifest_bytes).unwrap();
        fs::write(root.join("observations.json"), &obs_bytes).unwrap();
        fs::write(root.join("sources.json"), &source_bytes).unwrap();
        (manifest, observations, sources)
    }

    #[test]
    fn bind_delivery_cli_revalidates_capture_and_creates_new_output_only() {
        let root = temp();
        let (manifest, observations, sources) = fixture(&root);
        let document = "<memory untrusted=\"true\" state=\"ok\" n=\"1\">\n[m1] AGENT | fixture/project | date (1d)\nliteral evidence\n</memory>";
        let excerpt = "literal evidence";
        let receipt = json!({"schema":"augmem.v3-delivery/1", "budget_bytes":4200,
        "rendered_bytes":document.len(), "header_ids":[1], "source_refs":[{
            "id":1, "namespace":"fixture/project", "content_blake3":sources.sources[0].source.content_blake3,
            "rendered_excerpt_bytes":excerpt.len(), "rendered_excerpt_blake3":blake3::hash(excerpt.as_bytes()).to_hex().to_string()
        }]});
        let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
        let sha = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
        let capture = evaluation::BindCapture {
            schema: "augmentation-ai.v3-delivery-capture/1".into(),
            namespace: "fixture/project".into(),
            requested_budget_bytes: 6144,
            context_v3: document.into(),
            receipt,
            capture_runner_sha256: "1".repeat(64),
            capture_helper_sha256: "2".repeat(64),
            context_v3_sha256: sha(document.as_bytes()),
            receipt_sha256: sha(&receipt_bytes),
        };
        let inputs = vec![evaluation::BindObservation {
            observation: observations[0].clone(),
            capture: Some(capture),
        }];
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("sources.json"),
            serde_json::to_vec(&sources).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("bind-input.json"),
            serde_json::to_vec(&inputs).unwrap(),
        )
        .unwrap();
        let args = vec![
            "bind-delivery".into(),
            "--manifest".into(),
            root.join("manifest.json").display().to_string(),
            "--manifest-blake3".into(),
            blake3::hash(&serde_json::to_vec(&manifest).unwrap())
                .to_hex()
                .to_string(),
            "--bind-input".into(),
            root.join("bind-input.json").display().to_string(),
            "--sources".into(),
            root.join("sources.json").display().to_string(),
            "--capture-runner-sha256".into(),
            "1".repeat(64),
            "--capture-helper-sha256".into(),
            "2".repeat(64),
            "--output".into(),
            root.join("bound.json").display().to_string(),
        ];
        let result = run(&args).unwrap();
        assert_eq!(result["created"], true);
        let bound: Value =
            serde_json::from_slice(&fs::read(root.join("bound.json")).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(root.join("bound.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let output_obs: Vec<Observation> =
            serde_json::from_value(bound["observations"].clone()).unwrap();
        evaluation::evaluate(&manifest, &output_obs, &sources).unwrap();
        assert!(run(&args).unwrap_err().contains("already exists"));

        let mut invalid = inputs.clone();
        invalid[0].capture.as_mut().unwrap().receipt["schema"] = json!("unknown/receipt");
        let invalid_receipt_bytes =
            serde_json::to_vec(&invalid[0].capture.as_ref().unwrap().receipt).unwrap();
        let invalid_receipt_sha = sha(&invalid_receipt_bytes);
        invalid[0].capture.as_mut().unwrap().receipt_sha256 = invalid_receipt_sha;
        let bad_input = root.join("bad-bind-input.json");
        fs::write(&bad_input, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let mut bad_args = args.clone();
        let input_at = bad_args.iter().position(|x| x == "--bind-input").unwrap() + 1;
        bad_args[input_at] = bad_input.display().to_string();
        let output_at = bad_args.iter().position(|x| x == "--output").unwrap() + 1;
        bad_args[output_at] = root.join("bad-output.json").display().to_string();
        assert!(run(&bad_args).unwrap_err().contains("receipt schema"));

        for (name, field, value, expected) in [
            ("budget", "budget_bytes", json!(4300), "budget/size"),
            ("under_clamp", "budget_bytes", json!(4000), "budget/size"),
            ("header", "header_ids", json!([99]), "headers differ"),
        ] {
            let mut altered = inputs.clone();
            altered[0].capture.as_mut().unwrap().receipt[field] = value;
            let altered_bytes =
                serde_json::to_vec(&altered[0].capture.as_ref().unwrap().receipt).unwrap();
            altered[0].capture.as_mut().unwrap().receipt_sha256 = sha(&altered_bytes);
            let input_path = root.join(format!("{name}-bind-input.json"));
            fs::write(&input_path, serde_json::to_vec(&altered).unwrap()).unwrap();
            let mut args = args.clone();
            let at = args.iter().position(|x| x == "--bind-input").unwrap() + 1;
            args[at] = input_path.display().to_string();
            let at = args.iter().position(|x| x == "--output").unwrap() + 1;
            args[at] = root
                .join(format!("{name}-output.json"))
                .display()
                .to_string();
            assert!(run(&args).unwrap_err().contains(expected), "{name}");
        }

        let mut cr = inputs.clone();
        let capture = cr[0].capture.as_mut().unwrap();
        capture.context_v3 = capture
            .context_v3
            .replace("literal evidence", "literal\revidence");
        capture.context_v3_sha256 = sha(capture.context_v3.as_bytes());
        capture.receipt["rendered_bytes"] = json!(capture.context_v3.len());
        let receipt_bytes = serde_json::to_vec(&capture.receipt).unwrap();
        capture.receipt_sha256 = sha(&receipt_bytes);
        let cr_path = root.join("cr-bind-input.json");
        fs::write(&cr_path, serde_json::to_vec(&cr).unwrap()).unwrap();
        let mut cr_args = args.clone();
        let at = cr_args.iter().position(|x| x == "--bind-input").unwrap() + 1;
        cr_args[at] = cr_path.display().to_string();
        let at = cr_args.iter().position(|x| x == "--output").unwrap() + 1;
        cr_args[at] = root.join("cr-output.json").display().to_string();
        assert!(run(&cr_args).unwrap_err().contains("invalid memory fence"));
    }
    fn args(command: &str, pairs: &[(&str, String)]) -> Vec<String> {
        let mut args = vec![command.into()];
        for (key, value) in pairs {
            args.push((*key).into());
            args.push(value.clone());
        }
        args
    }
    fn common(root: &Path, manifest: &Manifest) -> Vec<(&'static str, String)> {
        vec![
            (
                "--manifest",
                root.join("manifest.json").display().to_string(),
            ),
            (
                "--manifest-blake3",
                blake3::hash(&serde_json::to_vec(manifest).unwrap())
                    .to_hex()
                    .to_string(),
            ),
            (
                "--observations",
                root.join("observations.json").display().to_string(),
            ),
            ("--sources", root.join("sources.json").display().to_string()),
        ]
    }
    fn manifest_only(root: &Path, manifest: &Manifest) -> Vec<(&'static str, String)> {
        vec![
            (
                "--manifest",
                root.join("manifest.json").display().to_string(),
            ),
            (
                "--manifest-blake3",
                blake3::hash(&serde_json::to_vec(manifest).unwrap())
                    .to_hex()
                    .to_string(),
            ),
        ]
    }

    #[test]
    fn score_is_pinned_fixed_denominator_and_error_is_a_miss() {
        let root = temp();
        let (manifest, mut observations, _) = fixture(&root);
        observations[0].outcome = Outcome::Error;
        observations[0].ranked.clear();
        observations[0].referenced.clear();
        observations[0].delivered.clear();
        fs::write(
            root.join("observations.json"),
            serde_json::to_vec(&observations).unwrap(),
        )
        .unwrap();
        let report = run(&args("score", &common(&root, &manifest))).unwrap();
        assert_eq!(report["primary"]["cases"], 1);
        assert_eq!(report["primary"]["errors"], 1);
        assert_eq!(report["primary"]["delivered"]["any"], 0);
        assert!(!report.to_string().contains("literal evidence"));
    }

    #[test]
    fn compare_cli_pins_both_arms_and_reports_reference_gains_without_inventing_delivery() {
        let root = temp();
        let (baseline, mut observations, sources) = fixture(&root);
        observations[0].delivery_observed = false;
        observations[0].delivered.clear();
        let candidate_obs = observations.clone();
        observations[0].ranked.clear();
        observations[0].referenced.clear();
        fs::write(
            root.join("observations.json"),
            serde_json::to_vec(&observations).unwrap(),
        )
        .unwrap();
        let mut candidate = baseline.clone();
        candidate.run_id = "candidate".into();
        let candidate_bytes = serde_json::to_vec(&candidate).unwrap();
        fs::write(root.join("candidate.json"), &candidate_bytes).unwrap();
        fs::write(
            root.join("candidate-observations.json"),
            serde_json::to_vec(&candidate_obs).unwrap(),
        )
        .unwrap();
        let pairs = vec![
            (
                "--baseline-manifest",
                root.join("manifest.json").display().to_string(),
            ),
            (
                "--baseline-manifest-blake3",
                blake3::hash(&serde_json::to_vec(&baseline).unwrap())
                    .to_hex()
                    .to_string(),
            ),
            (
                "--baseline-observations",
                root.join("observations.json").display().to_string(),
            ),
            (
                "--candidate-manifest",
                root.join("candidate.json").display().to_string(),
            ),
            (
                "--candidate-manifest-blake3",
                blake3::hash(&candidate_bytes).to_hex().to_string(),
            ),
            (
                "--candidate-observations",
                root.join("candidate-observations.json")
                    .display()
                    .to_string(),
            ),
            ("--sources", root.join("sources.json").display().to_string()),
        ];
        let comparison = run(&args("compare", &pairs)).unwrap();
        assert_eq!(
            comparison["primary"]["metrics"]["referenced_all"]["gains"],
            1
        );
        assert_eq!(comparison["candidate"]["primary"]["delivery_unobserved"], 1);
        assert!(comparison["candidate"]["cases"][0]["development_reviews"]
            .as_array()
            .unwrap()
            .is_empty());
        let store_path = root.join("retest-store");
        let mut init_args = vec![
            ("--store", store_path.display().to_string()),
            ("--store-id", "retest-fixture".into()),
        ];
        init_args.extend(manifest_only(&root, &baseline));
        run(&args("init", &init_args)).unwrap();
        let mut fold_args = vec![
            ("--store", store_path.display().to_string()),
            ("--at", "100".into()),
        ];
        fold_args.extend(common(&root, &baseline));
        run(&args("fold", &fold_args)).unwrap();
        let due_args = args(
            "due",
            &[
                ("--store", store_path.display().to_string()),
                ("--at", "100".into()),
            ],
        );
        let before = run(&due_args).unwrap();
        assert_eq!(before["items"], 0);
        assert_eq!(
            before["pending_retests"][0]["reason"],
            "delivery_unobserved"
        );
        run(&args("fold", &fold_args)).unwrap();
        assert_eq!(run(&due_args).unwrap(), before);
        let mut wrong = pairs.clone();
        wrong[4].1 = "0".repeat(64);
        assert!(run(&args("compare", &wrong)).is_err());
        assert_eq!(sources.digest(), baseline.source_catalog_blake3);
    }

    #[test]
    fn wrong_manifest_pin_duplicate_flags_and_missing_rows_fail_closed() {
        let root = temp();
        let (manifest, _, _) = fixture(&root);
        let mut wrong = common(&root, &manifest);
        wrong[1].1 = "0".repeat(64);
        assert!(run(&args("score", &wrong)).is_err());
        let mut duplicate = args("score", &common(&root, &manifest));
        duplicate.extend([
            "--manifest".into(),
            root.join("manifest.json").display().to_string(),
        ]);
        assert!(run(&duplicate).unwrap_err().contains("duplicate option"));
        fs::write(root.join("observations.json"), b"[]").unwrap();
        assert!(run(&args("score", &common(&root, &manifest))).is_err());
    }

    #[test]
    fn dedicated_native_store_initializes_folds_and_reads_status_due() {
        let root = temp();
        let (manifest, _, _) = fixture(&root);
        let store_path = root.join("dedicated-store");
        let mut init_args = vec![
            ("--store", store_path.display().to_string()),
            ("--store-id", "fixture".into()),
        ];
        init_args.extend(manifest_only(&root, &manifest));
        assert_eq!(run(&args("init", &init_args)).unwrap()["node_rows"], 0);
        let mut fold_args = vec![
            ("--store", store_path.display().to_string()),
            ("--at", "100".into()),
        ];
        fold_args.extend(common(&root, &manifest));
        let receipt = run(&args("fold", &fold_args)).unwrap();
        assert_eq!(receipt["reviewed_groups"], 1);
        let status = run(&args(
            "status",
            &[("--store", store_path.display().to_string())],
        ))
        .unwrap();
        assert_eq!(status["node_rows"], 0);
        assert_eq!(status["run_receipts"], 1);
        assert_eq!(status["srs_empty"], false);
        let due = run(&args(
            "due",
            &[
                ("--store", store_path.display().to_string()),
                ("--at", "31536000".into()),
            ],
        ))
        .unwrap();
        assert_eq!(due["items"], 1);
        assert_eq!(due["due_count"], 1);
        assert_eq!(due["automatic_tuning"], false);
        let mut store = Store::open_native(&store_path).unwrap();
        assert_eq!(store.node_row_count(), 0);
        store.del_raw(RUNS, manifest.run_id.as_bytes()).unwrap();
        store.commit_delta(50_000).unwrap();
        drop(store);
        assert!(run(&args(
            "status",
            &[("--store", store_path.display().to_string())]
        ))
        .is_err());
    }

    #[test]
    fn init_refuses_nonempty_or_out_of_scope_directories() {
        let root = temp();
        let (manifest, _, _) = fixture(&root);
        let occupied = root.join("occupied");
        fs::create_dir(&occupied).unwrap();
        fs::write(occupied.join("keep"), b"preserve").unwrap();
        let mut options = vec![
            ("--store", occupied.display().to_string()),
            ("--store-id", "fixture".into()),
        ];
        options.extend(manifest_only(&root, &manifest));
        assert!(run(&args("init", &options))
            .unwrap_err()
            .contains("nonempty"));
        let outside = PathBuf::from("/tmp/not-an-eval-store");
        options[0].1 = outside.display().to_string();
        assert!(run(&args("init", &options)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn status_refuses_hardlinked_store_files_and_symlink_paths() {
        let root = temp();
        let (manifest, _, _) = fixture(&root);
        let store_path = root.join("isolated");
        let mut init_args = vec![
            ("--store", store_path.display().to_string()),
            ("--store-id", "fixture".into()),
        ];
        init_args.extend(manifest_only(&root, &manifest));
        run(&args("init", &init_args)).unwrap();

        let alias = root.join("store-hardlink.mdbx");
        fs::hard_link(store_path.join("store.mdbx"), &alias).unwrap();
        let error = run(&args(
            "status",
            &[("--store", store_path.display().to_string())],
        ))
        .unwrap_err();
        assert!(error.contains("hard-linked"));

        let symlink = root.join("store-symlink");
        std::os::unix::fs::symlink(&store_path, &symlink).unwrap();
        let error = run(&args(
            "status",
            &[("--store", symlink.display().to_string())],
        ))
        .unwrap_err();
        assert!(error.contains("symlink"));
    }
}
