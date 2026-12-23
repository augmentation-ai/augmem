//! The wire. Loopback JSON over TCP, hand-rolled.
//!
//! Dependency policy: axum/hyper is ~200 transitive crates
//! for a single-origin loopback service with no TLS, no auth, no multipart and
//! no streaming. This is ~150 lines and it is one fewer supply chain in a binary
//! that is meant to be one static file.
//!
//! R3: the observability surfaces are ON THE WIRE from the first commit, not
//! added later -- `census()`, `why_not_retrievable()`, `version()`. A check that
//! cannot be asked a question by the harness is not a check.
//!
//! BINDS LOOPBACK ONLY. Design rule: nothing here exposes
//! anything to the internet. Private network only, and that is the proxy's job, not ours.

use crate::store::Store;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};

/// RESIDENT ENCODER CACHE: the wire used to spawn a fresh encoder child per /query — the nomic
/// child cold-loads ~2 GB of weights every time (~2 min), so every dense query timed out. One
/// cached encoder per era, guarded by a global mutex (encode is a serial stdio protocol;
/// serialising dense queries is correct, and warm encodes take ~ms). Era mismatch = drop and reopen
/// (never blend across eras).
static RESIDENT_ENCODER: OnceLock<
    Mutex<Option<(crate::encode::EraId, Box<dyn crate::encode::Encoder>)>>,
> = OnceLock::new();

/// One-shot query encode with a dead-child retry: if the cached child died (SIGTERM storms,
/// crashes), the first encode fails; drop the cache, reopen, retry once. Without this, a dead child
/// poisons the cache until restart. ENCODER QUARANTINE: a wedged encoder child can emit wrong-dim,
/// NaN/inf, or all-zero vectors. Blending those silently poisons the dense lane (the silent-
/// wrongness class). Returns Err(reason) for bad output so the caller's reopen-retry is the self-
/// heal; still-bad = lexical fallback with a logged cause — never a wrong vector served as truth.
fn quarantine_check(v: &[f32], expected_dim: u16) -> Result<(), String> {
    let non_finite = v.iter().any(|x| !x.is_finite());
    let zero_norm = !v.is_empty() && v.iter().all(|x| *x == 0.0);
    let bad_dim = v.len() != expected_dim as usize;
    if bad_dim || non_finite || zero_norm {
        return Err(format!(
            "encoder quarantine: dim {} (expected {}), non_finite={}, zero_norm={} — refusing to blend",
            v.len(), expected_dim, non_finite, zero_norm
        ));
    }
    Ok(())
}

fn encode_query_with_retry(
    choice: crate::encode::EncoderChoice,
    era_id: crate::encode::EraId,
    producer: &str,
    text: &str,
) -> Result<(crate::encode::EraId, Vec<f32>), String> {
    let cell = RESIDENT_ENCODER.get_or_init(|| Mutex::new(None));
    encode_with_retry_in(cell, era_id, text, &|| {
        crate::encode::open_encoder(choice, producer, &crate::encode::now_utc())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no_encoder_for_choice".to_string())
    })
}

/// The retry core of `encode_query_with_retry`, with the cache cell and the
/// encoder opener injected so the bounded-reopen contract is unit-testable
/// without a model (ENC1 item 9). Behaviour is unchanged: attempt on the
/// cached encoder; on ANY failure drop the cached encoder, reopen fresh and
/// retry exactly once. Era mismatch (cached or reopened) never blends.
fn encode_with_retry_in(
    cell: &Mutex<Option<(crate::encode::EraId, Box<dyn crate::encode::Encoder>)>>,
    era_id: crate::encode::EraId,
    text: &str,
    open: &dyn Fn() -> Result<Box<dyn crate::encode::Encoder>, String>,
) -> Result<(crate::encode::EraId, Vec<f32>), String> {
    let prepared = crate::encode::EncoderEra::query_text(text);
    encode_prepared_with_retry_in(cell, era_id, &prepared, open)
}

/// Retry already-formatted document text without applying the query recipe.
fn encode_document_with_retry(
    choice: crate::encode::EncoderChoice,
    era_id: crate::encode::EraId,
    producer: &str,
    text: &str,
) -> Result<(crate::encode::EraId, Vec<f32>), String> {
    let cell = RESIDENT_ENCODER.get_or_init(|| Mutex::new(None));
    encode_prepared_with_retry_in(cell, era_id, text, &|| {
        crate::encode::open_encoder(choice, producer, &crate::encode::now_utc())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no_encoder_for_choice".to_string())
    })
}

fn encode_prepared_with_retry_in(
    cell: &Mutex<Option<(crate::encode::EraId, Box<dyn crate::encode::Encoder>)>>,
    era_id: crate::encode::EraId,
    text: &str,
    open: &dyn Fn() -> Result<Box<dyn crate::encode::Encoder>, String>,
) -> Result<(crate::encode::EraId, Vec<f32>), String> {
    let attempt = |reopen: bool| -> Result<(crate::encode::EraId, Vec<f32>), String> {
        let mut guard = cell
            .lock()
            .map_err(|_| "encoder cache poisoned".to_string())?;
        if reopen {
            *guard = None; // drop the corpse
        }
        let stale = match guard.as_ref() {
            Some((cached_era, _)) => *cached_era != era_id,
            None => true,
        };
        if stale {
            let enc = open()?;
            if enc.era_id() != era_id {
                return Err(format!(
                    "encoder mints era {} but store index is era {} — refusing to blend",
                    enc.era_id(),
                    era_id
                ));
            }
            *guard = Some((era_id, enc));
        }
        let enc = match guard.as_mut() {
            Some((_, e)) => e,
            None => return Err("resident encoder empty".to_string()),
        };
        let reps = enc.encode(&[text]).map_err(|e| e.to_string())?;
        let era = enc.era_id();
        let r = reps.first().ok_or_else(|| "encode_empty".to_string())?;
        let v = r.to_f32();
        quarantine_check(&v, r.dim())?;
        Ok((era, v))
    };
    attempt(false).or_else(|_| attempt(true))
}

fn resident_encoder(
    choice: crate::encode::EncoderChoice,
    era_id: crate::encode::EraId,
    producer: &str,
) -> std::result::Result<
    std::sync::MutexGuard<'static, Option<(crate::encode::EraId, Box<dyn crate::encode::Encoder>)>>,
    String,
> {
    let cell = RESIDENT_ENCODER.get_or_init(|| Mutex::new(None));
    let mut guard = cell
        .lock()
        .map_err(|_| "encoder cache poisoned".to_string())?;
    let stale = match guard.as_ref() {
        Some((cached_era, _)) => *cached_era != era_id,
        None => true,
    };
    if stale {
        let enc = crate::encode::open_encoder(choice, producer, &crate::encode::now_utc())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no_encoder_for_choice".to_string())?;
        if enc.era_id() != era_id {
            return Err(format!(
                "encoder mints era {} but store index is era {} — refusing to blend",
                enc.era_id(),
                era_id
            ));
        }
        *guard = Some((era_id, enc));
    }
    Ok(guard)
}

pub const DEFAULT_PORT: u16 = 7500;

/// Env-gated so the SAME binary serves flags-off (bit-identical to `Weights::default()`) and flags-
/// on; rollback is an env clear + restart, never a binary swap. Parsed once per process. Negative
/// sibbridge W is REFUSED here as well as in the ranker — vote-never-displace on the wire.
include!("rrf_default_k.val");
pub const RRF_DEFAULT_K: f64 = RRF_DEFAULT_K_VAL;

fn served_weights() -> crate::index::Weights {
    static W: std::sync::OnceLock<crate::index::Weights> = std::sync::OnceLock::new();
    *W.get_or_init(|| {
        let mut w = crate::index::Weights::default();
        let mut applied: Vec<String> = Vec::new();
        macro_rules! ov_f64 {
            ($suffix:literal, $field:ident) => {
                if let Some(v) = crate::encode::env_augmem_or_legacy($suffix) {
                    match v.trim().parse::<f64>() {
                        Ok(x) if x.is_finite() => {
                            w.$field = x;
                            applied.push(format!("AUGMEM_{}={}", $suffix, v.trim()));
                        }
                        _ => eprintln!(
                            "augmem: ignoring unparseable AUGMEM_{}={:?} (keeping default)",
                            $suffix, v
                        ),
                    }
                }
            };
        }
        ov_f64!("BM25_K1", k1);
        ov_f64!("BM25_B", b);
        if let Some(v) = crate::encode::env_augmem_or_legacy("SIBBRIDGE") {
            match v.trim().parse::<f64>() {
                Ok(x) if x.is_finite() && x >= 0.0 => {
                    w.sibbridge = x;
                    applied.push(format!("AUGMEM_SIBBRIDGE={}", v.trim()));
                }
                Ok(_) => {
                    eprintln!(
                        "augmem: REFUSING AUGMEM_SIBBRIDGE={:?} -- negative W is vote displacement",
                        v
                    )
                }
                Err(_) => eprintln!("augmem: ignoring unparseable AUGMEM_SIBBRIDGE={:?}", v),
            }
        }
        if let Some(v) = crate::encode::env_augmem_or_legacy("SIBBRIDGE_D") {
            match v.trim().parse::<u32>() {
                Ok(x) if (1..=2).contains(&x) => {
                    w.sibbridge_d = x;
                    applied.push(format!("AUGMEM_SIBBRIDGE_D={}", v.trim()));
                }
                _ => eprintln!(
                    "augmem: ignoring AUGMEM_SIBBRIDGE_D={:?} (d must be 1 or 2)",
                    v
                ),
            }
        }
        // ranker knobs for corpus crowding.
        if let Some(v) = crate::encode::env_augmem_or_legacy("MMR_POOL") {
            match v.trim().parse::<usize>() {
                Ok(x) if (3..=512).contains(&x) => {
                    w.mmr_pool = x;
                    applied.push(format!("AUGMEM_MMR_POOL={}", v.trim()));
                }
                _ => eprintln!("augmem: ignoring AUGMEM_MMR_POOL={:?} (must be 3..=512)", v),
            }
        }
        if let Some(v) = crate::encode::env_augmem_or_legacy("NS_FAM_CAP") {
            match v.trim().parse::<usize>() {
                Ok(x) if x == 0 || (1..=16).contains(&x) => {
                    w.ns_fam_cap = x;
                    applied.push(format!("AUGMEM_NS_FAM_CAP={}", v.trim()));
                }
                _ => eprintln!(
                    "augmem: ignoring AUGMEM_NS_FAM_CAP={:?} (must be 0..=16)",
                    v
                ),
            }
        }
        if applied.is_empty() {
            eprintln!("augmem: serving weights = defaults (no override env set)");
        } else {
            eprintln!(
                "augmem: serving-weight overrides ACTIVE: {}",
                applied.join(", ")
            );
        }
        w
    })
}

/// What /query serves: the index snapshot plus the store fingerprint it was
/// built over. The pair moves atomically under one lock, so a reader can never
/// see a new index against an old stamp or vice versa.
pub(crate) type Served = (u64, crate::index::Index);

/// Shared, in-process retrieval runtime used by both HTTP serving and the
/// native stdio MCP transport. The context call intentionally enters the
/// same route/admission/refresh/render implementation as HTTP; it does not
/// open a socket or construct a second ranker.
pub(crate) struct RetrievalRuntime {
    store: Arc<Mutex<Store>>,
    idx: Arc<std::sync::RwLock<Option<Served>>>,
    rebuilding: Arc<std::sync::atomic::AtomicBool>,
    sync_refresh: bool,
}

impl RetrievalRuntime {
    pub(crate) fn new(store: Arc<Mutex<Store>>) -> Self {
        let idx = Arc::new(std::sync::RwLock::new(None));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let build_store = Arc::clone(&store);
        let build_idx = Arc::clone(&idx);
        std::thread::spawn(move || {
            let guard = build_store.lock().unwrap_or_else(|e| e.into_inner());
            match crate::index::Index::build(&guard) {
                Ok(ix) => {
                    let stamp = guard.change_stamp().unwrap_or(0);
                    eprintln!(
                        "augmem: startup index build OK — native retrieval warm (stamp {stamp})"
                    );
                    *build_idx.write().unwrap_or_else(|e| e.into_inner()) = Some((stamp, ix));
                    equiv_installed(guard.retrieval_dirty());
                    kick_ann(&build_idx, true);
                }
                Err(e) => eprintln!(
                    "augmem: startup index build FAILED: {e} — context retrieval unavailable"
                ),
            }
            drop(guard);
            census_kick(&build_store);
        });
        Self {
            store,
            idx,
            rebuilding,
            sync_refresh: false,
        }
    }

    /// Disable process-wide background store supervisors when running per-RPC
    /// stdio MCP mode so `Store` (and its `flock`) always drop synchronously
    /// before stdout is flushed.
    pub(crate) fn disable_background_supervisors() {
        disable_fresh_supervisor();
        crate::recall_feedback::disable_folder();
    }

    /// Short-lived retrieval runtime for per-RPC MCP handles. Reuses the
    /// caller's shared index cache across RPCs without spawning background
    /// threads that could retain `Arc<Mutex<Store>>` (and its flock) past the
    /// end of the RPC.
    pub(crate) fn with_shared_index(
        store: Arc<Mutex<Store>>,
        idx: Arc<std::sync::RwLock<Option<Served>>>,
    ) -> Self {
        Self {
            store,
            idx,
            rebuilding: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sync_refresh: true,
        }
    }

    fn ensure_sync_index(&self) {
        if !self.sync_refresh {
            return;
        }
        let guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let cur_stamp = guard.change_stamp().unwrap_or(0);
        let up_to_date = matches!(
            self.idx.read().unwrap_or_else(|e| e.into_inner()).as_ref(),
            Some((st, _)) if *st == cur_stamp
        );
        if !up_to_date {
            if let Ok(ix) = crate::index::Index::build(&guard) {
                *self.idx.write().unwrap_or_else(|e| e.into_inner()) = Some((cur_stamp, ix));
            }
        }
    }

    pub(crate) fn context(&self, args: &serde_json::Value) -> (u16, serde_json::Value) {
        self.ensure_sync_index();
        if !args.is_object() {
            return (
                400,
                serde_json::json!({"error":"arguments must be an object"}),
            );
        }
        let Some(query) = args.get("query").and_then(serde_json::Value::as_str) else {
            return (400, serde_json::json!({"error":"query must be a string"}));
        };
        if query.trim().is_empty() || query.len() > 16_384 {
            return (
                400,
                serde_json::json!({"error":"query must be 1..16384 UTF-8 bytes"}),
            );
        }
        let allowed = [
            "query",
            "k",
            "ns",
            "project_id",
            "exclude_ns",
            "render",
            "budget_bytes",
            "session_id",
            "brief_id",
            "must_recall",
            "shown",
        ];
        if let Some(key) = args
            .as_object()
            .and_then(|o| o.keys().find(|k| !allowed.contains(&k.as_str())))
        {
            return (
                400,
                serde_json::json!({"error":format!("unsupported context argument: {key}")}),
            );
        }
        let mut pairs = vec![("q", query.to_owned())];
        for (key, target) in [
            ("k", "k"),
            ("ns", "ns"),
            ("project_id", "project"),
            ("exclude_ns", "exclude_ns"),
            ("render", "render"),
            ("budget_bytes", "budget_bytes"),
            ("session_id", "session_id"),
            ("brief_id", "brief_id"),
            ("must_recall", "must_recall"),
            ("shown", "shown"),
        ] {
            if let Some(value) = args.get(key) {
                let value = if matches!(key, "k" | "budget_bytes") {
                    match value.as_u64() {
                        Some(n) if key == "k" && (1..=32).contains(&n) => n.to_string(),
                        Some(n) if key == "budget_bytes" && (512..=32768).contains(&n) => {
                            n.to_string()
                        }
                        _ => {
                            return (
                                400,
                                serde_json::json!({"error":format!("{key} is outside its supported integer bounds")}),
                            )
                        }
                    }
                } else {
                    match value.as_str() {
                        Some(s) => s.to_owned(),
                        None => {
                            return (
                                400,
                                serde_json::json!({"error":format!("{key} must be a string")}),
                            )
                        }
                    }
                };
                if key == "render" && !matches!(value.as_str(), "v2" | "v3") {
                    return (400, serde_json::json!({"error":"render must be v2 or v3"}));
                }
                if key == "project_id" {
                    let trimmed = value.trim();
                    let forwarded = match trimmed.get(..8) {
                        Some(prefix) if prefix.eq_ignore_ascii_case("project:") => {
                            trimmed[8..].trim()
                        }
                        _ => trimmed,
                    };
                    if forwarded.is_empty() || forwarded.eq_ignore_ascii_case("global") {
                        continue;
                    }
                    pairs.push((target, forwarded.to_owned()));
                    continue;
                }
                pairs.push((target, value));
            }
        }
        let path = format!(
            "/context?{}",
            pairs
                .iter()
                .map(|(k, v)| format!("{k}={}", encode_query_value(v)))
                .collect::<Vec<_>>()
                .join("&")
        );
        if self.sync_refresh {
            if let Some(reply) = crate::acl::route_gate("/context") {
                return reply;
            }
            return route_inner(
                &self.store,
                &self.idx,
                &path,
                &self.rebuilding,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
                None,
            );
        }
        route(
            &self.store,
            &self.idx,
            &path,
            &self.rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        )
    }

    fn store(&self) -> &Arc<Mutex<Store>> {
        &self.store
    }
}

fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// ERA CACHE: the served store has exactly one era per process lifetime (eras change only on
/// migration nights). Query threads used to take store.lock() to read the era record on EVERY dense
/// query; during a rebuild that lock is held across the whole Index::build (~2min warm, ~40min
/// cold), so queries queued behind it — the last hang class of the port-race night. Cache (EraId,
/// EncoderEra) once; a mismatched id (which means a migration happened under us) re-reads under the
/// lock.
static ERA_CACHE: std::sync::OnceLock<
    std::sync::Mutex<Option<(crate::encode::EraId, crate::encode::EncoderEra)>>,
> = std::sync::OnceLock::new();

/// EMPTY STORE: the era to save in when the index holds no vector yet. Store set-up (`augmem
/// encode --only-missing`) writes the encoder's era record even when there is nothing to encode. If
/// the store holds EXACTLY ONE era record, that is the era; with none, or with more than one
/// (ambiguous), the save is refused as before (retryable). With none, the store is new and its first era
/// is written (first_era_for_new_store). A lock or read failure is never mistaken for a new store. Only
/// consulted when the index has no era, so a store that already holds vectors never reaches it.
fn store_era_for_save(
    store: &Arc<Mutex<Store>>,
) -> Result<crate::encode::EraId, (u16, serde_json::Value)> {
    let class = {
        let st = conn_guard::lock_store(
            store,
            std::time::Duration::from_millis(conn_guard::probe_wait_ms()),
            &conn_guard::request_gone,
        )
        .map_err(|_| {
            save_fail(
                503,
                "store_unavailable",
                "store busy, retry shortly".into(),
                Some(5),
            )
        })?;
        classify_store_eras(&st)
    };
    match class {
        StoreEras::One(id) => Ok(id),
        // a brand-new store: only now is an encoder opened (see first_era_for_new_store)
        StoreEras::Zero => first_era_for_new_store(store),
        StoreEras::Many | StoreEras::Unreadable => Err(unsettled_era_reply(&class)),
    }
}

/// What the store's era records say, read under one store lock.
enum StoreEras {
    Zero,
    One(crate::encode::EraId),
    Many,
    /// the meta table could not be read, or the single era record does not load and validate
    Unreadable,
}

/// The retryable refusal for a store whose era is not settled: two or more era records (ambiguous, as before)
/// or an unreadable one. Never "no_encoder": these stores are not new.
fn unsettled_era_reply(class: &StoreEras) -> (u16, serde_json::Value) {
    match class {
        StoreEras::Unreadable => save_fail(
            503,
            "store_unavailable",
            "era record unreadable".into(),
            Some(5),
        ),
        _ => save_fail(
            503,
            "warming_up",
            "index carries no era record".into(),
            Some(5),
        ),
    }
}

fn classify_store_eras(st: &Store) -> StoreEras {
    // Era keys come from the store directory, not a value scan: the native value scan silently skips rows whose
    // page cannot be decoded, which would turn an unreadable era into "no era" (a new store).
    let Ok(keys) = st.raw_keys("meta") else {
        return StoreEras::Unreadable;
    };
    let found: Vec<&Vec<u8>> = keys
        .iter()
        .filter(|k| k.len() == 12 && k.starts_with(b"era:"))
        .take(2)
        .collect();
    match found.as_slice() {
        [] => StoreEras::Zero,
        [key] => {
            let mut id = [0u8; 8];
            id.copy_from_slice(&key[4..]);
            let id = crate::encode::EraId(id);
            // Load and validate exactly as the save path will load it next. A listed era that reads as absent
            // (an undecodable page) or fails to parse or validate is unreadable, never a new store.
            match crate::encode::load_era(st, id) {
                Ok(Some(_)) => StoreEras::One(id),
                _ => StoreEras::Unreadable,
            }
        }
        _ => StoreEras::Many,
    }
}

/// First save on a store that has no era record yet: use the resident encoder if one is loaded, else open the configured
/// one (it stays resident, so this save's encode does not load it twice), and write its era record durably. No encoder ->
/// one clear, non-retryable refusal instead of a retry loop. Only called after the store was seen to hold NO era record.
fn first_era_for_new_store(
    store: &Arc<Mutex<Store>>,
) -> Result<crate::encode::EraId, (u16, serde_json::Value)> {
    let cell = RESIDENT_ENCODER.get_or_init(|| Mutex::new(None));
    let era = {
        let mut enc = cell.lock().map_err(|_| {
            save_fail(
                503,
                "encoder_unavailable",
                "encoder cache poisoned".into(),
                Some(5),
            )
        })?;
        if enc.is_none() {
            let producer = format!("augmem/{} wire-save", env!("CARGO_PKG_VERSION"));
            let opened = crate::encode::open_encoder(
                crate::encode::EncoderChoice::from_env(),
                &producer,
                &crate::encode::now_utc(),
            );
            match opened {
                Ok(Some(e)) => {
                    let id = e.era().id();
                    *enc = Some((id, e));
                }
                Ok(None) | Err(_) => {
                    let why = match opened {
                        Err(e) => e.to_string(),
                        _ => "AUGMEM_ENCODER is none/off".into(),
                    };
                    // the first line only: the reason, not the encoder's full help text
                    let why: String = why.lines().next().unwrap_or("").chars().take(160).collect();
                    if why.contains("compatibility profile") {
                        return Err(save_fail(503, "profile_mismatch", why, None));
                    }
                    let (code, mut b) = save_fail(
                        503,
                        "no_encoder",
                        format!(
                            "this new store has no embedding model, so it cannot save yet ({why}). Run scripts/fetch-models.sh, \
                             point AUGMEM_MODELS (or AUGMEM_MODEL_PATH and AUGMEM_TOKENIZER_PATH) at the models, then restart augmem"
                        ),
                        None,
                    );
                    b["retryable"] = serde_json::json!(false);
                    b["requires_config"] = serde_json::json!(true);
                    return Err((code, b));
                }
            }
        }
        match enc.as_ref() {
            Some((_, e)) => e.era().clone(),
            None => {
                return Err(save_fail(
                    503,
                    "encoder_unavailable",
                    "no encoder".into(),
                    Some(5),
                ))
            }
        }
    };
    let mut st = save_lock_store(store)?;
    // recheck under the save lock: another save may have written the era meanwhile
    let class = classify_store_eras(&st);
    match class {
        StoreEras::Zero => {
            if let Err(e) = crate::encode::store_era(&mut st, &era) {
                return Err(save_error_reply(
                    "era record write failed",
                    &e,
                    save_store_write_poisoned(&st),
                ));
            }
            Ok(era.id())
        }
        StoreEras::One(id) => Ok(id),
        StoreEras::Many | StoreEras::Unreadable => Err(unsettled_era_reply(&class)),
    }
}

fn sole_era_in(st: &Store) -> Option<crate::encode::EraId> {
    match classify_store_eras(st) {
        StoreEras::One(id) => Some(id),
        _ => None,
    }
}

fn era_cached(
    store: &Arc<Mutex<Store>>,
    id: crate::encode::EraId,
) -> Result<crate::encode::EncoderEra, String> {
    let cell = ERA_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(g) = cell.lock() {
        if let Some((cached_id, ref era)) = *g {
            if cached_id == id {
                return Ok(era.clone());
            }
        }
    }
    let st = conn_guard::lock_store(
        store,
        std::time::Duration::from_millis(conn_guard::probe_wait_ms()),
        &conn_guard::request_gone,
    )
    .map_err(|e| format!("era store unavailable: {e:?}"))?;
    let era = crate::encode::load_era(&st, id)
        .map_err(|e| format!("era load failed: {e}"))?
        .ok_or_else(|| format!("era record missing: {id:?}"))?;
    drop(st);
    if let Ok(mut g) = cell.lock() {
        *g = Some((id, era.clone()));
    }
    Ok(era)
}

// ---------------------------------------------------------------------------
// W5-P5 ANN DENSE LANE: off-thread build / sidecar load. Inert unless
// SUBSTRATE_ANN=1 (crate::ann::enabled()).
// ---------------------------------------------------------------------------
static ANN_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn kick_ann(idx: &Arc<std::sync::RwLock<Option<Served>>>, allow_sidecar: bool) {
    if !crate::ann::enabled() || !crate::ann::begin_build() {
        return;
    }
    let idx = Arc::clone(idx);
    let dir = ANN_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| crate::ann::sidecar_dir(None));
    let spawned = std::thread::Builder::new().name("ann-build".into()).spawn(move || {
        struct EndBuild;
        impl Drop for EndBuild {
            fn drop(&mut self) {
                crate::ann::end_build();
            }
        }
        let _end = EndBuild;
        let uptime = || crate::ann::process_started().elapsed().as_secs_f64();
        let (era, stamp) = match idx.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some((st, ix)) => (ix.era().map(|e| e.0), *st),
            None => (None, 0),
        };
        let Some(era) = era else {
            crate::ann::set_status(serde_json::json!({"state": "no_vectors"}));
            return;
        };
        if allow_sidecar {
            if let Some(path) = crate::ann::find_sidecar(&dir, &era, stamp) {
                let t = std::time::Instant::now();
                match crate::ann::Hnsw::load(&path) {
                    Ok(h) if h.era == era => {
                        let load_ms = t.elapsed().as_millis() as u64;
                        let (n, hst) = (h.n, h.stamp);
                        crate::ann::install(Arc::new(h));
                        let tv = std::time::Instant::now();
                        let ok = idx.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(_, ix)| ix.ann_view().is_some()).unwrap_or(false);
                        let view_ms = tv.elapsed().as_millis() as u64;
                        eprintln!(
                            "augmem: ann sidecar loaded {} (n={n}, stamp {hst} vs index {stamp}) in {load_ms} ms, view {view_ms} ms ok={ok}; warm at uptime {:.1}s",
                            path.display(),
                            uptime()
                        );
                        crate::ann::set_status(serde_json::json!({
                            "state": if ok { "installed" } else { "sidecar_incompatible" }, "source": "sidecar",
                            "path": path.display().to_string(), "load_ms": load_ms, "view_ms": view_ms,
                            "sidecar_stamp": hst, "index_stamp": stamp, "warm_at_uptime_s": uptime(),
                        }));
                        if ok {
                            return;
                        }
                    }
                    Ok(_) => eprintln!("augmem: ann sidecar {} era mismatch; rebuilding", path.display()),
                    Err(e) => eprintln!("augmem: ann sidecar {} refused: {e}; rebuilding", path.display()),
                }
            }
        }
        crate::ann::set_status(serde_json::json!({"state": "building", "index_stamp": stamp, "started_uptime_s": uptime()}));
        let ts = std::time::Instant::now();
        let snap = idx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|(st, ix)| ix.ann_snapshot().map(|s| (s, *st)));
        let Some(((ids, v16, dim), stamp)) = snap else {
            crate::ann::set_status(serde_json::json!({"state": "no_vectors"}));
            return;
        };
        let snapshot_ms = ts.elapsed().as_millis() as u64;
        let params = crate::ann::Params::from_env();
        let g = crate::ann::global();
        g.progress.store(0, std::sync::atomic::Ordering::Relaxed);
        eprintln!(
            "augmem: ann build start n={} dim={dim} (snapshot {snapshot_ms} ms) m={} ef_c={} threads={}",
            ids.len(), params.m, params.ef_c, params.threads
        );
        let h = crate::ann::Hnsw::build(ids, v16, dim, params, era, stamp, &g.progress);
        let (n, build_ms, bytes) = (h.n, h.build_ms, h.bytes());
        let h = Arc::new(h);
        crate::ann::install(Arc::clone(&h));
        let tv = std::time::Instant::now();
        let ok = idx.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(_, ix)| ix.ann_view().is_some()).unwrap_or(false);
        let view_ms = tv.elapsed().as_millis() as u64;
        eprintln!(
            "augmem: ann built n={n} in {build_ms} ms ({bytes} bytes), view {view_ms} ms ok={ok}; warm at uptime {:.1}s",
            uptime()
        );
        // Persist unless the disk is tight (keep >= 30 GB free after writing).
        let need = bytes.saturating_add(1 << 20);
        let free = crate::ann::free_disk_bytes(&dir).unwrap_or(0);
        let (saved, save_ms, save_err) = if free > need + 30 * (1u64 << 30) {
            let t = std::time::Instant::now();
            match h.save(&dir) {
                Ok(p) => (Some(p.display().to_string()), t.elapsed().as_millis() as u64, None),
                Err(e) => (None, t.elapsed().as_millis() as u64, Some(e.to_string())),
            }
        } else {
            (None, 0, Some(format!("skipped: free {free} bytes < need {need} + 30 GiB")))
        };
        eprintln!("augmem: ann sidecar save: {:?} {save_ms} ms err={:?}", saved, save_err);
        crate::ann::set_status(serde_json::json!({
            "state": "installed", "source": "build", "n": n, "dim": dim, "snapshot_ms": snapshot_ms,
            "build_ms": build_ms, "view_ms": view_ms, "bytes": bytes, "index_stamp": stamp,
            "warm_at_uptime_s": uptime(), "sidecar": saved, "save_ms": save_ms, "save_err": save_err,
        }));
    });
    if spawned.is_err() {
        crate::ann::end_build();
    }
}

/// W5-P5: effective engine configuration as the process sees it, so the
/// one consolidated drop-in can be checked against the running engine.
/// Values of keys that look like credentials are redacted in the listing
/// (still hashed into `sha`).
fn effective_config_json() -> serde_json::Value {
    const PREFIXES: [&str; 8] = [
        "SUBSTRATE_",
        "KALM_",
        "ENGRAM_",
        "AUGMEM_",
        "NOMIC_",
        "MALLOC_",
        "LD_PRELOAD",
        "RUST_",
    ];
    let mut kv: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (k, v) in std::env::vars() {
        if PREFIXES.iter().any(|p| k.starts_with(p)) {
            kv.insert(k, v);
        }
    }
    let mut h = blake3::Hasher::new();
    let mut shown = serde_json::Map::new();
    for (k, v) in &kv {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\n");
        let up = k.to_ascii_uppercase();
        let secret = (up.contains("TOKEN")
            || up.contains("SECRET")
            || up.contains("PASSWORD")
            || up.ends_with("_KEY"))
            && !up.contains("PUBKEY");
        shown.insert(
            k.clone(),
            serde_json::Value::String(if secret {
                "<redacted>".into()
            } else {
                v.clone()
            }),
        );
    }
    serde_json::json!({"env": shown, "n": kv.len(), "sha": h.finalize().to_hex().to_string()})
}

pub fn serve(store: Arc<Mutex<Store>>, port: u16) -> std::io::Result<()> {
    serve_with_policy(
        store,
        port,
        crate::http_auth::BindPolicy::loopback_default(),
    )
}

pub fn write_port_file(path: &std::path::Path, port: u16) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "augmem refuses to write port file to a symlink: {}",
                    path.display()
                ),
            ));
        }
        if meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("port file path is a directory: {}", path.display()),
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    crate::http_auth::ensure_dir_no_symlink_ancestors(parent, false)?;
    let parent_fd = {
        let mut d_opts = std::fs::OpenOptions::new();
        d_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            d_opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        }
        d_opts.open(parent)?
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("augmem.port");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "port temp path is not a regular file",
            ));
        }
        f.write_all(format!("{port}\n").as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    let _ = parent_fd.sync_all();
    Ok(())
}

pub fn serve_with_policy(
    store: Arc<Mutex<Store>>,
    port: u16,
    policy: crate::http_auth::BindPolicy,
) -> std::io::Result<()> {
    serve_with_policy_and_port_file(store, port, policy, None)
}

pub fn serve_with_policy_and_port_file(
    store: Arc<Mutex<Store>>,
    port: u16,
    policy: crate::http_auth::BindPolicy,
    port_file: Option<&std::path::Path>,
) -> std::io::Result<()> {
    let policy = Arc::new(crate::http_auth::BindPolicy::new(
        policy.bind_ip,
        policy.auth.clone(),
    )?);
    let _ = crate::ann::process_started();
    if crate::ann::enabled() {
        let sp = store.lock().ok().and_then(|s| s.snapshot_path());
        let _ = ANN_DIR.set(crate::ann::sidecar_dir(sp.as_deref()));
    }
    let source_api = Arc::new(crate::evidence::source_api::Api::from_env()?);
    let listener = TcpListener::bind((policy.bind_ip, port))?;
    let actual_port = listener.local_addr()?.port();
    if let Some(pf) = port_file {
        write_port_file(pf, actual_port)?;
    }
    // engine-r16 W3-P1: live paths tree (write-path hook + background warm).
    // Installed before any other thread can write. Flag off: nothing.
    if crate::paths::enabled() {
        crate::paths_live::install(&store);
    }
    // W1-P1: core-block auto-section refresher (no-op unless SUBSTRATE_BLOCKS=1)
    crate::block::spawn_refresher(Arc::clone(&store));
    // RECALL-META: in-engine recall tuner (no-op unless SUBSTRATE_TUNER=1)
    crate::tuner::start(Arc::clone(&store), actual_port);
    // the /query route was rebuilding Index::build per request
    // (~126s on the 655k canon) — unusable over the wire. Build ONCE at
    // startup, serve many; readers take the read lock per query.
    //
    // Rows written by another process while the server ran (the CLI ingest) were invisible to
    // /query — the store's backends open a fresh read txn per call, so /census and /node saw the
    // writes, but /query answered from this startup snapshot forever and a write-then-read returned
    // []. The fix is refresh_if_stale(): every /query first compares a CHEAP store fingerprint
    // (nodes-table row count) against the stamp this snapshot was built over and rebuilds only on
    // drift.
    let runtime = RetrievalRuntime::new(Arc::clone(&store));
    let idx = Arc::clone(&runtime.idx);
    // REBUILD-IN-FLIGHT GATE: the slow path of refresh_if_stale used to hold idx.write() +
    // store.lock() for the WHOLE Index::build (~126s on the 655k canon), which blocked every
    // concurrent /query on the RwLock — serving went dark for the full rebuild, the exact opposite
    // of the tradeoff this file promises ("other /query requests keep answering from the stale
    // snapshot rather than blocking"). The gate flips true BEFORE any lock is taken; fast-path
    // queries see it and serve stale immediately. Only the rebuilding thread takes the write lock,
    // and only for the final swap.
    let rebuilding = Arc::clone(&runtime.rebuilding);
    // LAB: KaLM recall doc warmer, primes the SSD tier with the exact query-path passage text.
    #[cfg(feature = "kalm")]
    {
        let (wi, ws) = (Arc::clone(&idx), Arc::clone(&store));
        crate::kalm_wire::recall_warm_background(
            Arc::clone(&store),
            Arc::new(move |ids: &[u64]| {
                let rl = match wi.read() {
                    Ok(r) => r,
                    Err(_) => return ids.iter().map(|_| None).collect(),
                };
                match rl.as_ref() {
                    Some((_, ix)) => kalm_recall_docs(ids, ix, &ws),
                    None => ids.iter().map(|_| None).collect(),
                }
            }),
        );
    }
    // STARTUP BUILD OFF THE ACCEPT LOOP: building before the accept loop meant ~25 min of
    // connections queuing in the TCP backlog — /alive itself hung on cold boot. Build in a thread
    // instead: listener comes up instantly, /alive answers immediately, /query returns a clean 500
    // "not ready" until the index lands.
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                // THREAD PER CONNECTION: `handle` used to run inline on the accept loop, so any
                // slow route wedged the WHOLE server — /census does two full 655k-node scans under
                // the store lock (~87s measured on the canon), and while it ran, /alive could not
                // answer, which is exactly the failure a liveness probe exists to catch. Cheap
                // routes stay cheap regardless of what a slow route is doing.
                let store = std::sync::Arc::clone(&store);
                let idx = std::sync::Arc::clone(&idx);
                let source_api = Arc::clone(&source_api);
                let rebuilding = std::sync::Arc::clone(&rebuilding);
                let policy = Arc::clone(&policy);
                // HARDENING admission cap: thread-per-connection had no
                // ceiling, so a local flood (or the private network proxy) could spawn
                // unbounded threads. Over the cap -> immediate 503, no thread.
                // hangup: spawn_conn owns the slot, the thread and the socket lifetime.
                spawn_conn(s, move |s| {
                    handle_with_policy(
                        &store,
                        &idx,
                        s,
                        source_api.as_ref().as_ref(),
                        &rebuilding,
                        &policy,
                    )
                });
            }
            Err(e) => eprintln!("augmem: accept error: {e}"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// census: the census runs OFF the request path.
//
// Before: GET /census did `store.lock().unwrap().census()` -- two full node
// scans (40-170 s on the 655k canon) while holding the one Mutex<Store> that
// every /query takes twice via refresh_if_stale(). All recall froze.
//
// Now: one background thread (single-flight) lists node ids from the native
// directory (no record decode), then fetches nodes in slices of CENSUS_SLICE
// (default 256), taking the store lock per slice only and sleeping
// CENSUS_YIELD_MS (default 2) between slices so queued /query threads get the
// lock. The result is cached with the change_stamp it started and ended at.
//
// SNAPSHOT SEMANTICS (stated, not hidden): a sliced scan is not an atomic
// snapshot. `census_meta.snapshot_consistent` is true only when no write moved
// the change stamp during the scan; on a quiescent store the value is
// identical to the old one-shot `Store::census()` (test: census2/run_m1).
// ---------------------------------------------------------------------------
struct CensusState {
    value: Option<serde_json::Value>,
    stamp_start: u64,
    stamp_end: u64,
    computed_unix: u64,
    secs: f64,
    max_lock_hold_ms: f64,
    slices: u64,
    computing: bool,
    error: Option<String>,
    /// number of computes STARTED / index of the last compute that FINISHED
    started_idx: u64,
    finished_idx: u64,
}

static CENSUS: OnceLock<(Mutex<CensusState>, std::sync::Condvar)> = OnceLock::new();

fn census_cell() -> &'static (Mutex<CensusState>, std::sync::Condvar) {
    CENSUS.get_or_init(|| {
        (
            Mutex::new(CensusState {
                value: None,
                stamp_start: 0,
                stamp_end: 0,
                computed_unix: 0,
                secs: 0.0,
                max_lock_hold_ms: 0.0,
                slices: 0,
                computing: false,
                error: None,
                started_idx: 0,
                finished_idx: 0,
            }),
            std::sync::Condvar::new(),
        )
    })
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Start a background census if none is running. Returns true if one started.
fn census_kick(store: &Arc<Mutex<Store>>) -> bool {
    let (m, _) = census_cell();
    {
        let mut st = m.lock().unwrap_or_else(|e| e.into_inner());
        if st.computing {
            return false;
        }
        st.computing = true;
        st.started_idx += 1;
    }
    let my_idx = census_cell()
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .started_idx;
    let store = Arc::clone(store);
    std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let slice = env_u64("CENSUS_SLICE", 256).max(1) as usize;
        let yield_ms = env_u64("CENSUS_YIELD_MS", 2);
        let mut max_hold = 0f64;
        let mut slices = 0u64;
        let result: Result<(u64, u64, crate::store::Census), String> = (|| {
            let (stamp0, ids) = {
                let s = store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let _ = s.refresh();
                let st = s.change_stamp().map_err(|e| e.to_string())?;
                (st, s.node_ids().map_err(|e| e.to_string())?)
            };
            let mut acc = crate::store::CensusAcc::new();
            for chunk in ids.chunks(slice) {
                {
                    let s = store
                        .lock()
                        .map_err(|_| "store lock poisoned".to_string())?;
                    let h0 = std::time::Instant::now();
                    for id in chunk {
                        match s.get_node(*id) {
                            Ok(Some(n)) => acc.add(&n),
                            Ok(None) => {} // deleted mid-scan
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                    let h = h0.elapsed().as_secs_f64() * 1000.0;
                    if h > max_hold {
                        max_hold = h;
                    }
                    slices += 1;
                }
                if yield_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(yield_ms));
                }
            }
            let stamp1 = {
                let s = store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                s.change_stamp().map_err(|e| e.to_string())?
            };
            Ok((stamp0, stamp1, acc.finish()))
        })();
        let (m, cv) = census_cell();
        let mut st = m.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok((s0, s1, c)) => {
                st.value = Some(serde_json::to_value(c).unwrap_or(serde_json::Value::Null));
                st.stamp_start = s0;
                st.stamp_end = s1;
                st.computed_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                st.secs = t0.elapsed().as_secs_f64();
                st.max_lock_hold_ms = max_hold;
                st.slices = slices;
                st.error = None;
                eprintln!(
                    "augmem: census computed off-thread in {:.1}s ({} slices, max lock hold {:.1} ms, stamp {}->{})",
                    st.secs, slices, max_hold, s0, s1
                );
            }
            Err(e) => {
                eprintln!("augmem: census FAILED: {e}");
                st.error = Some(e);
            }
        }
        st.computing = false;
        st.finished_idx = my_idx;
        cv.notify_all();
    });
    true
}

/// /census handler. Never holds the store lock beyond an O(1) stamp probe.
///   /census          -> cached value now (flagged stale if the store moved), 202 if none yet
///   /census?wait=1   -> block THIS connection thread (not the store) until a census
///                       that started at the current stamp lands (cap 600 s)
/// W3-P6 `GET /ship/status`: role + cursor (cheap). `?parity=1` adds the
/// full parity block (primary-origin census, nodes hash, local rows), computed
/// in short lock-holding slices.
fn ship_status_route(store: &Arc<Mutex<Store>>, path: &str) -> (u16, serde_json::Value) {
    if path.contains("parity=1") {
        return match crate::ship::parity_sliced(store) {
            Ok(p) => (200, serde_json::to_value(&p).unwrap_or_default()),
            Err(crate::ship::ShipError::Busy) => (
                503,
                serde_json::json!({"error":"parity busy", "retry_after_s":5}),
            ),
            Err(e) => (500, serde_json::json!({"error": e.to_string()})),
        };
    }
    let s = match store.try_lock() {
        Ok(s) => s,
        Err(_) => {
            return (
                503,
                serde_json::json!({"error":"store busy", "retry_after_s":5}),
            )
        }
    };
    let _ = s.refresh();
    let cursor = match crate::ship::load_cursor(&s) {
        Ok(c) => c,
        Err(e) => return (500, serde_json::json!({"error": e.to_string()})),
    };
    (
        200,
        serde_json::json!({
            "role": crate::ship::role(),
            "change_stamp": s.change_stamp().ok(),
            "since": cursor.as_ref().map(|c| c.token()),
            "cursor": cursor,
            "local_prefix": crate::ship::local_prefix(),
            "local_id_base": crate::ship::LOCAL_ID_BASE,
        }),
    )
}

/// HARDENING: concurrent connection ceiling. SUBSTRATE_MAX_CONNS
/// (default 512, min 8). Slot released on drop, including on panic unwind.
static ACTIVE_CONNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
fn max_conns() -> usize {
    static M: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *M.get_or_init(|| {
        std::env::var("SUBSTRATE_MAX_CONNS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.max(8))
            .unwrap_or(512)
    })
}
struct ConnSlot;
impl ConnSlot {
    fn acquire() -> Option<ConnSlot> {
        Self::acquire_with(max_conns())
    }
    fn acquire_with(cap: usize) -> Option<ConnSlot> {
        use std::sync::atomic::Ordering::AcqRel;
        let prev = ACTIVE_CONNS.fetch_add(1, AcqRel);
        if prev >= cap {
            ACTIVE_CONNS.fetch_sub(1, AcqRel);
            return None;
        }
        Some(ConnSlot)
    }
}
impl Drop for ConnSlot {
    fn drop(&mut self) {
        ACTIVE_CONNS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
/// hangup: one place owns a connection's lifetime (slot, thread, socket). The slot is returned only after
/// the socket has been shut down; a hangup-class error (EPIPE, ECONNRESET, ...) is counted, not logged per
/// connection; a failed thread spawn drops the closure, which releases the slot and closes the socket.
fn spawn_conn<F>(s: TcpStream, run: F)
where
    F: FnOnce(TcpStream) -> std::io::Result<()> + Send + 'static,
{
    spawn_conn_with(s, ConnSlot::acquire(), max_conns(), run)
}

/// The slot and the cap are parameters so tests can drive the 503 path over a real listener with a tiny cap.
fn spawn_conn_with<F>(s: TcpStream, slot: Option<ConnSlot>, cap: usize, run: F)
where
    F: FnOnce(TcpStream) -> std::io::Result<()> + Send + 'static,
{
    let Some(slot) = slot else {
        let mut s = s;
        let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(1)));
        let _ = respond(
            &mut s,
            503,
            &serde_json::json!({"error": "server busy", "max_conns": cap}),
        );
        let _ = s.shutdown(std::net::Shutdown::Both);
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("conn".into())
        .spawn(move || {
            let _slot = slot; // declared first, dropped last: the socket is closed before the slot is returned
            let closer = hangup::Closer::new(&s);
            match run(s) {
                Ok(()) => {}
                Err(e) if hangup::is_hangup_error(&e) => hangup::note_io_hangup(&e),
                Err(e) => eprintln!("augmem: connection error: {e}"),
            }
            drop(closer);
        });
    if let Err(e) = spawned {
        eprintln!("augmem: connection thread spawn FAILED: {e}; connection dropped");
    }
}
#[cfg(test)]
mod conn_cap_tests {
    use super::*;
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[test]
    fn conn_slot_caps_and_releases() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let base = ACTIVE_CONNS.load(std::sync::atomic::Ordering::SeqCst);
        let cap = base + 2;
        let a = ConnSlot::acquire_with(cap).expect("first");
        let b = ConnSlot::acquire_with(cap).expect("second");
        assert!(
            ConnSlot::acquire_with(cap).is_none(),
            "third refused at cap"
        );
        drop(a);
        let c = ConnSlot::acquire_with(cap).expect("slot released on drop");
        drop(b);
        drop(c);
        assert_eq!(ACTIVE_CONNS.load(std::sync::atomic::Ordering::SeqCst), base);
    }
    #[test]
    fn conn_slot_released_on_panic() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let base = ACTIVE_CONNS.load(std::sync::atomic::Ordering::SeqCst);
        let r = std::thread::spawn(move || {
            let _s = ConnSlot::acquire_with(usize::MAX).unwrap();
            panic!("forced test panic");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(ACTIVE_CONNS.load(std::sync::atomic::Ordering::SeqCst), base);
    }
}

fn read_bounded_body(
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
    max: usize,
) -> Result<Vec<u8>, (u16, serde_json::Value)> {
    let len = match content_length {
        Some(n) if *n > 0 && *n <= max => *n,
        Some(n) if *n > max => {
            return Err((
                413,
                serde_json::json!({"error": "body too large", "max_bytes": max}),
            ))
        }
        _ => return Err((411, serde_json::json!({"error": "Content-Length required"}))),
    };
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).map_err(|e| {
        (
            400,
            serde_json::json!({"error": format!("short body: {e}")}),
        )
    })?;
    Ok(bytes)
}

/// W3-P6 `POST /ship/apply`: one shipped batch (ship.rs frame), applied under
/// THIS engine's store mutex -- the single writer. The served index sees the
/// new change stamp and rebuilds in the background on the next query, exactly
/// as after a primary-side write.
fn ship_apply_route(
    store: &Arc<Mutex<Store>>,
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
) -> (u16, serde_json::Value) {
    if !crate::ship::is_replica() {
        return (
            403,
            serde_json::json!({"error": "ship apply runs only on a replica (SUBSTRATE_SHIP_ROLE=replica)"}),
        );
    }
    let bytes = match read_bounded_body(content_length, reader, crate::ship::MAX_BATCH_BYTES) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let batch = match crate::ship::decode(&bytes) {
        Ok(b) => b,
        Err(e) => return (400, serde_json::json!({"error": e.to_string()})),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return (
            503,
            serde_json::json!({"error": format!("refresh failed: {e}")}),
        );
    }
    match crate::ship::apply(&mut s, &batch, crate::ship::ApplyOpts::default(), now) {
        Ok(rep) => (
            200,
            serde_json::json!({"applied": true, "report": rep, "header": batch.header}),
        ),
        Err(e) => {
            use crate::ship::ShipError as E;
            let code = match e {
                E::NotSeeded
                | E::Lineage { .. }
                | E::Anchor(_)
                | E::Gap { .. }
                | E::LocalConflict { .. } => 409,
                E::Frame(_) => 400,
                _ => 500,
            };
            (code, serde_json::json!({"error": e.to_string()}))
        }
    }
}

/// W3-P6 `POST /ship/local-ack`: JSON array of acks for local rows that were
/// proposed on the primary. Rows are kept; only the ack row is added.
fn ship_local_ack_route(
    store: &Arc<Mutex<Store>>,
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
) -> (u16, serde_json::Value) {
    let bytes = match read_bounded_body(content_length, reader, 4 << 20) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let acks: Vec<crate::ship::Ack> = match serde_json::from_slice(&bytes) {
        Ok(a) => a,
        Err(e) => {
            return (
                400,
                serde_json::json!({"error": format!("invalid JSON: {e}")}),
            )
        }
    };
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return (
            503,
            serde_json::json!({"error": format!("refresh failed: {e}")}),
        );
    }
    match crate::ship::local_ack(&mut s, &acks) {
        Ok(n) => (200, serde_json::json!({"acked": n})),
        Err(e) => (409, serde_json::json!({"error": e.to_string()})),
    }
}

fn census_route(store: &Arc<Mutex<Store>>, path: &str) -> (u16, serde_json::Value) {
    let recompute = path.contains("recompute=1");
    let wait = path.contains("wait=1") || recompute;
    let cur = {
        let s = store.lock().unwrap();
        let _ = s.refresh();
        s.change_stamp().unwrap_or(0)
    };
    let (m, cv) = census_cell();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    let mut st = m.lock().unwrap();
    // recompute=1: wait for a compute that STARTED after this call.
    let n0 = st.started_idx;
    loop {
        let have = st.value.is_some();
        let fresh = if recompute {
            st.finished_idx > n0
        } else {
            have && st.stamp_start >= cur
        };
        if fresh || !wait || std::time::Instant::now() >= deadline {
            break;
        }
        if !st.computing {
            drop(st);
            census_kick(store);
            st = m.lock().unwrap();
        }
        let (g, _) = cv
            .wait_timeout(st, std::time::Duration::from_millis(500))
            .unwrap();
        st = g;
    }
    if !wait && st.value.as_ref().is_none_or(|_| st.stamp_end != cur) && !st.computing {
        drop(st);
        census_kick(store);
        st = m.lock().unwrap();
    }
    let meta = serde_json::json!({
        "served_from_cache": true,
        "stale": st.value.is_some() && st.stamp_end != cur,
        "computing": st.computing,
        "stamp_current": cur,
        "stamp_start": st.stamp_start,
        "stamp_end": st.stamp_end,
        "snapshot_consistent": st.stamp_start == st.stamp_end,
        "computed_unix": st.computed_unix,
        "compute_secs": st.secs,
        "max_lock_hold_ms": st.max_lock_hold_ms,
        "slices": st.slices,
        "error": st.error,
    });
    match &st.value {
        Some(v) => {
            let mut out = v.clone();
            if let Some(o) = out.as_object_mut() {
                o.insert("census_meta".into(), meta);
            }
            (200, out)
        }
        None => match &st.error {
            Some(e) => (500, serde_json::json!({"error": e, "census_meta": meta})),
            None => (
                202,
                serde_json::json!({"computing": true, "census_meta": meta}),
            ),
        },
    }
}

/// Staleness check for /query. See the serve() comment for the bug this closes: an index built once
/// at startup never learned about rows another process committed afterwards.
///
/// DESIGN — why a probe instead of rebuild-on-write: the writer is a DIFFERENT
/// PROCESS (the CLI), so there is no in-process ingest path to hook; a notify
/// socket would be a second IPC surface on a hand-rolled wire. Instead every
/// /query first takes the store fingerprint — the `nodes` table's row count,
/// which is `mdb_stat` on LMDB and a key-count on the native floor, both O(1)
/// — and compares it to the stamp the snapshot was built over. Equal: serve,
/// no rebuild. Drifted: rebuild under the write lock and swap.
///
/// TRADEOFF, stated plainly: the read path pays one extra store-lock acquire
/// plus one O(1) count per query (measured in the microseconds; the hybrid
/// lane's own encoder open is thousands of times that), and a drifted store
/// pays one full Index::build (~126s on the 655k canon) on the FIRST query
/// after the write — while that rebuild runs, other /query requests keep
/// answering from the stale snapshot rather than blocking. A same-count
/// overwrite (delete one row, add another, between builds) is NOT caught by
/// this fingerprint; nothing in this deployment writes that way today and the
/// alternative is paying a hash of every row on every query.
fn rerank_ready() -> bool {
    #[cfg(feature = "kalm")]
    {
        crate::kalm_wire::ready()
    }
    #[cfg(not(feature = "kalm"))]
    {
        false
    }
}

fn rerank_armed() -> bool {
    #[cfg(feature = "kalm")]
    {
        crate::kalm_wire::armed()
    }
    #[cfg(not(feature = "kalm"))]
    {
        false
    }
}

/// RECALL-MINT E1 (`SUBSTRATE_INDEX_EQUIV=1`): tail catch-up state for the CURRENT served index.
/// `key_stamp` identifies the served index the tail cursor belongs to (reset when it changes);
/// `dirty_base` is the store's retrieval_dirty() count the served index already reflects;
/// `equiv_at` is the store stamp at which the served index was last verified equivalent to a
/// full rebuild (every id below the high-water mark examined, nothing build-included refused,
/// no index-relevant overwrite since the build).
pub(crate) struct EquivState {
    key_stamp: u64,
    key_instance: u64,
    tail_seen: u64,
    dirty_base: u64,
    equiv_at: Option<u64>,
    installed_at: Option<std::time::Instant>,
}
pub(crate) static EQUIV: std::sync::Mutex<EquivState> = std::sync::Mutex::new(EquivState {
    key_stamp: u64::MAX,
    key_instance: 0,
    tail_seen: 0,
    dirty_base: 0,
    equiv_at: None,
    installed_at: None,
});
/// A new served index was installed over a store whose retrieval_dirty() was `dirty_base`.
pub(crate) fn equiv_installed(dirty_base: u64) {
    if let Ok(mut e) = EQUIV.lock() {
        e.key_stamp = u64::MAX;
        e.tail_seen = 0;
        e.dirty_base = dirty_base;
        e.equiv_at = None;
        e.installed_at = Some(std::time::Instant::now());
    }
}
/// index_current as reported: the served snapshot stamp equals the store stamp, or (flag on) the
/// served index was verified retrieval-equivalent at exactly this store stamp.
pub(crate) fn index_current_now(stamp: Option<u64>, served: Option<u64>) -> bool {
    if stamp.is_some() && stamp == served {
        return true;
    }
    crate::store::index_equiv_from_env()
        && stamp.is_some()
        && EQUIV.lock().map(|e| e.equiv_at == stamp).unwrap_or(false)
}

/// RECALL-MINT E1: true when the served index was verified equivalent at `stamp` and is younger than
/// SUBSTRATE_INDEX_EQUIV_MAX_AGE_S (default 1800): the full rebuild would produce the same units, so
/// it is not started (each one is minutes of CPU competing with the reranker).
fn equiv_skips_rebuild(stamp: u64) -> bool {
    if !crate::store::index_equiv_from_env() {
        return false;
    }
    let max_age = std::env::var("SUBSTRATE_INDEX_EQUIV_MAX_AGE_S")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1800);
    EQUIV
        .lock()
        .map(|e| {
            e.equiv_at == Some(stamp)
                && e.installed_at
                    .map(|t| t.elapsed().as_secs() < max_age)
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// A full rebuild can take minutes. Make bounded append-only tail records
/// searchable meanwhile, without pretending old-document edits are current.
/// Each query reapplies this after a snapshot swap, so a rebuilt older snapshot
/// cannot hide recent captures. Existing append validation remains authoritative.
fn catch_up_recent_nodes(store: &Arc<Mutex<Store>>, idx: &Arc<std::sync::RwLock<Option<Served>>>) {
    let tr = crate::fresh::trace_enabled();
    let Ok(st) = store.try_lock() else {
        if tr {
            eprintln!("augmem: fresh-trace catch_up: store busy");
        }
        return;
    };
    let Ok(mut served) = idx.try_write() else {
        if tr {
            eprintln!("augmem: fresh-trace catch_up: index read-locked");
        }
        return;
    };
    let Some((stamp, ix)) = served.as_mut() else {
        return;
    };
    let now = st.change_stamp().ok();
    if now == Some(*stamp) {
        if tr {
            eprintln!("augmem: fresh-trace catch_up: stamp equal {stamp}");
        }
        return;
    }
    if crate::store::index_equiv_from_env() {
        // RECALL-MINT E1: rows Index::build itself skips (core-block heads, non-live rows) are
        // skipped here too instead of ending the catch-up: one block rotation used to hide every
        // later capture until the next full rebuild (minutes). A build-included row the append
        // path refuses (chunk, linked, other era) still stops the cursor, as before.
        let Ok(mut eq) = EQUIV.lock() else {
            return;
        };
        if eq.key_stamp != *stamp || eq.key_instance != ix.instance_id() {
            eq.key_stamp = *stamp;
            eq.key_instance = ix.instance_id();
            eq.tail_seen = ix.max_unit_id();
            eq.equiv_at = None;
        }
        let high = st.next_id().saturating_sub(1);
        let mut cur = eq.tail_seen.max(ix.max_unit_id());
        let mut blocked = false;
        let end = cur.saturating_add(256).min(high);
        let trace = crate::fresh::trace_enabled();
        let fresh_cu = crate::fresh::catchup_enabled();
        if trace {
            eprintln!("augmem: fresh-trace catch_up(equiv) start cur={cur} tail_seen={} max_unit={} high={high} end={end} stamp={stamp} now={now:?}", eq.tail_seen, ix.max_unit_id());
        }
        while cur < end {
            let id = cur + 1;
            match st.get_node(id) {
                Ok(Some(node)) => {
                    if crate::store::index_eligible(&node) {
                        if node.is_chunk() || node.parent.is_some() {
                            if trace {
                                eprintln!(
                                    "augmem: fresh-trace catch_up refused id={id}: chunk/parent"
                                );
                            }
                            blocked = true;
                            break;
                        }
                        if let Err(e) = ix.append_live_nodes(&[node]) {
                            if trace || fresh_cu {
                                eprintln!("augmem: catch_up append refused id={id}: {e}");
                            }
                            blocked = true;
                            break;
                        }
                        if trace {
                            eprintln!("augmem: fresh-trace catch_up appended id={id}");
                        }
                    }
                }
                Ok(None) => {
                    if trace {
                        eprintln!("augmem: fresh-trace catch_up id={id} not readable yet");
                    }
                    // r24 (SUBSTRATE_FRESH_CATCHUP=1): a not-yet-readable id is held (bounded grace) instead of skipped forever.
                    if fresh_cu && crate::fresh::gap_hold(id) {
                        break;
                    }
                }
                Err(e) => {
                    if trace || fresh_cu {
                        eprintln!("augmem: catch_up read error id={id}: {e}");
                    }
                    blocked = true;
                    break;
                }
            }
            cur = id;
        }
        eq.tail_seen = cur;
        eq.equiv_at = if !blocked && cur >= high && st.retrieval_dirty() == eq.dirty_base {
            now
        } else {
            None
        };
        // L20: publish what the tail proves (fresh_ledger.rs): every row inserted by a commit <= `now` is searchable unless blocked.
        ledger_publish(
            idx,
            ix.instance_id(),
            *stamp,
            if !blocked && cur >= high { now } else { None },
            if blocked { Some(cur + 1) } else { None },
            Some(cur),
        );
        // The snapshot stamp is retained: the full rebuild still owns reconciliation.
        return;
    }
    // L20: cursor scan. Was: window max_unit_id+1..+256, which never moves past an id that is not appended, so after 256 holes,
    // deleted rows, core-block heads or non-live rows no later row was reachable until the next full rebuild. The cursor advances
    // over rows Index::build itself skips (index_eligible: the rule SUBSTRATE_INDEX_EQUIV already applies, so append == rebuild still
    // holds; SUBSTRATE_FRESH_TAIL_SKIP=0 restores the old refusal). A row the append REFUSES (chunk, parent, linked, other era) still
    // stops the scan and is published as blocked_at, which the pump acts on (a debounced rebuild).
    let high = st.next_id().saturating_sub(1);
    let mut cur = ledger_cursor(idx, ix.instance_id(), *stamp, ix.max_unit_id());
    let end = cur.saturating_add(256).min(high);
    let skip_inelig = tail_skips_ineligible();
    let mut blocked_at: Option<u64> = None;
    while cur < end {
        let id = cur + 1;
        match st.get_node(id) {
            Ok(Some(node)) => {
                if skip_inelig && !crate::store::index_eligible(&node) {
                    cur = id;
                    continue;
                }
                if let Err(e) = ix.append_live_nodes(&[node]) {
                    if crate::fresh::trace_enabled() || crate::fresh::catchup_enabled() {
                        eprintln!("augmem: catch_up append refused id={id}: {e}");
                    }
                    blocked_at = Some(id);
                    break;
                }
            }
            Ok(None) => {
                if crate::fresh::catchup_enabled() && crate::fresh::gap_hold(id) {
                    break;
                }
            }
            Err(_) => {
                blocked_at = Some(id);
                break;
            }
        }
        cur = id;
    }
    ledger_publish(
        idx,
        ix.instance_id(),
        *stamp,
        if blocked_at.is_none() && cur >= high {
            now
        } else {
            None
        },
        blocked_at,
        Some(cur),
    );
    // Deliberately retain the snapshot stamp: appending new IDs does not prove
    // old IDs, deletions or relations were reconciled. Full rebuild owns that.
}

/// r24 (SUBSTRATE_FRESH_PUMP_MS=<ms>, default off): a background thread that adopts committed rows and runs the bounded delta
/// catch-up on a timer, so a fresh save becomes recallable without waiting for (and without depending on the lock luck of) the
/// next /context request. Started lazily by the first /context. Never starts a full rebuild.

#[cfg(test)]
static REFRESH_FAIL_ONCE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);
#[cfg(test)]
static REFRESH_DROP_BEFORE_RANK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// F1: how many times the allocator trim arm actually ran, and the last value it
// returned. A test reads these to prove `trim_refresh_heap` is REACHED and its
// platform arm fires, rather than merely that it compiles. Test-only so the
// release build carries no counter.
#[cfg(test)]
static TRIM_INVOCATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TRIM_LAST_RELEASED: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

#[cfg(test)]
fn trim_invocations_record(released: i32) {
    TRIM_INVOCATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    TRIM_LAST_RELEASED.store(released as i64, std::sync::atomic::Ordering::SeqCst);
}

fn lowmemory_refresh_enabled() -> bool {
    std::env::var("SUBSTRATE_LOWMEMORY_REFRESH").as_deref() == Ok("1")
}

/// Reserve the replacement slot before spawning, so the triggering request
/// cannot reacquire a read lock and starve its own worker. Destruction of the
/// returned old index belongs to that worker, never to the request thread.
fn reserve_refresh_index<T>(
    idx: &std::sync::RwLock<Option<T>>,
    release_old: bool,
) -> Result<Option<T>, ()> {
    if !release_old {
        return Ok(None);
    }
    match idx.try_write() {
        Ok(mut guard) => Ok(guard.take()),
        Err(_) => Err(()),
    }
}

#[cfg(test)]
fn prepare_refresh_index<T>(idx: &std::sync::RwLock<Option<T>>, release_old: bool) -> bool {
    match reserve_refresh_index(idx, release_old) {
        Ok(old) => {
            drop(old);
            true
        }
        Err(()) => false,
    }
}

#[cfg(test)]
static REFRESH_FAIL_SPAWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn spawn_refresh_worker(
    worker: Box<dyn FnOnce() + Send>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    #[cfg(test)]
    if REFRESH_FAIL_SPAWN.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(std::io::Error::other(
            "injected refresh thread creation failure",
        ));
    }
    std::thread::Builder::new()
        .name("index-refresh".into())
        .spawn(worker)
}

/// Free index ownership before returning allocator pages, and finish both before
/// opening/building the replacement. Runs only in the admitted refresh worker.
fn release_refresh_index_with<T>(old: Option<T>, lowmemory: bool, trim: impl FnOnce()) {
    drop(old);
    if lowmemory {
        trim();
    }
}

#[cfg(target_os = "linux")]
fn refresh_rss_bytes() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages = stat.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    // sysconf reads the platform page size and never accesses application memory.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    pages.checked_mul(page_size as u64)
}
#[cfg(not(target_os = "linux"))]
fn refresh_rss_bytes() -> Option<u64> {
    None
}

/// glibc's trim returns only free allocator pages; live model/index allocations
/// remain valid. It is an optimization, not an admission or success guarantee.
///
/// F1 (`ADDENDUM-ROGBACKUP.md` T1-6). The catalog measured a 1.77 -> 3.59 GB
/// 90-second RSS sawtooth on Android from `[anon:scudo:*]` retention after
/// sleep ticks, fixed by `mallopt(M_PURGE, 0)` on Android's Scudo allocator /
/// `malloc_trim(0)` on glibc. The glibc arm already existed; this adds the
/// Android/Scudo arm alongside it, selecting by target rather than replacing.
/// Both only release free pages and cannot invalidate a live allocation, so
/// the recall path is untouched.
///
/// The `#[cfg(test)]` `TRIM_INVOCATIONS` counter and the `SUBSTRATE_REFRESH_MEMORY_LOG`
/// before/after RSS line below are what make the hook *observable*: they let a
/// test prove the arm actually fires on this platform, instead of only that it
/// compiles.
fn trim_refresh_heap() {
    let logging = std::env::var("SUBSTRATE_REFRESH_MEMORY_LOG").as_deref() == Ok("1");
    let before = if logging { refresh_rss_bytes() } else { None };
    let started = std::time::Instant::now();

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim has no pointer arguments, preserves allocated blocks,
    // and glibc serializes allocator access. No caller-owned memory is touched.
    let released = unsafe { libc::malloc_trim(0) };

    #[cfg(target_os = "android")]
    // SAFETY: mallopt(M_PURGE, 0) takes only two integer arguments, releases
    // only free pages back to the OS (Scudo's "purge" op), and preserves
    // allocated blocks. Scudo serializes allocator access. No caller-owned
    // memory is touched. The catalog measured this exact mechanism dropping
    // the 3.59 GB retention peak back toward 1.77 GB.
    let released = unsafe { scudo_mallopt_purge() };

    #[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "android")))]
    let released = 0;

    if logging {
        eprintln!("augmem: refresh allocator trim released={released} rss_before_bytes={before:?} rss_after_bytes={:?} elapsed_ms={}",refresh_rss_bytes(),started.elapsed().as_millis());
    }
    // F1: count the invocation so a test can prove the hook fires on this
    // platform. Always compiled to a no-op-free path; only the test build pays.
    #[cfg(test)]
    trim_invocations_record(released);
}

/// Android/Scudo purge: `mallopt(M_PURGE, 0)`.
///
/// Android Bionic `<malloc.h>` defines `M_PURGE` as `-101` (Scudo's `mallopt`
/// op that releases free memory back to the kernel) and `M_PURGE_ALL` as
/// `-104` (purges every arena). The `libc` crate does NOT export `mallopt` or
/// `M_PURGE` for Android, so both are declared here rather than re-exported,
/// to avoid depending on a symbol that may be absent from a given NDK level.
///
/// Returns the Bionic `mallopt` return value (`1` on success, `0` on
/// failure/unsupported) as an `i32`-widened value, matching the `released`
/// binding the glibc arm uses.
#[cfg(target_os = "android")]
unsafe fn scudo_mallopt_purge() -> i32 {
    extern "C" {
        fn mallopt(param: std::os::raw::c_int, value: std::os::raw::c_int) -> std::os::raw::c_int;
    }
    /// Android Bionic `<malloc.h>`: release free memory in the current arena.
    const M_PURGE: std::os::raw::c_int = -101;
    // SAFETY: forwarded to Bionic's mallopt; two integer args, no pointers.
    mallopt(M_PURGE, 0)
}

// fresh_ledger.rs / fresh_tests.rs: read-your-write freshness ledger, min_stamp wait, pump.
#[path = "save_reply.rs"]
mod save_reply;

/// LAB KaLM recall docs: passage window "{prev_speaker}: {prev_body}\n{speaker}: {body}" (1500 chars) when the
/// record has a same-session previous turn (session-order map with boundary stop, else conversation stream/seq-1)
/// and both bodies are turn-sized; otherwise the record's own text.
#[cfg(feature = "kalm")]
/// What a candidate is, for the record-type switches of the rerank stage (kalm_wire::RecordKind): read from the
/// stored record, and from its parent for a chunk.
#[cfg(feature = "kalm")]
fn kalm_record_kind(id: u64, store: &Arc<Mutex<Store>>) -> crate::kalm_wire::RecordKind {
    let mut kind = crate::kalm_wire::RecordKind::default();
    let Ok(st) = store.lock() else { return kind };
    let Ok(Some(n)) = st.get_node(id) else {
        return kind;
    };
    kind.conversation =
        crate::kalm_wire::is_conversation_record(&n.content, n.conversation.is_some());
    kind.not_live = crate::kalm_wire::marked_not_live(&n.content);
    if let Some(pid) = n.parent {
        if let Ok(Some(p)) = st.get_node(pid) {
            kind.conversation = kind.conversation
                || crate::kalm_wire::is_conversation_record(&p.content, p.conversation.is_some());
            kind.not_live = kind.not_live || crate::kalm_wire::marked_not_live(&p.content);
        }
    }
    kind
}

/// SUBSTRATE_KALM_DOC_WINDOW=1: a record longer than the reranker reads is handed over as its first
/// line plus the stretch where the question's words sit closest together, placed near the START of
/// that stretch so the reranker's own length limit (KALM_DOC_MAX word pieces) cannot cut it off.
///   - question words: 3+ letters, not stop words; a word of 5+ letters also matches by its first five letters;
///   - a place's score: how many DIFFERENT question words begin within `span` characters of it (default 400);
///   - places are tried every 100 characters, so one record yields a small fixed set of texts (they can be cached);
///   - the top of the record wins a tie: a record whose top scores as well as any later place is handed over exactly
///     as before, byte for byte;
///   - conversation records (turns, sessions) are never touched: see kalm_window_applies.
pub(crate) fn kalm_best_window(doc: &str, q: &str, width: usize) -> String {
    const STOP: &[&str] = &[
        "the", "and", "for", "are", "was", "were", "what", "which", "who", "how", "why", "when",
        "where", "does", "did", "that", "this", "with", "from", "into", "about", "have", "has",
        "had", "not", "can", "should", "would", "been", "being", "its", "any", "per", "one", "our",
        "you", "your", "get", "got",
    ];
    let chars: Vec<char> = doc.chars().collect();
    if chars.len() <= width {
        return doc.to_string();
    }
    let plain = || -> String { chars[..width].iter().collect() };
    let qw: Vec<Vec<char>> = {
        let mut v: Vec<String> = q
            .split(|c: char| !c.is_alphanumeric())
            .map(|w| w.to_lowercase())
            .filter(|w| w.chars().count() >= 3 && !STOP.contains(&w.as_str()))
            .collect();
        v.sort();
        v.dedup();
        v.into_iter().map(|w| w.chars().collect()).collect()
    };
    if qw.is_empty() {
        return plain();
    }
    // every word of the record that is one of the question's words: (where it begins, which question word)
    let mut found: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_alphanumeric() {
            i += 1;
            continue;
        }
        let s = i;
        while i < chars.len() && chars[i].is_alphanumeric() {
            i += 1;
        }
        let w: Vec<char> = chars[s..i].iter().flat_map(|c| c.to_lowercase()).collect();
        if let Some(k) = qw
            .iter()
            .position(|x| *x == w || (x.len() >= 5 && w.len() >= 5 && w[..5] == x[..5]))
        {
            found.push((s, k));
        }
    }
    if found.is_empty() {
        return plain();
    }
    let span: usize = std::env::var("SUBSTRATE_KALM_DOC_WINDOW_SPAN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400usize)
        .clamp(100, width);
    let cover = |a: usize| -> usize {
        let mut seen = vec![false; qw.len()];
        let mut n = 0;
        for &(p, k) in &found {
            if p >= a && p < a + span && !seen[k] {
                seen[k] = true;
                n += 1;
            }
        }
        n
    };
    let (mut top, mut best, mut at) = (0usize, 0usize, 0usize);
    let mut a = 0;
    while a < chars.len() {
        let c = cover(a);
        if a + span <= width {
            top = top.max(c);
        } else if c > best {
            best = c;
            at = a;
        }
        a += 100;
    }
    if best <= top {
        return plain();
    }
    let head_len = chars
        .iter()
        .position(|c| *c == '\n')
        .unwrap_or(chars.len())
        .min(200);
    // begin a little before the place, on a word boundary, never inside the first line
    let mut start = at.saturating_sub(150).max(head_len);
    while start < at && !chars[start].is_whitespace() {
        start += 1;
    }
    let body_w = width.saturating_sub(head_len + 5).max(span);
    let head: String = chars[..head_len].iter().collect();
    let body: String = chars[start..(start + body_w).min(chars.len())]
        .iter()
        .collect();
    format!("{}\n... {}", head.trim_end(), body.trim_start())
}

/// The matching stretch applies when the switch is on and the record is not a conversation record.
pub(crate) fn kalm_window_applies(window_on: bool, conversation_record: bool) -> bool {
    window_on && !conversation_record
}

#[cfg(feature = "kalm")]
fn kalm_recall_docs(
    ids: &[u64],
    ix: &crate::index::Index,
    store: &Arc<Mutex<Store>>,
) -> Vec<Option<String>> {
    kalm_recall_docs_q(ids, ix, store, None)
}

#[cfg(test)]
mod kalm_window_tests {
    use super::kalm_best_window;
    fn long(head: &str, filler: &str, n: usize, tail: &str) -> String {
        format!("{head}\n{}{tail}", filler.repeat(n))
    }
    #[test]
    fn short_record_is_untouched() {
        assert_eq!(
            kalm_best_window("a short note about bolts", "bolts", 1500),
            "a short note about bolts"
        );
    }
    #[test]
    fn top_wins_when_it_matches_as_well() {
        let d = long(
            "Combat rules: bolt deflect is about 98%",
            "nothing here at all. ",
            200,
            " bolt deflect again",
        );
        assert_eq!(
            kalm_best_window(&d, "bolt deflect", 1500),
            d.chars().take(1500).collect::<String>()
        );
    }
    #[test]
    fn deep_answer_is_handed_over_near_the_start_with_the_first_line() {
        let d = long(
            "Skill page: standing rules (part 1 of 2)",
            "filler words only here. ",
            150,
            " Bolt deflect: about 98% against one shooter. More filler follows.",
        );
        let w = kalm_best_window(
            &d,
            "what share of blaster bolts get deflected against one shooter",
            1500,
        );
        assert!(
            w.starts_with("Skill page: standing rules (part 1 of 2)\n... "),
            "{}",
            &w[..60]
        );
        let at = w
            .find("about 98% against one shooter")
            .expect("the answer is handed over");
        assert!(
            at < 700,
            "the answer sits near the start, not at the cut: {at}"
        );
        assert!(w.chars().count() <= 1500);
    }
    #[test]
    fn words_close_together_beat_the_same_words_spread_out() {
        // the top has the question's words far apart; one later line has them all together
        let spread = format!(
            "Log page\ncommit one. {}memory two. {}surface three. {}",
            "x ".repeat(200),
            "y ".repeat(200),
            "z ".repeat(200)
        );
        let d = format!(
            "{spread}{} | 8ed2348 | GET api memory for the Hub Memory surface | {}",
            "pad ".repeat(300),
            "end ".repeat(50)
        );
        let w = kalm_best_window(
            &d,
            "which commit added GET /api/memory for the Hub Memory surface",
            1500,
        );
        assert!(
            w.contains("8ed2348"),
            "the row with the words together is handed over"
        );
    }
    #[cfg(feature = "kalm")]
    #[test]
    fn conversation_records_keep_their_top() {
        use super::kalm_window_applies;
        use crate::kalm_wire::is_conversation_record as conv;
        assert!(kalm_window_applies(
            true,
            conv(
                "Proj-2 repository wiki: PLAN.md Dates\nThe lease renews in March.",
                false
            )
        ));
        assert!(kalm_window_applies(
            true,
            conv(
                "Sam said on 2026-11-09 03:18 UTC (project \"Augmentation AI\"): a long message",
                false
            )
        ));
        assert!(!kalm_window_applies(
            true,
            conv(
                "Date: 2023/05/20 (Sat) 02:21\nThe farmer needs to...",
                false
            )
        ));
        assert!(!kalm_window_applies(
            true,
            conv(
                "Date: 1:56 pm on 8 May, 2023\nSpeaker: Caroline\nHey Mel!",
                false
            )
        ));
        assert!(!kalm_window_applies(
            true,
            conv("Speaker: Caroline\nHey Mel!", false)
        ));
        assert!(!kalm_window_applies(
            true,
            conv("anything in a conversation stream", true)
        ));
        assert!(!kalm_window_applies(
            false,
            conv(
                "Proj-2 repository wiki: PLAN.md Dates\nThe lease renews in March.",
                false
            )
        ));
    }
    #[test]
    fn no_usable_question_words_keeps_the_top() {
        let d = long("Head line", "abc def ghi. ", 300, " tail");
        assert_eq!(
            kalm_best_window(&d, "what is it", 1500),
            d.chars().take(1500).collect::<String>()
        );
        assert_eq!(
            kalm_best_window(&d, "zebra quartz", 1500),
            d.chars().take(1500).collect::<String>()
        );
    }
    #[test]
    fn same_record_same_question_same_text_and_other_scripts_do_not_panic() {
        let d = long(
            "Head",
            "alpha beta gamma delta. ",
            300,
            " the reservation is 25,000 bytes per row.",
        );
        assert_eq!(
            kalm_best_window(&d, "bytes reserved per row", 1500),
            kalm_best_window(&d, "bytes reserved per row", 1500)
        );
        let u = long(
            "Überschrift mit Ümlauten",
            "größe straße İstanbul ǅ 東京 données. ",
            120,
            " die Reservierung beträgt 25.000 Bytes pro Zeile.",
        );
        let w = kalm_best_window(&u, "Reservierung Bytes Zeile", 1500);
        assert!(w.contains("25.000 Bytes"));
    }
}

#[cfg(feature = "kalm")]
fn kalm_recall_docs_q(
    ids: &[u64],
    ix: &crate::index::Index,
    store: &Arc<Mutex<Store>>,
    q: Option<&str>,
) -> Vec<Option<String>> {
    let window_on = q.is_some() && std::env::var("SUBSTRATE_KALM_DOC_WINDOW").as_deref() == Ok("1");
    let st = match store.lock() {
        Ok(s) => s,
        Err(_) => return ids.iter().map(|_| None).collect(),
    };
    let fmt = |content: &str, conv_spk: Option<&str>| -> String {
        crate::kalm_wire::recall_doc_text(content, conv_spk)
    };
    ids.iter()
        .map(|id| {
            let n = st.get_node(*id).ok().flatten()?;
            let cur = fmt(
                &n.content,
                n.conversation.as_ref().map(|p| p.speaker.as_str()),
            );
            let prev_id = ix.s2_session_neighbour(*id, -1).or_else(|| {
                let p = n.conversation.as_ref()?;
                if p.sequence == 0 {
                    return None;
                }
                ix.s2_seq_lookup(&p.stream, p.sequence - 1)
            });
            let mut doc = cur.clone();
            if cur.chars().count() <= 600 {
                if let Some(pid) = prev_id.filter(|p| p != id) {
                    if let Ok(Some(pn)) = st.get_node(pid) {
                        let pv = fmt(
                            &pn.content,
                            pn.conversation.as_ref().map(|p| p.speaker.as_str()),
                        );
                        if !pv.is_empty() && pv.chars().count() <= 600 {
                            doc = format!("{pv}\n{cur}");
                        }
                    }
                }
            }
            // The matching stretch is for documents and notes. A conversation record (a turn or a
            // session: `Date:` / `Speaker:` lines, or a record in a conversation stream) keeps its top:
            // on the conversation benchmarks the stretch gained nothing and lost one question of 272
            // (LoCoMo dev) and two of 419 (LongMemEval).
            let stretch = kalm_window_applies(
                window_on,
                crate::kalm_wire::is_conversation_record(&n.content, n.conversation.is_some()),
            );
            // identsplit: code-style identifiers also as words (`maxActiveRuns (max active runs)`),
            // before the window and the 1500 cut; a passage with no identifier is unchanged byte for
            // byte (its cached encoding stays valid).
            let mut doc = crate::ident_split::expand_identifiers(&doc);
            if doc.chars().count() > 1500 {
                doc = if stretch {
                    kalm_best_window(&doc, q.unwrap_or(""), 1500)
                } else {
                    doc.chars().take(1500).collect()
                };
            }
            Some(doc)
        })
        .collect()
}

use save_reply::*;
#[cfg(test)]
#[path = "http_guard_tests.rs"]
mod http_guard_tests;
#[cfg(test)]
#[path = "save_reply_tests.rs"]
mod save_reply_tests;

#[path = "fresh_ledger.rs"]
mod fresh_ledger;
use fresh_ledger::*;
#[cfg(test)]
#[path = "fresh_tests.rs"]
mod fresh_tests;

struct RebuildReset(Arc<std::sync::atomic::AtomicBool>);
impl Drop for RebuildReset {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
        fresh_poke();
    }
}

// Snapshot refresh must not block on hangup: the /query that noticed a
// stale snapshot JOINED the "index-refresh" worker for the whole Index::build (minutes on the 23 GB
// canon): that request stalls, its client times out and hangs up, and the install `idx.write()`
// queues every NEW reader behind in-flight rerank readers (std RwLock is writer-preferring) so the
// swap stalls /query too. An earlier change removed the join but nothing noticed the vanished clients (458
// CLOSE-WAIT). This version:
//  1. never joins: the request serves the previous index (+ catch_up_recent_nodes) and waits at most
//     SUBSTRATE_REFRESH_WAIT_MS (default 0), in 5 ms slices that also probe the client socket
//     (hangup::current_gone), so a hangup ends the wait at once and the request unwinds ;
//  2. installs the rebuilt index with try_write polling, so no waiting writer ever blocks new readers
//     (blocking write after SUBSTRATE_REFRESH_SWAP_PATIENCE_MS, default 10000), and frees the OLD index
//     after the lock is released;
//  3. runs the rebuild thread at nice +SUBSTRATE_REFRESH_NICE (default 10, 0 = off; Linux per-thread) so
//     the rebuild does not take CPU from rerank.
// The detached worker owns no socket, no ConnSlot, no Peer; it clears `rebuilding` itself (RebuildReset).
fn refresh_wait_ms() -> u64 {
    std::env::var("SUBSTRATE_REFRESH_WAIT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .min(60_000)
}

fn refresh_swap_patience_ms() -> u64 {
    std::env::var("SUBSTRATE_REFRESH_SWAP_PATIENCE_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(10_000)
        .min(600_000)
}

fn refresh_nice_inc() -> i32 {
    std::env::var("SUBSTRATE_REFRESH_NICE")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .unwrap_or(10)
        .clamp(0, 19)
}

/// Lower the scheduling priority of the CALLING thread only (Linux nice is per thread). Best effort.
#[cfg(target_os = "linux")]
fn lower_refresh_priority() {
    let inc = refresh_nice_inc();
    if inc == 0 {
        return;
    }
    // SAFETY: nice(2) touches no memory; on Linux it changes only the calling thread's nice value.
    let _ = unsafe { libc::nice(inc) };
}
#[cfg(not(target_os = "linux"))]
fn lower_refresh_priority() {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshWait {
    Finished,
    Capped,
    ClientGone,
}

/// Wait at most `cap` for `finished()`, in `slice` steps, leaving early when `gone()` says the client hung up.
/// A zero cap never sleeps.
fn wait_refresh_bounded(
    finished: &dyn Fn() -> bool,
    gone: &dyn Fn() -> bool,
    cap: std::time::Duration,
    slice: std::time::Duration,
) -> RefreshWait {
    let t0 = std::time::Instant::now();
    loop {
        if finished() {
            return RefreshWait::Finished;
        }
        if gone() {
            return RefreshWait::ClientGone;
        }
        let el = t0.elapsed();
        if el >= cap {
            return RefreshWait::Capped;
        }
        std::thread::sleep(slice.min(cap - el));
    }
}

/// The requesting turn never waits for the whole build. A finished worker is reaped; an unfinished one is
/// detached (it keeps running and installs by atomic swap).
fn await_refresh_worker_with(
    worker: std::thread::JoinHandle<()>,
    cap: std::time::Duration,
    gone: &dyn Fn() -> bool,
) -> RefreshWait {
    let out = wait_refresh_bounded(
        &|| worker.is_finished(),
        gone,
        cap,
        std::time::Duration::from_millis(5),
    );
    match out {
        RefreshWait::Finished => {
            let _ = worker.join();
        }
        RefreshWait::ClientGone => {
            hangup::note_cancel("refresh-wait", "refresh");
            drop(worker);
        }
        RefreshWait::Capped => drop(worker),
    }
    out
}

fn await_refresh_worker(worker: std::thread::JoinHandle<()>) -> RefreshWait {
    await_refresh_worker_with(
        worker,
        std::time::Duration::from_millis(refresh_wait_ms()),
        &|| hangup::enabled() && hangup::current_gone(),
    )
}

/// Install a rebuilt index. try_write polling means the swap never sits in the lock queue as a waiting
/// writer, so readers that arrive while it waits for in-flight queries are served at once. After the
/// patience window it falls back to a blocking write (the swap must land). The OLD index is dropped
/// after the lock is released. Returns false when a newer-or-equal stamp is already installed.
fn install_refreshed_index(
    idx: &std::sync::RwLock<Option<Served>>,
    stamped: u64,
    ix: crate::index::Index,
) -> bool {
    install_refreshed_index_with(
        idx,
        stamped,
        ix,
        std::time::Duration::from_millis(refresh_swap_patience_ms()),
    )
}

/// the same with an explicit patience window (the tests pass their own). A poisoned lock is recovered, never
/// unwrapped: the data is a snapshot replaced by one mem::replace, so a panic elsewhere cannot leave it half written.
fn install_refreshed_index_with(
    idx: &std::sync::RwLock<Option<Served>>,
    stamped: u64,
    ix: crate::index::Index,
    patience: std::time::Duration,
) -> bool {
    let started = std::time::Instant::now();
    let mut ix = Some(ix);
    let swap =
        |wl: &mut Option<Served>, ix: &mut Option<crate::index::Index>| -> Option<Option<Served>> {
            if matches!(wl.as_ref(), Some((st, _)) if *st >= stamped) {
                return None;
            }
            let new = ix.take()?;
            Some(wl.replace((stamped, new)))
        };
    let outcome = loop {
        match idx.try_write() {
            Ok(mut wl) => break swap(&mut wl, &mut ix),
            Err(std::sync::TryLockError::WouldBlock) if started.elapsed() < patience => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(std::sync::TryLockError::Poisoned(p)) => {
                let mut wl = p.into_inner();
                break swap(&mut wl, &mut ix);
            }
            Err(_) => {
                eprintln!("augmem: index swap: try_write starved past the {} ms patience; blocking write (new readers queue until it lands)", patience.as_millis());
                let mut wl = idx.write().unwrap_or_else(|p| p.into_inner());
                break swap(&mut wl, &mut ix);
            }
        }
    };
    match outcome {
        Some(old) => {
            drop(old);
            true
        }
        None => false,
    }
}

#[cfg(test)]
static REFRESH_SLOW: Mutex<Option<(std::path::PathBuf, u64)>> = Mutex::new(None);
#[cfg(test)]
fn refresh_test_delay(path: &std::path::Path) {
    let ms = match REFRESH_SLOW.lock().unwrap().as_ref() {
        Some((p, ms)) if p.as_path() == path => *ms,
        _ => 0,
    };
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

fn refresh_if_stale(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    rebuilding: &Arc<std::sync::atomic::AtomicBool>,
    wait_for_build: bool,
) {
    trigger_refresh(store, idx, rebuilding, wait_for_build); // L20: refresh_if_stale_mode + remember a trigger dropped by a rebuild in flight
}

fn refresh_if_stale_mode(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    rebuilding: &Arc<std::sync::atomic::AtomicBool>,
    wait_for_build: bool,
    lowmemory: bool,
) {
    use std::sync::atomic::Ordering;
    if rebuilding.load(Ordering::Acquire) {
        defer_refresh();
        return;
    }
    let (stamp_now, path, cipher, dirty_at_spawn) = {
        // the probe may wait for a busy store / index only while the client is still there, and only up to
        // SUBSTRATE_FRESH_PROBE_WAIT_MS (conn_guard.rs); on hangup or cap it is skipped, as lowmemory mode does.
        let s = if lowmemory {
            match store.try_lock() {
                Ok(s) => s,
                Err(_) => return,
            }
        } else {
            match conn_guard::lock_store_for_probe(store) {
                Some(s) => s,
                None => return,
            }
        };
        if let Err(e) = s.refresh() {
            eprintln!("augmem: staleness probe failed: {e}");
            return;
        }
        (
            s.change_stamp(),
            s.snapshot_path(),
            s.snapshot_cipher(),
            s.retrieval_dirty(),
        )
    };
    let Ok(stamp_now) = stamp_now else {
        return;
    };
    let has_index = {
        let guard = if lowmemory {
            match idx.try_read() {
                Ok(g) => g,
                Err(_) => return,
            }
        } else {
            match conn_guard::read_idx_for_probe(idx) {
                Some(g) => g,
                None => return,
            }
        };
        if matches!(guard.as_ref(), Some((st, _)) if *st == stamp_now) {
            return;
        }
        guard.is_some()
    };
    if has_index && equiv_skips_rebuild(stamp_now) {
        return;
    }
    let Some(path) = path else {
        eprintln!("augmem: refresh requires native snapshot backend");
        return;
    };
    if rebuilding
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        defer_refresh();
        return;
    }
    let old = match reserve_refresh_index(idx, lowmemory) {
        Ok(old) => old,
        Err(()) => {
            rebuilding.store(false, Ordering::Release);
            return;
        }
    };
    let idx = Arc::clone(idx);
    let rebuilding = Arc::clone(rebuilding);
    let store_w = Arc::clone(store); // L20: the worker runs the tail catch-up right after installing
                                     // A rebuild owns a separate read-only native view, never the serving
                                     // store mutex. The requesting turn can use the last completed index.
                                     // The closure owns reset even if thread creation fails and drops it.
    let reset = RebuildReset(rebuilding);
    let worker = spawn_refresh_worker(Box::new(move || {
        let _reset = reset;
        lower_refresh_priority();
        #[cfg(test)]
        refresh_test_delay(&path);
        release_refresh_index_with(old, lowmemory, trim_refresh_heap);
        let result = (|| {
            #[cfg(test)]
            {
                let mut fail = REFRESH_FAIL_ONCE.lock().unwrap();
                if fail.as_ref() == Some(&path) {
                    *fail = None;
                    return Err(crate::store::StoreError::NotOurStore);
                }
            }
            let snapshot = Store::open_native_readonly_file_with_cipher(&path, cipher.clone())?;
            let stamped = snapshot.change_stamp()?;
            let ix = crate::index::Index::build(&snapshot)?;
            Ok::<_, crate::store::StoreError>((stamped, ix))
        })();
        match result {
            Ok((stamped, ix)) => {
                if install_refreshed_index(&idx, stamped, ix) {
                    equiv_installed(dirty_at_spawn);
                    eprintln!("augmem: background native snapshot index rebuilt (stamp {stamped})");
                    // L20: rows committed while this build ran are not in its snapshot; apply the bounded tail catch-up now (the pump finishes the rest).
                    catch_up_recent_nodes(&store_w, &idx);
                }
            }
            Err(e) => eprintln!("augmem: background index rebuild FAILED: {e}"),
        }
    }));
    match worker {
        Ok(worker) if wait_for_build && !lowmemory => {
            let _ = await_refresh_worker(worker);
        }
        Ok(_) => {}
        Err(e) => eprintln!("augmem: refresh worker creation FAILED: {e}; retry allowed"),
    }
}

/// Lab fence for /relations-load (unchanged literal; trailing slash is part of it).
const RELATIONS_FENCE_ROOT: &str = "/var/lib/augmem/lab/";

// WIRE1-BEGIN fence Canonical-path fence predicate. Returns the CANONICAL regular-file path
// when `file` resolves (symlinks and `..` followed) to a location under the canonical `root`; the
// caller must read the RETURNED path, never the original input. PermissionDenied = outside the
// fence or not a regular file; other errors (NotFound ...) pass through. Component-aware
// (`Path::starts_with`), so a sibling like `lab-sibling` does not match root `lab`. NOT race-free:
// see TOCTOU note at the call site.
fn fenced_file(root: &std::path::Path, file: &str) -> std::io::Result<std::path::PathBuf> {
    let root = root.canonicalize()?;
    let resolved = std::path::Path::new(file).canonicalize()?;
    if !resolved.starts_with(&root) || !resolved.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "file outside lab fence or not regular",
        ));
    }
    Ok(resolved)
}
// WIRE1-END fence

// WIRE1-BEGIN header-frame Total header-block budget in bytes (all header lines + the
// terminating blank line).
const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Maximum number of non-blank header lines. Same status as above (proposal).
const MAX_HEADER_COUNT: usize = 100;

#[derive(Debug)]
enum HeaderError {
    /// EOF before the blank-line terminator, or a final line without '\n'.
    Incomplete,
    /// A line (or the running total) exceeded MAX_HEADER_BYTES.
    TooLarge,
    /// More than MAX_HEADER_COUNT non-blank header lines.
    TooMany,
    /// Underlying read failure (e.g. the 5 s read timeout): propagated as before.
    Io(std::io::Error),
}

impl From<std::io::Error> for HeaderError {
    fn from(e: std::io::Error) -> Self {
        HeaderError::Io(e)
    }
}

/// Bounded header drain. `Read::take` caps what a single `read_line` may buffer, so an endless
/// header line cannot allocate unbounded memory before rejection. CRLF and bare LF terminators are
/// both accepted, as before. Does NOT add a wall-clock deadline or thread admission control (the 5
/// s inactivity read timeout is unchanged) and does not parse header grammar, Content-Length or
/// bodies.
fn drain_headers<R: BufRead>(reader: &mut R) -> Result<(), HeaderError> {
    drain_headers_with_length(reader).map(|_| ())
}

/// NATIVE-SAVE: the same bounded drain, but capture a Content-Length (0 when absent). Duplicate
/// content-length headers or a non-numeric value are rejected exactly like source_api's POST path.
fn drain_headers_with_length<R: BufRead>(reader: &mut R) -> Result<Option<usize>, HeaderError> {
    drain_headers_with_length_and_auth(reader, None).map(|(l, _)| l)
}

fn drain_headers_with_length_and_auth<R: BufRead>(
    reader: &mut R,
    auth: Option<&crate::http_auth::HttpAuthToken>,
) -> Result<(Option<usize>, bool), HeaderError> {
    let mut used = 0usize;
    let mut count = 0usize;
    let mut length: Option<usize> = None;
    let mut auth_seen = false;
    let mut auth_ok = auth.is_none();
    loop {
        let mut line = String::new();
        let n = (&mut *reader)
            .take((MAX_HEADER_BYTES - used + 1) as u64)
            .read_line(&mut line)?;
        if n == 0 {
            return Err(HeaderError::Incomplete);
        }
        if n > MAX_HEADER_BYTES - used {
            return Err(HeaderError::TooLarge);
        }
        if !line.ends_with('\n') {
            return Err(HeaderError::Incomplete);
        }
        used += n;
        if line == "\r\n" || line == "\n" {
            return Ok((length, auth_ok));
        }
        let raw_line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line.as_str());
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            return Err(HeaderError::Incomplete);
        }
        if raw_line
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(HeaderError::Incomplete);
        }
        if let Some((name, value)) = raw_line.split_once(':') {
            if name.is_empty() || name.contains([' ', '\t']) {
                return Err(HeaderError::Incomplete);
            }
            let value = value.trim_matches(|c| c == ' ' || c == '\t');
            if name.eq_ignore_ascii_case("x-augmem-actor") {
                context_deadline::set_actor(value);
            }
            crate::acl::note_header(name, value);
            if let Some(tok) = auth {
                if name.eq_ignore_ascii_case("authorization") {
                    if auth_seen {
                        auth_ok = false; // duplicate Authorization header always rejected
                    } else {
                        auth_seen = true;
                        auth_ok = tok.verify_bearer_header(value);
                    }
                }
            }
            if name.eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(HeaderError::Incomplete); // duplicate
                }
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HeaderError::Incomplete);
                }
                length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| HeaderError::Incomplete)?,
                );
            }
        }
        count += 1;
        if count > MAX_HEADER_COUNT {
            return Err(HeaderError::TooMany);
        }
    }
}
// WIRE1-END header-frame

// WIRE1-BEGIN request-line Parse an HTTP request line into (method, target). Contract: exactly
// three whitespace-separated fields, the third being `HTTP/1.0` or `HTTP/1.1` (case-sensitive).
// Anything else -> None (caller answers 400). Tokenization stays `split_whitespace` (compatible
// with the old parser), so every previously valid line yields the identical (method, target). NOT a
// full HTTP grammar: method/target charset and routing stay owner code.
fn parse_request_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return None;
    }
    Some((method, target))
}
// WIRE1-END request-line

/// A refusal closes with the client's request body possibly unread; the kernel would then answer the
/// peer's next packet with RST and could destroy the response before it is read. So read what the request
/// says is still coming, and stop as soon as it has all arrived: no declared body means no wait at all, a
/// declared length means reading that many bytes (never more than 1 MiB, never idle longer than 50 ms), and
/// only a body of unknown size (chunked, repeated or unreadable Content-Length) falls back to the old
/// best-effort drain to EOF under a 200 ms deadline. Every error is ignored.
fn drain_unread<R: Read>(
    reader: &mut R,
    stream: &TcpStream,
    body: crate::http_guard::DeclaredBody,
) {
    use crate::http_guard::DeclaredBody;
    const CAP: u64 = 1_048_576;
    let (want, idle_ms) = match body {
        DeclaredBody::Absent => return,
        DeclaredBody::Len(n) => (n.min(CAP), 50),
        DeclaredBody::Unknown => (CAP, 200),
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(idle_ms)));
    let mut buf = [0u8; 4096];
    let mut total = 0u64;
    while total < want {
        let room = ((want - total) as usize).min(buf.len());
        match reader.read(&mut buf[..room]) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n as u64,
        }
    }
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
}

fn handle(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    stream: TcpStream,
    source_api: Option<&crate::evidence::source_api::Api>,
    rebuilding: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    let policy = crate::http_auth::BindPolicy::loopback_default();
    handle_with_policy(store, idx, stream, source_api, rebuilding, &policy)
}

fn handle_with_policy(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    mut stream: TcpStream,
    source_api: Option<&crate::evidence::source_api::Api>,
    rebuilding: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    policy: &crate::http_auth::BindPolicy,
) -> std::io::Result<()> {
    let rebuilding = std::sync::Arc::clone(rebuilding);
    // W6-P1: per-request principal starts as the header-less default.
    crate::acl::reset();
    let peer = stream.peer_addr().ok();
    // hangup: probe handle for checkpoints; cleared on every return path.
    let _hangup_scope = hangup::install(&stream);
    // register that Peer with the connection watchdog (conn_guard.rs). Declared after _hangup_scope so it drops
    // first; it deregisters on every return path.
    let _conn_watch = conn_guard::register_current();
    // Loopback only by default, defence in depth: refuse any non-loopback peer unless
    // explicitly bound non-loopback with a mandatory HTTP auth token.
    if !policy.peer_allowed(peer) {
        return respond(
            &mut stream,
            403,
            &serde_json::json!({"error": "loopback only"}),
        );
    }

    // Bound framing before we can identify the route; legitimate legacy routes
    // keep their dispatch and response schemas unchanged.
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if (&mut reader).take(8193).read_line(&mut line)? == 0 {
        return Ok(());
    }
    if line.len() > 8192 || !line.ends_with('\n') {
        return respond(
            &mut stream,
            400,
            &serde_json::json!({"error":"request line too large"}),
        );
    }
    // REQUEST-LINE: exactly three whitespace fields, version HTTP/1.0 or HTTP/1.1; anything else is
    // 400 BEFORE /sources/ dispatch and before method/route handling.
    let (method, path) = match parse_request_line(&line) {
        Some(mp) => mp,
        None => {
            return respond(
                &mut stream,
                400,
                &serde_json::json!({"error":"malformed request line"}),
            );
        }
    };

    // BROWSER GUARD (0.3.2), before any role gate or route: read the header block once, refuse a request a
    // web page could have made (foreign Host/Origin, a write that is not application/json), then replay
    // the exact block to the route handlers below, which drain it as they always did.
    let headers_block = match drain_headers_keep(&mut reader) {
        Ok(h) => h,
        Err(e) => {
            let (code, msg) = match e {
                HeaderError::Io(io) => return Err(io),
                HeaderError::Incomplete => (400, "incomplete request headers"),
                HeaderError::TooLarge => (431, "request headers too large"),
                HeaderError::TooMany => (431, "too many request headers"),
            };
            return respond(&mut stream, code, &serde_json::json!({ "error": msg }));
        }
    };
    let http10 = line.trim_end().ends_with("HTTP/1.0");
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    if let Err(r) =
        crate::http_guard::check(method, http10, &headers_block, policy.bind_ip, local_port)
    {
        drain_unread(
            &mut reader,
            &stream,
            crate::http_guard::declared_body(&headers_block),
        );
        return respond(&mut stream, r.code, &serde_json::json!({ "error": r.msg }));
    }
    let mut replay = headers_block.into_bytes();
    replay.extend_from_slice(b"\r\n");
    let mut reader = BufReader::new(std::io::Cursor::new(replay).chain(reader));

    // W3-P6 ROLE GATES, before any dispatch (incl. /sources/ and /ingest).
    // READ-ONLY FAILOVER (flag, checked per request): every write route is
    // 503; reads (GET, POST /context, source status/evidence) stay served.
    // REPLICA: only the local-family save, ship apply/ack and channels write;
    // every other write belongs on the primary (shipped here as commits).
    if method != "GET" {
        let bare = path.split('?').next().unwrap_or(path);
        let read_post = matches!(bare, "/context" | "/sources/status" | "/sources/evidence");
        if !read_post && crate::ship::failover_readonly() {
            return respond(
                &mut stream,
                503,
                &serde_json::json!({"error": "read-only failover: writes are refused on this host",
                                    "role": crate::ship::role()}),
            );
        }
        let replica_write = matches!(bare, "/save" | "/ship/apply" | "/ship/local-ack")
            || bare == "/channels"
            || bare.starts_with("/channel/");
        if !read_post && !replica_write && crate::ship::is_replica() {
            return respond(
                &mut stream,
                403,
                &serde_json::json!({"error": "replica: this write belongs on the primary (it ships here as sealed commits); local notes go to POST /save (origin family)",
                                    "role": crate::ship::role()}),
            );
        }
    }

    if path.starts_with("/sources/") || (method == "POST" && path == "/context") {
        let (code, body) = if let Some(tok) = policy.auth.as_deref() {
            let headers = match drain_headers_keep(&mut reader) {
                Ok(h) => h,
                Err(e) => {
                    let (code, msg) = match e {
                        HeaderError::Io(io) => return Err(io),
                        HeaderError::Incomplete => (400, "incomplete request headers"),
                        HeaderError::TooLarge => (431, "request headers too large"),
                        HeaderError::TooMany => (431, "too many request headers"),
                    };
                    return respond(&mut stream, code, &serde_json::json!({ "error": msg }));
                }
            };
            if !tok.verify_headers_block(&headers) {
                return respond(
                    &mut stream,
                    401,
                    &serde_json::json!({"error": "unauthorized"}),
                );
            }
            let mut replay = String::with_capacity(headers.len() + 2);
            replay.push_str(&headers);
            replay.push_str("\r\n");
            let mut chained =
                BufReader::new(std::io::Cursor::new(replay.into_bytes()).chain(&mut reader));
            crate::evidence::source_api::handle(source_api, store, method, path, &mut chained)
        } else {
            crate::evidence::source_api::handle(source_api, store, method, path, &mut reader)
        };
        // RST-SHIELD: rejections here close with the client's request body possibly still unread in
        // our receive buffer; the kernel then answers the peer's next packet with RST and can
        // destroy the response the client has not read yet (close-with-unread-data). Best-effort
        // drain under a SHORT deadline: the handler may have consumed headers and/or body already,
        // so this reads until nothing arrives quickly; every error is ignored — the rejection must
        // go out regardless.
        if (400..500).contains(&code) {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            let mut h = String::new();
            loop {
                h.clear();
                match reader.read_line(&mut h) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if h == "\r\n" || h == "\n" => break,
                    Ok(_) => continue,
                }
            }
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue, // drain whatever body bytes remain
                }
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        }
        return respond(&mut stream, code, &body);
    }

    // delta-write: POST /ingest reads a bounded body, so its headers are kept
    // (Content-Length). Same limits/errors as the shared drain below.
    let bare_path = path.split('?').next().unwrap_or(path);
    // CHANNELS. Dispatched here (not in route()) because POST /channel/{name} needs the method + a
    // bounded body read, same shape as POST /ingest above. V3 evidence ledger routes (Dot port,
    // SUBSTRATE_V3_LEDGER_ROUTES=1; absent when off).
    if bare_path.starts_with("/v3/ledger/") && crate::v3::evidence_ledger::routes_enabled() {
        if method != "POST" {
            return respond(
                &mut stream,
                405,
                &serde_json::json!({"error": "POST only for /v3/ledger/*"}),
            );
        }
        let headers = match drain_headers_keep(&mut reader) {
            Ok(h) => h,
            Err(HeaderError::Io(io)) => return Err(io),
            Err(_) => {
                return respond(
                    &mut stream,
                    400,
                    &serde_json::json!({"error": "bad request headers"}),
                )
            }
        };
        if let Some(tok) = policy.auth.as_deref() {
            if !tok.verify_headers_block(&headers) {
                return respond(
                    &mut stream,
                    401,
                    &serde_json::json!({"error": "unauthorized"}),
                );
            }
        }
        crate::acl::note_headers_block(&headers);
        if let Some((code, body)) = crate::acl::operator_gate(bare_path) {
            return respond(&mut stream, code, &body);
        }
        let len = content_length(&headers).unwrap_or(0);
        if len == 0 || len > 1_048_576 {
            return respond(
                &mut stream,
                413,
                &serde_json::json!({"error": "body required, max 1 MiB"}),
            );
        }
        let raw = read_body(&mut reader, len)?;
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return respond(
                &mut stream,
                400,
                &serde_json::json!({"error": "invalid JSON"}),
            );
        };
        let (code, body) = match store.lock() {
            Ok(mut st) => crate::v3::evidence_ledger::route(&mut st, bare_path, &v),
            Err(_) => (503, serde_json::json!({"error": "store lock poisoned"})),
        };
        return respond(&mut stream, code, &body);
    }
    if bare_path == "/channels" || bare_path.starts_with("/channel/") {
        let headers = match drain_headers_keep(&mut reader) {
            Ok(h) => h,
            Err(HeaderError::Io(io)) => return Err(io),
            Err(HeaderError::Incomplete) => {
                return respond(
                    &mut stream,
                    400,
                    &serde_json::json!({"error": "incomplete request headers"}),
                )
            }
            Err(HeaderError::TooLarge) => {
                return respond(
                    &mut stream,
                    431,
                    &serde_json::json!({"error": "request headers too large"}),
                )
            }
            Err(HeaderError::TooMany) => {
                return respond(
                    &mut stream,
                    431,
                    &serde_json::json!({"error": "too many request headers"}),
                )
            }
        };
        if let Some(tok) = policy.auth.as_deref() {
            if !tok.verify_headers_block(&headers) {
                return respond(
                    &mut stream,
                    401,
                    &serde_json::json!({"error": "unauthorized"}),
                );
            }
        }
        crate::acl::note_headers_block(&headers);
        if let Some((code, body)) = crate::acl::operator_gate(bare_path) {
            return respond(&mut stream, code, &body);
        }
        let len = content_length(&headers);
        let (code, body) = channels_route(bare_path, path, method, len, &mut reader);
        return respond(&mut stream, code, &body);
    }
    if bare_path == "/ingest" {
        if method != "POST" {
            return respond(
                &mut stream,
                405,
                &serde_json::json!({"error": "POST only for /ingest"}),
            );
        }
        let headers = match drain_headers_keep(&mut reader) {
            Ok(h) => h,
            Err(HeaderError::Io(io)) => return Err(io),
            Err(HeaderError::Incomplete) => {
                return respond(
                    &mut stream,
                    400,
                    &serde_json::json!({"error": "incomplete request headers"}),
                )
            }
            Err(HeaderError::TooLarge) => {
                return respond(
                    &mut stream,
                    431,
                    &serde_json::json!({"error": "request headers too large"}),
                )
            }
            Err(HeaderError::TooMany) => {
                return respond(
                    &mut stream,
                    431,
                    &serde_json::json!({"error": "too many request headers"}),
                )
            }
        };
        if let Some(tok) = policy.auth.as_deref() {
            if !tok.verify_headers_block(&headers) {
                return respond(
                    &mut stream,
                    401,
                    &serde_json::json!({"error": "unauthorized"}),
                );
            }
        }
        crate::acl::note_headers_block(&headers);
        if let Some((code, body)) = crate::acl::operator_gate(bare_path) {
            return respond(&mut stream, code, &body);
        }
        let len = match content_length(&headers) {
            Some(n) => n,
            None => {
                return respond(
                    &mut stream,
                    411,
                    &serde_json::json!({"error": "Content-Length required"}),
                )
            }
        };
        if len > MAX_INGEST_BODY {
            return respond(
                &mut stream,
                413,
                &serde_json::json!({"error": "body too large", "max_bytes": MAX_INGEST_BODY}),
            );
        }
        // A large body may take longer than the 5 s inactivity timeout to
        // arrive on a loaded box; the timeout is per read, so it still bounds
        // a stalled client.
        let body = match read_body(&mut reader, len) {
            Ok(b) => b,
            Err(e) => {
                return respond(
                    &mut stream,
                    400,
                    &serde_json::json!({"error": format!("short body: {e}")}),
                )
            }
        };
        let dedupe = !path.contains("dedupe=0");
        // The response may take minutes for a 2,000-row body (encode); widen
        // only the WRITE timeout for this connection.
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(60)));
        let (code, out) = ingest_route(store, idx, &rebuilding, &body, dedupe);
        return respond(&mut stream, code, &out);
    }

    // HEADER-FRAME: bounded drain; EOF, an unterminated line or a missing blank-line terminator are
    // explicit 400s, over-limit blocks are 431 — never a silent fall-through to dispatch.
    let (content_length, auth_ok) =
        match drain_headers_with_length_and_auth(&mut reader, policy.auth.as_deref()) {
            Ok(pair) => pair,
            Err(e) => {
                let (code, msg) = match e {
                    HeaderError::Io(io) => return Err(io),
                    HeaderError::Incomplete => (400, "incomplete request headers"),
                    HeaderError::TooLarge => (431, "request headers too large"),
                    HeaderError::TooMany => (431, "too many request headers"),
                };
                return respond(&mut stream, code, &serde_json::json!({ "error": msg }));
            }
        };
    if !auth_ok {
        return respond(
            &mut stream,
            401,
            &serde_json::json!({"error": "unauthorized"}),
        );
    }

    let bare_path = path.split('?').next().unwrap_or(path);
    let is_relations_load = bare_path == "/relations-load";
    // NATIVE-SAVE: /save is the V2 write path. POST-only like /relations-load.
    let is_save = bare_path == "/save";
    // RELATIONS-METHOD: /relations-load is a WRITE (loads an edges file into the served store's
    // relations table); GET must never reach its handler — 405 before routing. Every other route
    // keeps the original GET-only rule unchanged.
    if method == "GET" && is_relations_load {
        return respond(
            &mut stream,
            405,
            &serde_json::json!({"error": "POST only for /relations-load"}),
        );
    }
    if method == "GET" && is_save {
        return respond(
            &mut stream,
            405,
            &serde_json::json!({"error": "POST only for /save"}),
        );
    }
    // SUPERSEDE-APPROVAL: signed-decision write routes are POST-only; the
    // proposal list is a plain GET.
    let is_supersede_post = matches!(bare_path, "/supersede/propose" | "/supersede/decide" | "/lock" | "/block/propose")
        // APPROVAL-V2 owner routes (POST-only in both modes; signed mode answers 403).
        || matches!(bare_path, "/supersede/apply" | "/retire" | "/prune" | "/drift/revert")
        // W3-P3: the planner's POST routes exist only with SUBSTRATE_PROPOSE_ROUTE=1;
        // unset, POST /propose is the same 405 it always was.
        || (matches!(bare_path, "/propose" | "/propose/decide") && crate::propose::route_enabled())
        // W3-P2: POST /link (proposal only) exists only with SUBSTRATE_EDGES=1.
        || (bare_path == "/link" && crate::edges::routes_enabled())
        // W3-P4: scheduled standby-safe sleep, only with SUBSTRATE_SLEEP_ROUTE=1.
        || (bare_path == "/sleep/run" && crate::recall_feedback::sleep_route_enabled())
        // 0013 W1-P1.5: POST /block/setup exists only with SUBSTRATE_BLOCKS=1 +
        // SUBSTRATE_BLOCK_SETUP=1; otherwise the plain 405/404 behavior is byte-identical to
        // before.
        || (bare_path == "/block/setup" && crate::block_setup::enabled());
    // W3-P6: shipped-commit apply and local-proposal acks are POST-only.
    let is_ship_post = matches!(bare_path, "/ship/apply" | "/ship/local-ack");
    if method == "GET" && is_ship_post {
        return respond(
            &mut stream,
            405,
            &serde_json::json!({"error": "POST only for this route"}),
        );
    }
    if method == "GET" && is_supersede_post {
        return respond(
            &mut stream,
            405,
            &serde_json::json!({"error": "POST only for this route"}),
        );
    }
    if method != "GET"
        && !(method == "POST"
            && (is_relations_load || is_save || is_supersede_post || is_ship_post))
    {
        return respond(
            &mut stream,
            405,
            &serde_json::json!({"error": "GET only for now"}),
        );
    }

    let ((code, body), pending_v3) =
        route_with_pending(store, idx, path, &rebuilding, &content_length, &mut reader);
    finish_route_response(&mut stream, code, &body, pending_v3)
}

fn parse_event_at(
    value: Option<&serde_json::Value>,
    now: i64,
) -> Result<Option<f64>, &'static str> {
    crate::node::parse_event_at(value, now)
}

// Writer-provided classification, shared with the bulk-ingest MemType table.
// Missing/unknown labels remain Unknown; never infer a label from content.
fn parse_save_mem_type(req: &serde_json::Value) -> Result<crate::node::MemType, &'static str> {
    crate::node::MemType::from_save_request(req)
}

#[cfg(test)]
#[path = "save_mem_type_tests.rs"]
mod save_mem_type_tests;

#[path = "conn_guard.rs"]
mod conn_guard;
#[path = "context_deadline.rs"]
mod context_deadline;
#[path = "hangup.rs"]
mod hangup;

/// Attach a V3 abstention document, preserving a failed retrieval route's partial status.
fn with_v3_abstain(
    mut r: serde_json::Value,
    render_v3: bool,
    terms: &[String],
    now: u64,
    budget: usize,
) -> (u16, serde_json::Value) {
    if r.get("abstain_coverage").is_none() {
        r["abstain_coverage"] = serde_json::Value::Null;
    }
    if r.get("abstain_top_margin").is_none() {
        r["abstain_top_margin"] = serde_json::Value::Null;
    }
    if render_v3 {
        let mut input = crate::context::build_v3_abstain(terms, now as i64);
        crate::context::v3_retrieval_status(&mut input, r["lane"].as_str().unwrap_or(""));
        let (document, bound) = match crate::v3::render::fit(&mut input, budget) {
            Ok(value) => value,
            Err(error) => {
                return (
                    500,
                    serde_json::json!({"error":error,"stage":"v3_render_budget"}),
                )
            }
        };
        r["v3_delivery"] = match crate::v3::render::receipt(&[], &document, &bound) {
            Ok(value) => value,
            Err(error) => {
                return (
                    500,
                    serde_json::json!({"error":error,"stage":"v3_delivery_receipt"}),
                )
            }
        };
        r["context_v3"] = serde_json::json!(document);
        r["v3"] = input;
    }
    (200, r)
}

fn v3_weak_evidence_enabled() -> bool {
    std::env::var("SUBSTRATE_V3_WEAK_EVIDENCE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

fn v3_weak_evidence_route_eligible(
    enabled: bool,
    render_v3: bool,
    index_current: bool,
    lane: &str,
    rerank_outcome: &str,
) -> bool {
    let semantic_lane = matches!(
        lane.split('+').next().unwrap_or(lane),
        "hybrid" | "hybrid_scoped" | "hybrid_scoped_multi" | "hybrid_dualq"
    );
    enabled
        && render_v3
        && index_current
        && semantic_lane
        && matches!(rerank_outcome, "model" | "model_cache")
}

/// Render only the supplied, freshly hydrated ranked sources. The caller owns
/// the second store read and all request-scope filters; this function applies
/// the ordinary V3 builder, byte fitter and source receipt without expansion.
fn with_v3_weak_evidence(
    mut response: serde_json::Value,
    nodes: &[(crate::node::Node, f64)],
    query: &str,
    now: u64,
    budget: usize,
    reranker_outcome: &str,
    index_current: bool,
    coverage: Option<f64>,
    substitutions: &[serde_json::Value],
    shown: &[u64],
    margins: &[(u64, f32)],
) -> Result<Option<serde_json::Value>, String> {
    if nodes.is_empty() {
        return Ok(None);
    }
    let ctx = crate::context::V3Ctx {
        now: now as i64,
        reranker_outcome,
        index_current,
        coverage,
        weak: true,
        substitutions,
        rcpt: None,
        shown,
        margins,
    };
    let mut input = crate::context::build_v3_input(nodes, query, &ctx);
    crate::context::mark_v3_weak_evidence_not_answer_authorization(&mut input);
    let (document, bounds) = crate::v3::render::fit(&mut input, budget)?;
    let delivery = crate::v3::render::receipt(nodes, &document, &bounds)?;
    let refs = delivery["source_refs"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if refs.is_empty() {
        return Ok(None);
    }
    let ids: Vec<u64> = refs.iter().filter_map(|r| r["id"].as_u64()).collect();
    if ids.len() != refs.len() {
        return Err("V3 weak evidence receipt contains an invalid source id".into());
    }
    let delivered: std::collections::HashSet<u64> = ids.iter().copied().collect();
    response["ids"] = serde_json::json!(ids.clone());
    response["source_refs"] = serde_json::Value::Array(refs);
    response["v3_margins"] = serde_json::json!(margins
        .iter()
        .filter(|(id, margin)| delivered.contains(id) && margin.is_finite())
        .map(|(id, margin)| serde_json::json!([id, *margin as f64]))
        .collect::<Vec<_>>());
    response["v3_delivery"] = delivery;
    response["context_v3"] = serde_json::json!(document);
    response["v3"] = input;
    response["v3_nodes"] = serde_json::json!(ids);
    response["context"] = serde_json::json!(format!(
        "Weak retrieval evidence is included only in context_v3; it is not answer authorization. The ordinary context field has no supporting excerpt. {}",
        response["context"].as_str().unwrap_or("")
    ));
    response["source_refs_scope"] = serde_json::json!("context_v3");
    response["weak_evidence_warning"] = serde_json::json!(
        "Weak retrieved evidence is shown for inspection; it is not answer authorization."
    );
    Ok(Some(response))
}

#[cfg(test)]
mod v3_abstain_status_tests {
    use super::{v3_weak_evidence_route_eligible, with_v3_abstain};
    use serde_json::json;

    #[test]
    fn abstention_keeps_retrieval_failure_visible_and_receipted() {
        for reason in ["query_entity_not_found", "weak_evidence"] {
            for lane in [
                "lexical_fallback:hybrid_failed",
                "lexical_fallback:dualq_both_failed+kalm",
            ] {
                let response =
                    json!({"lane":lane, "abstained":true, "abstain_reason":reason, "ids":[]});
                let (status, out) = with_v3_abstain(
                    response,
                    true,
                    &["Unknownperson".into()],
                    1_792_000_000,
                    512,
                );
                assert_eq!(status, 200);
                assert_eq!(out["v3"]["state"], "partial");
                assert_eq!(out["v3"]["reason"], "retrieval_fallback");
                let doc = out["context_v3"].as_str().unwrap();
                assert!(doc.contains("Semantic retrieval failed") && !doc.contains("[m"));
                assert!(doc.len() <= 512);
                assert_eq!(out["v3_delivery"]["rendered_bytes"], doc.len());
                assert_eq!(out["v3_delivery"]["header_ids"], json!([]));
                assert_eq!(out["v3_delivery"]["source_refs"], json!([]));
                assert_eq!(out["abstain_reason"], reason);
            }
        }
        let response = json!({"lane":"hybrid_scoped+kalm", "abstained":true, "ids":[]});
        let (_, healthy) = with_v3_abstain(response, true, &["missing".into()], 1_792_000_000, 512);
        assert_eq!(healthy["v3"]["state"], "none");
        assert!(!healthy["context_v3"]
            .as_str()
            .unwrap()
            .contains("retrieval="));
        let response = json!({"lane":"lexical_fallback:hybrid_failed", "abstained":true, "ids":[], "abstain_coverage":null, "abstain_top_margin":null});
        let (_, legacy) = with_v3_abstain(response.clone(), false, &[], 1_792_000_000, 512);
        assert_eq!(legacy, response);
    }

    #[test]
    fn weak_evidence_gate_requires_successful_current_semantic_v3_route() {
        for (enabled, render, current, lane, outcome, expected) in [
            (true, true, true, "hybrid", "model", true),
            (true, true, true, "hybrid_scoped+kalm", "model_cache", true),
            (false, true, true, "hybrid", "model", false),
            (true, false, true, "hybrid", "model", false),
            (true, true, false, "hybrid", "model", false),
            (
                true,
                true,
                true,
                "lexical_fallback:hybrid_failed",
                "model",
                false,
            ),
            (true, true, true, "hybrid", "deadline", false),
            (true, true, true, "hybrid", "model_partial", false),
            (true, true, true, "hybrid", "model_error", false),
            (true, true, true, "unknown_lane", "model", false),
        ] {
            assert_eq!(
                v3_weak_evidence_route_eligible(enabled, render, current, lane, outcome),
                expected,
                "gate case lane={lane}, outcome={outcome}"
            );
        }
    }
}

/// Experiment-C status is opt-in via the existing lab debug-pool request gate.
/// Aggregate candidate counts are withheld whenever ACL enforcement is active,
/// since even counts of filtered rows can reveal private corpus shape.
fn experiment_c_receipt(
    stage: &str,
    abstention_stage: &str,
    abstention_reason: Option<&str>,
    turn_candidates: serde_json::Value,
    source_companions: serde_json::Value,
) -> serde_json::Value {
    let abstention = serde_json::json!({ "stage": abstention_stage, "reason": abstention_reason });
    if crate::acl::enabled() {
        serde_json::json!({
            "status": "suppressed_acl_enabled",
            "stage": stage,
            "abstention": abstention,
            "turn_candidates": { "status": "suppressed_acl_enabled" },
            "source_companions": { "status": "suppressed_acl_enabled" }
        })
    } else {
        serde_json::json!({
            "status": "available",
            "stage": stage,
            "abstention": abstention,
            "turn_candidates": turn_candidates,
            "source_companions": source_companions
        })
    }
}
fn attach_experiment_c(
    response: &mut serde_json::Value,
    requested: bool,
    stage: &str,
    abstention_stage: &str,
    abstention_reason: Option<&str>,
    turn_candidates: serde_json::Value,
    source_companions: serde_json::Value,
) {
    if requested {
        response["experiment_c"] = experiment_c_receipt(
            stage,
            abstention_stage,
            abstention_reason,
            turn_candidates,
            source_companions,
        );
    }
}
fn context_budget(raw: &str, default: usize) -> usize {
    raw.split('&')
        .find_map(|pair| pair.strip_prefix("budget_bytes="))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default)
        .clamp(512, 32768)
}

#[cfg(test)]
mod experiment_c_stage_receipt_tests {
    use super::*;

    #[test]
    fn experiment_c_attests_abstention_stage_and_suppresses_counts_with_acl() {
        crate::acl::set_test_override(Some(false));
        let available = experiment_c_receipt(
            "early_return",
            "post_rerank_evidence_policy",
            Some("weak_evidence"),
            serde_json::json!({"counts":{"candidates_seen":3}}),
            serde_json::json!({"status":"not_reached_before_abstention"}),
        );
        assert_eq!(
            available["abstention"]["stage"],
            "post_rerank_evidence_policy"
        );
        assert_eq!(available["abstention"]["reason"], "weak_evidence");
        assert_eq!(available["turn_candidates"]["counts"]["candidates_seen"], 3);

        crate::acl::set_test_override(Some(true));
        let suppressed = experiment_c_receipt(
            "context_render_complete",
            "post_rerank_evidence_policy",
            None,
            serde_json::json!({"counts":{"candidate_acl_rejected":1}}),
            serde_json::json!({"drop_counts":{"candidate_acl_rejected":1}}),
        );
        assert_eq!(suppressed["status"], "suppressed_acl_enabled");
        assert_eq!(suppressed["turn_candidates"].get("counts"), None);
        assert_eq!(suppressed["source_companions"].get("drop_counts"), None);
        crate::acl::set_test_override(None);
    }
}

#[cfg(test)]
mod experiment_c_route_tests {
    use super::*;
    use crate::encode::Encoder;

    fn stable_context(value: &str) -> String {
        let marker = "observed Unix ";
        let Some(start) = value.find(marker) else {
            return value.to_owned();
        };
        let digits_start = start + marker.len();
        let digits_len = value[digits_start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let mut normalized = value.to_owned();
        normalized.replace_range(digits_start..digits_start + digits_len, "<time>");
        normalized
    }

    #[test]
    fn gated_route_keeps_output_unchanged_and_attests_early_entity_abstention() {
        const CHILD: &str = "AUGMEM_EXPERIMENT_C_ROUTE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "wire::experiment_c_route_tests::gated_route_keeps_output_unchanged_and_attests_early_entity_abstention", "--nocapture"])
                .env(CHILD, "1")
                .env("SUBSTRATE_RECALL_DEBUG_POOL", "1")
                .env("SUBSTRATE_RECALL_V2", "refmap")
                .env("SUBSTRATE_ABSTAIN_ENTITY", "1")
                .env("AUGMEM_ENGINE_RERANK", "0")
                .env("SUBSTRATE_ACL", "0")
                .output().expect("spawn isolated route test with a fresh ACL/config snapshot");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains("... ok"),
                "isolated route test failed ({}):\n{}\n{}",
                output.status,
                stdout,
                stderr
            );
            return;
        }

        let dir = std::env::temp_dir().join(format!("experiment-c-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut native = Store::open(&dir, 1).unwrap();
        let mut encoder = crate::encode::HashEncoder::new(768);
        crate::encode::store_era(&mut native, encoder.era()).unwrap();
        let mut fixture = crate::node::Node::new(
            1,
            "Known Ledger",
            "The known ledger is a test fixture.",
            "project/fixture",
            crate::node::Class::Memory,
            "fixture",
            1,
        );
        fixture.representation = Some(encoder.encode(&["Known Ledger fixture"]).unwrap().remove(0));
        native.put_node(&fixture).unwrap();
        native.commit().unwrap();
        let index = crate::index::Index::build(&native).unwrap();
        let stamp = native.change_stamp().unwrap();
        let store = Arc::new(Mutex::new(native));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, index))));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request = |path: &str| {
            route(
                &store,
                &idx,
                path,
                &rebuilding,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
            )
        };

        let (plain_code, plain) = request("/context?q=Known%20Ledger&k=1&deadline_ms=3000");
        let (debug_code, debug) =
            request("/context?q=Known%20Ledger&k=1&deadline_ms=3000&debug_pool=1");
        assert_eq!(plain_code, 200, "{plain}");
        assert_eq!(debug_code, 200, "{debug}");
        assert!(
            plain.get("experiment_c").is_none(),
            "no diagnostic receipt without request gate: {plain}"
        );
        assert_eq!(debug["experiment_c"]["status"], "available", "{debug}");
        assert_eq!(plain["ids"], debug["ids"]);
        assert_eq!(plain["source_refs"], debug["source_refs"]);
        assert_eq!(
            stable_context(plain["context"].as_str().unwrap()),
            stable_context(debug["context"].as_str().unwrap())
        );

        let (abstain_code, abstain) =
            request("/context?q=%22ZXQ-9137%22%20Known%20Ledger&k=1&deadline_ms=3000&debug_pool=1");
        assert_eq!(abstain_code, 200, "{abstain}");
        assert_eq!(
            abstain["abstain_reason"], "query_entity_not_found",
            "{abstain}"
        );
        assert_eq!(
            abstain["experiment_c"]["stage"], "early_return",
            "{abstain}"
        );
        assert_eq!(
            abstain["experiment_c"]["abstention"]["stage"], "pre_rerank_entity",
            "{abstain}"
        );
        assert_eq!(
            abstain["experiment_c"]["abstention"]["reason"], "query_entity_not_found",
            "{abstain}"
        );
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
fn hangup_test_gated(p: &str) -> bool {
    p == "/_hangup_test/slow_gated"
}
#[cfg(not(test))]
fn hangup_test_gated(_p: &str) -> bool {
    false
}
// F6: slug<->proj_id alias map for `project=` (either form). Loaded once from
// SUBSTRATE_PROJECT_ALIAS_FILE (JSON object "slug": "proj_id", produced by organize-backfill
// --report). Absent file -> empty map (slug form only). Canonical key: proj_ id when the slug maps
// to one, else the slug.
fn read_wire_config_utf8_nofollow(path: &str) -> Result<String, String> {
    const MAX_WIRE_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    if !meta.file_type().is_file() || meta.len() > MAX_WIRE_CONFIG_BYTES {
        return Err(format!(
            "cannot read {path}: must be a regular file <= {MAX_WIRE_CONFIG_BYTES} bytes"
        ));
    }
    let mut src = String::new();
    std::io::Read::read_to_string(
        &mut f.take(MAX_WIRE_CONFIG_BYTES.saturating_add(1)),
        &mut src,
    )
    .map_err(|e| format!("cannot read {path}: {e}"))?;
    if src.len() as u64 > MAX_WIRE_CONFIG_BYTES {
        return Err(format!(
            "cannot read {path}: grew past {MAX_WIRE_CONFIG_BYTES} byte cap"
        ));
    }
    Ok(src)
}

fn project_alias_canon(project: &str) -> String {
    use std::sync::OnceLock;
    static MAP: OnceLock<std::collections::BTreeMap<String, String>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        std::env::var("SUBSTRATE_PROJECT_ALIAS_FILE")
            .ok()
            .and_then(|p| read_wire_config_utf8_nofollow(&p).ok())
            .and_then(|t| {
                serde_json::from_str::<std::collections::BTreeMap<String, String>>(&t).ok()
            })
            .unwrap_or_default()
    });
    if project.starts_with("proj_") {
        return project.to_string();
    }
    let slug = if let Some(rest) = project.strip_prefix("projects.") {
        rest.split('.').next().unwrap_or(rest).to_string()
    } else {
        project.to_string()
    };
    map.get(&slug).cloned().unwrap_or(slug)
}

// F6 v2: record-membership set for a project scope key (already canonical via project_alias_canon).
// Scans the store ONCE per request:
//   kept: organization.project_id == scope_key
//   kept: organization None (personal/unfiled — the record is not filed to any
//         other project; namespace alone no longer excludes)
//   excluded: organization.project_id != scope_key (another project — leak fence)
fn project_scope_allowed_ids(
    store: &std::sync::Arc<std::sync::Mutex<crate::store::Store>>,
    scope_key: &str,
) -> std::collections::HashSet<u64> {
    let g = store.lock().unwrap();
    let mut set = std::collections::HashSet::new();
    if let Ok(ids) = g.node_ids() {
        for id in ids {
            let ok = g
                .get_raw("nodes", &id.to_be_bytes())
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_slice::<crate::node::Node>(&v).ok())
                .map(|n| match &n.organization {
                    Some(org) => org.project_id() == scope_key,
                    None => true, // personal/unfiled rows belong to every pool
                })
                .unwrap_or(false);
            if ok {
                set.insert(id);
            }
        }
    }
    set
}

#[cfg(test)]
static A4_TEST_RERANK_OUTCOME_OK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[derive(Clone, Debug)]
struct PendingV3Commit {
    session_id: String,
    turn: crate::recall_adjust::skip_seen::AssembledTurn,
    structured_full_ids: Vec<u64>,
}

fn v3_shown_tracker() -> &'static Mutex<crate::recall_adjust::skip_seen::ShownTracker> {
    static TRACKER: std::sync::OnceLock<Mutex<crate::recall_adjust::skip_seen::ShownTracker>> =
        std::sync::OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(crate::recall_adjust::skip_seen::ShownTracker::new()))
}

fn commit_pending_v3_delivery(
    pending: PendingV3Commit,
    code: u16,
    outcome: crate::recall_adjust::skip_seen::TurnOutcome,
) {
    if let Ok(mut tracker) = v3_shown_tracker().lock() {
        let _ = crate::recall_adjust::skip_seen::commit_assembled_verified(
            &mut tracker,
            &pending.turn,
            &pending.structured_full_ids,
            outcome,
            code,
        );
    }
}

fn finish_route_response<W: std::io::Write>(
    writer: &mut W,
    code: u16,
    body: &serde_json::Value,
    pending_v3: Option<PendingV3Commit>,
) -> std::io::Result<()> {
    match respond_to(writer, code, body) {
        Ok(()) => {
            if let Some(pending) = pending_v3 {
                commit_pending_v3_delivery(
                    pending,
                    code,
                    crate::recall_adjust::skip_seen::TurnOutcome::Delivered,
                );
            }
            Ok(())
        }
        Err(err) => {
            if let Some(pending) = pending_v3 {
                commit_pending_v3_delivery(
                    pending,
                    code,
                    crate::recall_adjust::skip_seen::TurnOutcome::Aborted,
                );
            }
            Err(err)
        }
    }
}

fn route(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    path: &str,
    rebuilding: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
) -> (u16, serde_json::Value) {
    route_with_pending(store, idx, path, rebuilding, content_length, reader).0
}

fn route_with_pending(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    path: &str,
    rebuilding: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
) -> ((u16, serde_json::Value), Option<PendingV3Commit>) {
    let pending_slot: Arc<Mutex<Option<PendingV3Commit>>> = Arc::new(Mutex::new(None));
    // W6-P1: principal gate (flag off: None, nothing else happens).
    if let Some(reply) = crate::acl::route_gate(path.split('?').next().unwrap_or(path)) {
        return (reply, None);
    }
    let gate_bare = path.split('?').next().unwrap_or(path);
    // r23: /query joins the /context admission gate only when SUBSTRATE_QUERY_GATE=1 (default off = r22 behaviour).
    if gate_bare == "/context"
        || (gate_bare == "/query" && context_deadline::query_gate_enabled())
        || hangup_test_gated(gate_bare)
    {
        static GATE: std::sync::OnceLock<Arc<context_deadline::Gate>> = std::sync::OnceLock::new();
        let gate = GATE.get_or_init(|| Arc::new(context_deadline::Gate::from_env()));
        let store = Arc::clone(store);
        let idx = Arc::clone(idx);
        let rebuilding = Arc::clone(rebuilding);
        let path = path.to_owned();
        let slot = Arc::clone(&pending_slot);
        let budget = if gate_bare == "/query" {
            context_deadline::budget_with_default(
                &path,
                context_deadline::query_default_deadline_ms(),
            )
        } else {
            context_deadline::budget(&path)
        };
        let who = crate::acl::current();
        if crate::fresh::query_wants_prio(&path) {
            crate::fresh::set_prio(true);
        }
        let reply = gate.run(budget, move |run| {
            crate::acl::set_current(who);
            route_inner_with_pending(
                &store,
                &idx,
                &path,
                &rebuilding,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
                Some(run),
                Some(&slot),
            )
        });
        let pending = pending_slot.lock().ok().and_then(|mut g| g.take());
        return (reply, pending);
    }
    let reply = route_inner(store, idx, path, rebuilding, content_length, reader, None);
    let reply = if gate_bare == "/save" {
        save_reply_final(reply)
    } else {
        reply
    };
    (reply, None)
}

fn route_inner(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    path: &str,
    rebuilding: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
    context_run: Option<Arc<context_deadline::Run>>,
) -> (u16, serde_json::Value) {
    route_inner_with_pending(
        store,
        idx,
        path,
        rebuilding,
        content_length,
        reader,
        context_run,
        None,
    )
}

fn route_inner_with_pending(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    path: &str,
    rebuilding: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
    context_run: Option<Arc<context_deadline::Run>>,
    pending_slot: Option<&Arc<Mutex<Option<PendingV3Commit>>>>,
) -> (u16, serde_json::Value) {
    macro_rules! context_checkpoint {
        ($phase:expr) => {
            if let Some(ref run) = context_run {
                if let Err(reply) = run.checkpoint($phase) {
                    return reply;
                }
            } else if hangup::current_gone() {
                return hangup::gone_reply($phase);
            }
        };
    }
    let request_started = context_run
        .as_ref()
        .map(|r| r.started)
        .unwrap_or_else(std::time::Instant::now);
    // do NOT strip the querystring here — the /query arm needs it.
    // Static routes match on the path portion only.
    let bare = path.split('?').next().unwrap_or(path);
    match bare {
        #[cfg(test)]
        "/_hangup_test/slow" | "/_hangup_test/slow_gated" => {
            // Test-only long job (never compiled into the binary): a pipeline that only stops at checkpoints.
            use std::sync::atomic::Ordering::SeqCst;
            hangup_regress_tests::ENTERED.fetch_add(1, SeqCst);
            struct Exit;
            impl Drop for Exit {
                fn drop(&mut self) {
                    hangup_regress_tests::EXITED.fetch_add(1, SeqCst);
                }
            }
            let _exit = Exit;
            let t0 = std::time::Instant::now();
            loop {
                context_checkpoint!(4);
                std::thread::sleep(std::time::Duration::from_millis(5));
                if t0.elapsed() > std::time::Duration::from_secs(8) {
                    hangup_regress_tests::FINISHED.fetch_add(1, SeqCst);
                    return (200, serde_json::json!({"finished": true}));
                }
            }
        }
        // NATIVE-SAVE: the V2 WRITE PATH. POST a JSON node {"namespace": "...", "content": "...",
        // "title": "optional",
        //  "actor": "optional", "class": "memory|reference|telemetry"}
        // -> alloc id, encode via the RESIDENT encoder (same era as queries,
        // quarantined), put_node + commit. The next /query pays one
        // Index::build via refresh_if_stale and the node is live in BOTH
        // lanes. Secrets refused by Store::put (Class::Secret). Body cap
        // 4 MiB; node content cap 1 MiB.
        "/save" => {
            use crate::node::{Class, Node};
            let Some(len) = content_length.filter(|n| *n > 0 && *n <= 4_194_304) else {
                return (
                    400,
                    serde_json::json!({"error": "body must be 1..4194304 bytes"}),
                );
            };
            let mut bytes = vec![0u8; len];
            if reader.read_exact(&mut bytes).is_err() {
                return (400, serde_json::json!({"error": "incomplete body"}));
            }
            let req: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({"error": format!("invalid JSON: {e}")}),
                    )
                }
            };
            let namespace = match req.get("namespace").and_then(|v| v.as_str()) {
                Some(ns) if !ns.trim().is_empty() && ns.len() <= 512 => ns.to_string(),
                _ => {
                    return (
                        400,
                        serde_json::json!({"error": "missing/invalid namespace"}),
                    )
                }
            };
            // W3-P6: on a replica every local write lands in the origin family
            // (namespace prefix + reserved id range) and is proposed back.
            let namespace = if crate::ship::is_replica() {
                crate::ship::local_namespace(&namespace)
            } else {
                namespace
            };
            let content = match req.get("content").and_then(|v| v.as_str()) {
                Some(c) if !c.trim().is_empty() && c.len() <= 1_048_576 => c.to_string(),
                _ => {
                    return (
                        400,
                        serde_json::json!({"error": "missing/invalid content (max 1 MiB)"}),
                    )
                }
            };
            let title = req
                .get("title")
                .and_then(|v| v.as_str())
                .map(|t| t.to_string())
                .unwrap_or_else(|| {
                    // derive: first line of content, trimmed to 60 chars
                    let first = content.lines().next().unwrap_or("").trim();
                    let mut t: String = first.chars().take(60).collect();
                    if first.chars().count() > 60 {
                        t.push('…');
                    }
                    t
                });
            let actor = req
                .get("actor")
                .and_then(|v| v.as_str())
                .unwrap_or("augmem-native-save")
                .to_string();
            let class = match req.get("class").and_then(|v| v.as_str()) {
                Some("reference") => Class::Reference,
                Some("telemetry") => Class::Telemetry,
                _ => Class::Memory,
            };
            let mem_type = match parse_save_mem_type(&req) {
                Ok(value) => value,
                Err(error) => return (400, serde_json::json!({"error": error})),
            };
            let importance = match crate::node::parse_save_importance(req.get("importance")) {
                Ok(value) => value,
                Err(error) => return (400, serde_json::json!({"error": error})),
            };
            let memory_record =
                match crate::memory_record::parse(req.get("memory_record"), mem_type, &content) {
                    Ok(value) => value,
                    Err(error) => return (400, serde_json::json!({"error":error})),
                };
            let source = match req.get("source") {
                None => None,
                Some(v) => match v.as_str() {
                    Some(s) if !s.is_empty() && s.len() <= 512 => Some(s.to_owned()),
                    _ => return (400, serde_json::json!({"error":"invalid source"})),
                },
            };
            let conversation = match crate::turn_context::parse(req.get("conversation")) {
                Ok(p) => p,
                Err(e) => return (400, serde_json::json!({"error":e})),
            };
            let project_navigation = match req.get("project_navigation") {
                None => None,
                Some(v) => {
                    match serde_json::from_value::<crate::navigation::ProjectNavigation>(v.clone())
                    {
                        Ok(n) => Some(n),
                        Err(e) => {
                            return (
                                400,
                                serde_json::json!({"error":format!("invalid project_navigation: {e}")}),
                            )
                        }
                    }
                }
            };
            // Scope is record organization, not authentication. Validate before
            // encoding or allocating a node; callers remain trusted owner clients.
            let organization = match req.get("organization") {
                None => None,
                Some(v) => match serde_json::from_value::<crate::organization::Scope>(v.clone()) {
                    Ok(scope) => Some(scope),
                    Err(_) => return (400, serde_json::json!({"error":"invalid organization"})),
                },
            };
            let receipt_key = match req.get("idempotency_key") {
                None => None,
                Some(v) => match v.as_str() {
                    Some(s) if !s.is_empty() && s.len() <= 256 => Some(
                        match crate::acl::idem_scope() {
                            // W6-P1: tenant receipts are per space; owner space keeps the pre-ACL key.
                            Some(space) => format!(
                                "wire-save:{}",
                                blake3::hash(format!("@{space}\0{namespace}\0{s}").as_bytes())
                            ),
                            None => format!(
                                "wire-save:{}",
                                blake3::hash(format!("{namespace}\0{s}").as_bytes())
                            ),
                        }
                        .into_bytes(),
                    ),
                    _ => return (400, serde_json::json!({"error":"invalid idempotency_key"})),
                },
            };
            // W6-P1: space / organization claim / acl lists, validated before
            // encoding or allocating (flag off: no-op).
            let mut acl_probe = Node::new(0, "acl", "acl", &namespace, class, "acl", 0);
            acl_probe.organization = organization.clone();
            if let Err(reply) = crate::acl::stamp_new_node(&mut acl_probe, &req) {
                return reply;
            }
            let fingerprint =
                blake3::hash(serde_json::to_vec(&req).unwrap().as_slice()).to_string();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let event_at = match parse_event_at(req.get("event_at"), now) {
                Ok(t) => t,
                Err(e) => return (400, serde_json::json!({"error":e})),
            };
            let source_local_time =
                match crate::node::parse_source_local_time(req.get("source_local_time")) {
                    Ok(value) => value,
                    Err(e) => return (400, serde_json::json!({"error": e})),
                };
            // Snapshot the needed index metadata, then release its lock before
            // loading or calling the encoder. A slow encode must not block refresh.
            let (index_era, snap) = {
                let rl = match save_read_idx(idx) {
                    Ok(g) => g,
                    Err(reply) => return reply,
                };
                let Some((_, ix)) = rl.as_ref() else {
                    return save_fail(
                        503,
                        "warming_up",
                        "warming up: no index yet, retry shortly".into(),
                        Some(5),
                    );
                };
                (
                    ix.era(),
                    if ix.needs_mmr_intern() {
                        Some(ix.mmr_intern_snapshot())
                    } else {
                        None
                    },
                )
            };
            // EMPTY STORE: the index takes its era from the first vector it holds, so on a freshly
            // set-up store with no record yet it has none and the FIRST save was refused for ever.
            // The index lock is released above before the store is read.
            let era_id = match index_era {
                Some(id) => id,
                // No vector in the index yet: the store's era records decide. Exactly one -> use it; none (a new
                // store opened by `augmem start`) -> record the era of the encoder that will encode this save, once;
                // two or more, or unreadable -> refused, retryable, as before. Nothing else writes the first era for
                // HTTP saves, so before this a new store refused its first save for ever as a fake warm-up.
                None => match store_era_for_save(store) {
                    Ok(id) => id,
                    Err(reply) => return reply,
                },
            };
            let era = match era_cached(store, era_id) {
                Ok(era) => era,
                Err(e) => {
                    return save_fail(
                        503,
                        "store_unavailable",
                        format!("era_load_failed: {e}"),
                        Some(5),
                    )
                }
            };
            let choice = crate::encode::choice_for_era(&era);
            let producer = format!("augmem/{} wire-save", env!("CARGO_PKG_VERSION"));
            let text = crate::encode::EncoderEra::doc_text(&title, &namespace, &content);
            let (enc_era, vec) = match encode_document_with_retry(choice, era_id, &producer, &text)
            {
                Ok(encoded) => encoded,
                Err(e) => {
                    return save_fail(
                        503,
                        "encoder_unavailable",
                        format!("encoder unavailable, save refused: {e}"),
                        Some(5),
                    )
                }
            };
            let mut s = match save_lock_store(store) {
                Ok(g) => g,
                Err(reply) => return reply,
            };
            if let Err(e) = s.refresh() {
                return save_error_reply("refresh failed", &e, save_store_write_poisoned(&s));
            }
            if let Some(key) = &receipt_key {
                match save_receipt_lookup(&s, key, &fingerprint) {
                    Ok(Some(id)) => {
                        return save_saved_reply(
                            id,
                            true,
                            serde_json::json!({"commit_stamp":s.change_stamp().ok(),"commit_stamp_upper_bound":true}),
                        )
                    }
                    Ok(None) => {}
                    Err(reply) => return reply,
                }
            }
            let pre_stamp = s.change_stamp().ok();
            let id = if crate::ship::is_replica() {
                crate::ship::alloc_local(&mut s)
            } else {
                s.alloc_ids(1)
            };
            if id == 0 {
                return save_saved_reply(0, false, serde_json::Value::Null);
            }
            let mut n = Node::new(id, title, content, &namespace, class, actor, now);
            n.mem_type = mem_type;
            n.memory_record = memory_record;
            n.importance = importance;
            n.source = source;
            n.conversation = conversation;
            n.event_at = event_at;
            n.source_local_time = source_local_time;
            n.project_navigation = project_navigation;
            n.organization = acl_probe.organization.clone();
            n.owner_space = acl_probe.owner_space.clone();
            n.acl_read = acl_probe.acl_read.clone();
            n.acl_write = acl_probe.acl_write.clone();
            let rep = crate::encode::Representation::from_encoder_vector(enc_era, &vec);
            if let Err(e) = quarantine_check(&vec, rep.dim()) {
                return (
                    503,
                    serde_json::json!({"error": format!("encoder output failed quarantine; save refused: {e}")}),
                );
            }
            n.representation = Some(rep);
            if let Err(reply) = save_commit_locked(
                &mut s,
                &n,
                receipt_key.as_deref().map(|k| (k, fingerprint.as_str())),
            ) {
                return reply;
            }
            let stamp = s.change_stamp().ok();
            if let Some(c) = stamp {
                note_committed(c);
            } // L20: highest commit stamp seen, fallback for /freshness when the store is busy
            let mut queryable = false;
            if !rebuilding.load(std::sync::atomic::Ordering::Acquire) {
                if let Ok(mut wl) = idx.try_write() {
                    if let Some((served_stamp, ix)) = wl.as_mut() {
                        if Some(*served_stamp) == pre_stamp {
                            if let Some(m) = snap {
                                let _ = ix.install_mmr_intern(m);
                            }
                            if ix.append_live_nodes(&[n]).is_ok() {
                                if let Some(stamp) = stamp {
                                    *served_stamp = stamp;
                                    queryable = true;
                                    ledger_publish(
                                        idx,
                                        ix.instance_id(),
                                        stamp,
                                        Some(stamp),
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            // L20: the exact-stamp fast path above fires only when nothing else committed since the snapshot; a recall-feedback fold,
            // a foreign commit or a rebuild in flight made every other save answer "after the next query-triggered rebuild" and wait
            // for a /query to start one. Release the store lock, apply the bounded tail catch-up now, publish what it proves, wake the pump.
            ensure_fresh_supervisor(store, idx, rebuilding);
            if !queryable {
                drop(s);
                catch_up_recent_nodes(store, idx);
                queryable = stamp.map(|c| visible_through(idx, c)).unwrap_or(false);
                if !queryable {
                    fresh_poke();
                }
            }
            save_saved_reply(
                id,
                false,
                serde_json::json!({
                    "saved": true,
                    "id": id,
                    "era": format!("{}", enc_era),
                    "dim": vec.len(),
                    "queryable": queryable,
                    "commit_stamp": stamp,
                    "freshness": freshness_json(idx, stamp, served_now(idx), rebuilding.load(std::sync::atomic::Ordering::Acquire), &FreshWait::none()),
                    "note": if queryable { "searchable now (live index append / tail catch-up)" } else { "committed; searchable once the freshness pump catches up: pass min_stamp=<commit_stamp> to /query or /context, or poll /freshness?min_stamp=<commit_stamp>" }
                }),
            )
        }

        // Liveness. Deliberately distinct from /health -- the harness grade rule
        // is explicit that "a listening socket is not a working service", so
        // this endpoint claims ONLY that the process is up, and the invariant
        // that grades this engine at grade `work` must use /census instead.
        "/alive" => (200, serde_json::json!({"alive": true})),
        "/health" => {
            let poison = match store.try_lock() {
                Ok(s) => Some(s.is_poisoned()),
                Err(std::sync::TryLockError::Poisoned(_)) => Some(true),
                Err(std::sync::TryLockError::WouldBlock) => None,
            };
            (
                200,
                serde_json::json!({"alive":true,"tuner":crate::tuner::health(),"store_poisoned":poison}),
            )
        }
        "/tuner" => crate::tuner::route(path),

        "/relations-load" => {
            // EDGE-WRITER V2 LOADER: load a binary edges file ([u64 a BE][u64 b BE][f32 cos BE] per
            // record, a<b) into the relations table of the SERVED store. POST-only, querystring
            // ?file=<path>. Lab-fenced: the file must live under the lab root. Duplicates
            // skipped (put_raw upserts by key — dedup is inherent since the key IS the pair).
            // handle() only routes /relations-load here via POST (GET guard upstream in handle());
            // no separate method check needed.
            let raw = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut file = String::new();
            for pair in raw.split('&') {
                let (k, v) = pair.split_once('=').unwrap_or(("", ""));
                if k == "file" {
                    file = percent_decode(v);
                }
            }
            // RELATIONS-FENCE: the old string-prefix test admitted `lab/../outside`, symlinks and
            // directory symlinks that resolve outside the fence. The cheap string prefix stays as a
            // first gate (same 403 for obviously foreign paths, and no canonicalize/existence
            // probing of them); then the CANONICAL path must live under the canonical root, be a
            // regular file, and THAT returned path is what gets read. KNOWN LIMIT: canonicalize-
            // then-open is check-then-use — a hostile concurrent replacement of a path component
            // between the check and the read is NOT prevented (needs openat2/RESOLVE_BENEATH). This
            // closes static ../ and symlink escapes only.
            if !file.starts_with(RELATIONS_FENCE_ROOT) {
                return (403, serde_json::json!({"error": "file outside lab fence"}));
            }
            let canonical = match fenced_file(std::path::Path::new(RELATIONS_FENCE_ROOT), &file) {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return (403, serde_json::json!({"error": "file outside lab fence"}));
                }
                Err(e) => return (500, serde_json::json!({"error": e.to_string()})),
            };
            let data = {
                const MAX_RELATIONS_LOAD_BYTES: u64 = 64 * 1024 * 1024;
                let mut ropts = std::fs::OpenOptions::new();
                ropts.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    ropts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                let f = match ropts.open(&canonical) {
                    Ok(f) => f,
                    Err(e) => return (500, serde_json::json!({"error": e.to_string()})),
                };
                let meta = match f.metadata() {
                    Ok(m) => m,
                    Err(e) => return (500, serde_json::json!({"error": e.to_string()})),
                };
                if !meta.file_type().is_file() || meta.len() > MAX_RELATIONS_LOAD_BYTES {
                    return (
                        400,
                        serde_json::json!({"error": "edges file must be a regular file <= 64 MiB"}),
                    );
                }
                let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
                if let Err(e) =
                    std::io::Read::take(f, MAX_RELATIONS_LOAD_BYTES + 1).read_to_end(&mut buf)
                {
                    return (500, serde_json::json!({"error": e.to_string()}));
                }
                if buf.len() as u64 > MAX_RELATIONS_LOAD_BYTES {
                    return (
                        400,
                        serde_json::json!({"error": "edges file grew past 64 MiB cap"}),
                    );
                }
                buf
            };
            if data.len() % 20 != 0 {
                return (400, serde_json::json!({"error": "truncated edges file"}));
            }
            let mut st = store.lock().unwrap();
            let mut written = 0usize;
            let mut off = 0usize;
            while off + 20 <= data.len() {
                let key = &data[off..off + 16];
                let val = &data[off + 16..off + 20];
                match st.put_raw("relations", key, val) {
                    Ok(_) => written += 1,
                    Err(e) => {
                        return (
                            500,
                            serde_json::json!({"error": e.to_string(), "at": written}),
                        )
                    }
                }
                off += 20;
            }
            (
                200,
                serde_json::json!({"loaded": written, "bytes": data.len()}),
            )
        }

        // L20: GET /freshness[?min_stamp=N&wait_ms=M] -- committed / served / visible stamps; optional capped, hangup-aware wait.
        "/freshness" => freshness_route(store, idx, rebuilding, path),

        "/ingest-status" => {
            // r24 (SUBSTRATE_INGEST_STATUS_FRESH=1): run the same bounded delta catch-up /context runs, so the report is not stale.
            if crate::fresh::ingest_status_fresh_enabled() {
                catch_up_recent_nodes(store, idx);
            }
            let st = store.lock().unwrap();
            let ext = st.extent_info();
            let stamp = st.change_stamp().unwrap_or(0);
            let next = st.next_id();
            drop(st);
            let served = idx.read().unwrap().as_ref().map(|(s, _)| *s);
            let recall_max_unit = idx.read().unwrap().as_ref().map(|(_, ix)| ix.max_unit_id());
            let mut extra = serde_json::Value::Null;
            if crate::fresh::ingest_status_fresh_enabled() {
                let cur = index_current_now(Some(stamp), served);
                let tail = recall_max_unit.map(|m| next.saturating_sub(1).saturating_sub(m));
                extra = serde_json::json!({
                    "recallable_through_id": recall_max_unit, "unindexed_tail_ids": tail,
                    "recallable_current": cur || tail == Some(0),
                    "index_current_meaning": "index_current compares the served snapshot stamp (or a verified-equivalent delta) with the store stamp; nodes appended since the snapshot are searchable through the delta catch-up, see recallable_*"
                });
            }
            let mut body = (
                200,
                serde_json::json!({
                    "store_stamp": stamp,
                    "served_index_stamp": served,
                    "index_current": index_current_now(Some(stamp), served),
                    "next_id": next,
                    "extent": ext.map(|(b, e, d, c)| serde_json::json!({"base_end": b, "valid_end": e, "delta_entries": d, "commits": c})),
                    "limits": {"max_body_bytes": MAX_INGEST_BODY, "max_rows": MAX_INGEST_ROWS, "batch_rows": INGEST_BATCH, "max_delta_entries": MAX_DELTA_ENTRIES},
                }),
            );
            if let (Some(o), Some(e)) = (body.1.as_object_mut(), extra.as_object()) {
                for (k2, v2) in e {
                    o.insert(k2.clone(), v2.clone());
                }
            }
            body
        }

        "/ann/status" => (200, crate::ann::status_json()),

        "/ann/compare" => {
            // W5-P5 recall probe (read-only): exact dense parents vs ANN dense
            // parents for one query. /ann/compare?q=...&k=40&kmax=1000
            let raw = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut text = String::new();
            let mut k: usize = 40;
            let mut kmax: usize = 1000;
            for pair in raw.split('&') {
                let (key, val) = pair.split_once('=').unwrap_or(("", ""));
                match key {
                    "q" => text = percent_decode(val),
                    "k" => k = val.parse().unwrap_or(40),
                    "kmax" => kmax = val.parse().unwrap_or(1000),
                    _ => {}
                }
            }
            if text.is_empty() {
                return (400, serde_json::json!({"error": "missing ?q="}));
            }
            let kmax = kmax.clamp(1, 5000).max(k);
            let rl = idx.read().unwrap();
            let Some((_stamp, ix)) = rl.as_ref() else {
                return (503, serde_json::json!({"error": "warming up"}));
            };
            let Some(era_id) = ix.era() else {
                return (409, serde_json::json!({"error": "index carries no era"}));
            };
            let era = match era_cached(store, era_id) {
                Ok(e) => e,
                Err(e) => return (500, serde_json::json!({"error": e})),
            };
            let choice = crate::encode::choice_for_era(&era);
            let producer = format!("augmem/{} ann-compare", env!("CARGO_PKG_VERSION"));
            let te = std::time::Instant::now();
            let qv = match encode_query_with_retry(choice, era_id, &producer, &text) {
                Ok((_, v)) => v,
                Err(e) => return (500, serde_json::json!({"error": e})),
            };
            let encode_ms = te.elapsed().as_secs_f64() * 1000.0;
            let t0 = std::time::Instant::now();
            let ex = ix.semantic_query_parents_exact(&qv, kmax);
            let exact_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let t1 = std::time::Instant::now();
            let Some(an) = ix.ann_query_parents(&qv, kmax) else {
                return (
                    409,
                    serde_json::json!({"error": "ann not installed or incompatible", "ann": crate::ann::status_json()}),
                );
            };
            let ann_ms = t1.elapsed().as_secs_f64() * 1000.0;
            let mut recall = serde_json::Map::new();
            let mut ks = vec![1usize, 10, k, 40, 100, kmax];
            ks.sort();
            ks.dedup();
            for kk in ks.into_iter().filter(|&x| x <= kmax) {
                let e: std::collections::HashSet<u64> = ex.iter().take(kk).map(|x| x.0).collect();
                let hit = an.iter().take(kk).filter(|x| e.contains(&x.0)).count();
                let den = e.len().max(1);
                recall.insert(format!("{kk}"), serde_json::json!(hit as f64 / den as f64));
            }
            let exm: std::collections::HashMap<u64, f64> = ex.iter().copied().collect();
            let score_mismatch = an
                .iter()
                .filter(|(id, s)| {
                    exm.get(id)
                        .map(|e| e.to_bits() != s.to_bits())
                        .unwrap_or(false)
                })
                .count();
            let same_order_k = ex
                .iter()
                .take(k)
                .map(|x| x.0)
                .eq(an.iter().take(k).map(|x| x.0));
            (
                200,
                serde_json::json!({
                    "q": text, "k": k, "kmax": kmax, "recall": recall, "same_order_at_k": same_order_k,
                    "score_mismatch": score_mismatch, "encode_ms": encode_ms, "exact_ms": exact_ms, "ann_ms": ann_ms,
                    "exact_top": ex.iter().take(k).map(|x| x.0).collect::<Vec<u64>>(),
                    "ann_top": an.iter().take(k).map(|x| x.0).collect::<Vec<u64>>(),
                }),
            )
        }

        "/version" => (
            200,
            serde_json::json!({
                "config": effective_config_json(),
                "ann": {"enabled": crate::ann::enabled(), "installed": crate::ann::current().is_some(), "building": crate::ann::building()},
                "engine": env!("CARGO_PKG_VERSION"),
                "format_version": crate::store::FORMAT_VERSION,
                "ship_role": crate::ship::role(),
                // AUDIT-W7 D-18: was a hardcoded "none-yet" plus a granite-sidecar note while the
                // live config ran nomic. Now read from SUBSTRATE_ENCODER, the same parse the
                // encoder itself uses.
                "encoder": match crate::encode::EncoderChoice::from_env() {
                    crate::encode::EncoderChoice::Granite => "granite",
                    crate::encode::EncoderChoice::MiniLm => "minilm",
                    crate::encode::EncoderChoice::Native => "minilm-native",
                    crate::encode::EncoderChoice::Nomic => "nomic",
                    crate::encode::EncoderChoice::None => "none",
                },
                "encoder_note": "D3: no embedding model in-process; the encoder named \
                                 above (from SUBSTRATE_ENCODER) runs as a child \
                                 process (native binary for nomic/minilm-native, \
                                 Python sidecar for granite/minilm). Representations \
                                 are era-typed and ours end-to-end.",
            }),
        ),

        // V2 GO-LIVE: /query?q=<text>&k=<n> — ranked hits over the store, so consumers can read the
        // V2 canon over the wire. GET-only keeps the server one-reader-per-socket simple; the query
        // rides the querystring.
        "/query" | "/context" => {
            // path here is "/path?query"; split() already stripped nothing.
            let raw = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut text = String::new();
            let mut text2 = String::new(); // DUALQ: optional second query
            let mut k: usize = 6;
            let mut ns: String = String::new();
            // F6: explicit project scope params (see project_scope_pools).
            let mut project_p: Option<String> = None;
            let mut project_scoped_p = false;
            // AUTO-EXCLUDE: comma-separated namespace prefixes dropped before rerank (default none).
            let mut exclude_ns: Vec<String> = Vec::new();
            let mut rerank_soft_ms: Option<u64> = None;
            let mut asof_p: Option<String> = None;
            // r24 recall-fresh (all inert unless SUBSTRATE_RECENCY=1): since=<unix|Nd|Nh>, fresh=<slots>, fresh_days=<d>
            let mut since_p: Option<String> = None;
            let mut fresh_p: Option<usize> = None;
            let mut fresh_days_p: Option<f64> = None;
            let mut pol_ov: Option<String> = None;
            let mut debug_pool = false;
            let mut v3_shown: Vec<u64> = vec![]; // W1-P5: ids shown in full in recent turns (cross-turn dedupe)
            let mut meta_req = crate::recall_meta::Req::default(); // RECALL-META: session_id/brief_id/must_recall
            let mut render_v3 = false; // W1-P5: ?render=v3 adds context_v3 + v3 input; v2 fields unchanged
            let mut rv2_flags = crate::recall_adjust::Flags::from_env();
            let mut rv2_params = crate::recall_adjust::Params::default();
            // L20: ?min_stamp=<commit_stamp from /save>[&min_stamp_wait_ms=N]: wait (capped, hangup-aware) until that commit is searchable.
            let mut min_stamp: Option<u64> = None;
            let mut min_stamp_wait_ms: Option<u64> = None;
            let mut hydrate_n: usize = 0; // HYDRATE: ?hydrate=N returns the first N hits' records with the search, so a caller needs one request instead of one per record
            let mut provenance_param = String::new(); // PROVENANCE GATE: ?provenance=proposals|probes|all|history admits non-factual writers as support
            for pair in raw.split('&') {
                let (key, val) = pair.split_once('=').unwrap_or(("", ""));
                let val = percent_decode(val);
                if meta_req.parse_kv(key, &val) {
                    continue;
                }
                match key {
                    "q" => text = val,
                    "q2" => text2 = val,
                    // OOM GUARD: armed rerank scores the full returned top-k; k=100 probes blew the
                    // 18G unit ceiling. Clamp server-side so probes CANNOT self-OOM the box even by
                    // accident. Lab engines can raise via env.
                    "k" => {
                        k = val.parse().unwrap_or(6).min(
                            std::env::var("SUBSTRATE_K_CAP")
                                .ok()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(32),
                        )
                    }
                    "provenance" => provenance_param = val,
                    // HYDRATE: opt-in per request; absent or 0 = the reply is unchanged, byte for byte. At most 64.
                    "hydrate" => {
                        let t = val.trim_matches(|c| c == ' ' || c == '\t');
                        hydrate_n = if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
                            t.parse::<usize>().unwrap_or(0).min(64)
                        } else {
                            0
                        };
                    }
                    "ns" => ns = val,
                    // F4: asof=<ISO datetime> anchors the temporal lane (gate passes the benchmark
                    // question timestamp; default now).
                    "asof" => asof_p = Some(val),
                    // F6: explicit project scope on /query and /context.
                    "project" => project_p = Some(val),
                    "project_scoped" => project_scoped_p = val == "1",
                    "exclude_ns" => {
                        exclude_ns = val
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    }
                    // RECALL-MINT E4: soft rerank budget measured from request start (absent = full pass).
                    "rerank_soft_ms" => {
                        let t = val.trim_matches(|c| c == ' ' || c == '\t');
                        rerank_soft_ms = (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| t.parse::<u64>().ok())
                            .flatten()
                            .map(|v| v.clamp(200, 60_000));
                    }
                    "since" => since_p = Some(val.clone()),
                    "fresh" => {
                        let t = val.trim_matches(|c| c == ' ' || c == '\t');
                        fresh_p = (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| t.parse::<usize>().ok())
                            .flatten();
                    }
                    "fresh_days" => {
                        fresh_days_p = val
                            .parse::<f64>()
                            .ok()
                            .filter(|x| x.is_finite() && *x > 0.0);
                    }
                    "min_stamp" => {
                        let t = val.trim_matches(|c| c == ' ' || c == '\t');
                        min_stamp = (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| t.parse::<u64>().ok())
                            .flatten();
                    }
                    "min_stamp_wait_ms" => {
                        let t = val.trim_matches(|c| c == ' ' || c == '\t');
                        min_stamp_wait_ms = (!t.is_empty()
                            && t.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| t.parse::<u64>().ok())
                        .flatten();
                    }
                    "render" => render_v3 = val == "v3",
                    "shown" => {
                        v3_shown = val
                            .split(',')
                            .filter_map(|x| {
                                let t = x.trim_matches(|c| c == ' ' || c == '\t');
                                (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                                    .then(|| t.parse::<u64>().ok())
                                    .flatten()
                            })
                            .take(32)
                            .collect()
                    }
                    // RECALL-V2 lab overrides (only when SUBSTRATE_RECALL_DEBUG_POOL=1): per-request flag set / thresholds.
                    "rv2" if crate::recall_adjust::debug_pool_enabled() => {
                        rv2_flags = crate::recall_adjust::Flags::parse(&val)
                    }
                    "rv2p" if crate::recall_adjust::debug_pool_enabled() => {
                        rv2_params = rv2_params.clone().with_overrides(&val)
                    }
                    "debug_pool" => {
                        debug_pool = val == "1" && crate::recall_adjust::debug_pool_enabled()
                    }
                    // KALMTUNE: per-request policy override, lab sweep only.
                    // Format: pol=g:<guard_t>,v:<0|1>,o:<0|1>,m:<shortlist_m>
                    // Absent fields leave the seat default untouched.
                    "pol" => {
                        if std::env::var("SUBSTRATE_LAB_POLICY_OVERRIDES").as_deref() != Ok("1") {
                            return (
                                400,
                                serde_json::json!({"error":"reranker policy overrides require explicit lab mode; serving policy preserved"}),
                            );
                        }
                        pol_ov = Some(val);
                    }
                    _ => {}
                }
            }
            if text.is_empty() {
                return (
                    400,
                    serde_json::json!({"error": "missing ?q=", "usage": "/query?q=text&k=6"}),
                );
            }
            if bare == "/context" && render_v3 && !meta_req.tuner_probe {
                if let Some(sid) = meta_req.session_id.as_deref() {
                    if let Ok(tracker) = v3_shown_tracker().lock() {
                        for id in tracker.shown_ids(sid) {
                            if !meta_req.must_recall.contains(&id) && !v3_shown.contains(&id) {
                                v3_shown.push(id);
                            }
                        }
                    }
                }
            }
            let k_cap_meta = std::env::var("SUBSTRATE_K_CAP")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(32);
            let mut meta_plan = if bare == "/context" {
                meta_req.plan(store, &mut k, &v3_shown, k_cap_meta)
            } else {
                crate::recall_meta::Plan::inert(k)
            };
            // r24: multi-namespace scope (SUBSTRATE_NS_MULTI=1 union | error = loud 400 | unset = r23 behaviour).
            if ns.contains(',') && crate::fresh::ns_multi_mode() == 2 {
                return (
                    400,
                    serde_json::json!({"error": "ns accepts exactly one namespace; comma lists are not supported", "ns": ns}),
                );
            }
            let ns_multi: Vec<String> = if ns.contains(',') && crate::fresh::ns_multi_mode() == 1 {
                crate::fresh::split_ns(&ns)
            } else {
                vec![]
            };
            // F6 v2: project scope = record membership over whole-store ranking. Setup: resolve the
            // scope key (explicit ?project or SUBSTRATE_PROJECT_BINDING when ?project_scoped=1),
            // widen the ranking budget (k*4 cap 200) and clear ns/ns_multi so the lanes rank the
            // WHOLE store; the membership filter after lane selection keeps only bound-project +
            // personal/unfiled records. With neither param the pool is untouched (byte-identical
            // legacy). An explicit ?ns= still narrows (combined scope respected).
            let mut project_scope_active: Option<String> = None;
            let mut k_scope_original: usize = k;
            if project_p.is_some() || project_scoped_p {
                let binding_default =
                    std::env::var("SUBSTRATE_PROJECT_BINDING").unwrap_or_default();
                let proj_raw = project_p.clone().unwrap_or_else(|| binding_default.clone());
                if !proj_raw.is_empty() {
                    let canon = project_alias_canon(&proj_raw);
                    if canon.is_empty() {
                        return (
                            400,
                            serde_json::json!({"error": "project scope requested but no project resolvable", "project": project_p, "hint": "pass ?project=<slug|proj_id> or set SUBSTRATE_PROJECT_BINDING"}),
                        );
                    }
                    project_scope_active = Some(canon);
                    k_scope_original = k;
                    // over-fetch: k*4 cap 200, floor 32 so small k still pools wide
                    let k_pool = (k.saturating_mul(4)).clamp(32, 200);
                    if ns.is_empty() {
                        k = k_pool;
                    }
                }
            }
            // hydrate / navigation fence: a multi-ns request was already scoped at ranking; supersession still requires an unchanged scope.
            let ns_fence: String = if ns_multi.is_empty() {
                ns.clone()
            } else {
                String::new()
            };
            let now_unix: i64 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let fresh_cfg =
                crate::fresh::cfg_from(since_p.as_deref(), fresh_p, fresh_days_p, now_unix);
            let fresh_pool: usize = if rerank_armed() {
                k.max(
                    std::env::var("SUBSTRATE_RERANK_POOL")
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(40),
                )
            } else {
                k
            };
            let fresh_take: usize = if fresh_cfg.active() {
                fresh_pool.max(fresh_cfg.wide)
            } else {
                0
            };
            // WARMING GUARD: if the startup build thread has not landed the first index yet, answer
            // 503 "warming up" IMMEDIATELY instead of queuing behind nothing — cold-boot /query
            // used to hang until the build finished (the last hang class from the port-race night).
            // Retry-After gives pollers a sane cadence.
            context_checkpoint!(1);
            // the index read is hangup-aware and capped (SUBSTRATE_INDEX_READ_WAIT_MS): 499 on hangup, 503 "index busy" on cap.
            let index_missing = match conn_guard::read_idx_or_reply(idx, 1) {
                Ok(g) => g.is_none(),
                Err(reply) => return reply,
            };
            if index_missing {
                if lowmemory_refresh_enabled() {
                    refresh_if_stale(store, idx, rebuilding, false);
                }
                return (
                    503,
                    serde_json::json!({"error": "warming up", "retry_after_s": 30}),
                );
            }
            // STALENESS PROBE: one O(1) fingerprint comparison against the snapshot this server
            // holds; rebuilds only on drift. See refresh_if_stale for the cost and the residual
            // blind spot.
            let refresh_started = std::time::Instant::now();
            ensure_fresh_supervisor(store, idx, rebuilding); // L20: the freshness pump (SUBSTRATE_FRESH_SUPERVISOR_MS, 0 = off)
            context_checkpoint!(2);
            // RECALL-MINT E1: catch up first so a verified-equivalent index does not start a rebuild.
            if crate::store::index_equiv_from_env() {
                catch_up_recent_nodes(store, idx);
            }
            refresh_if_stale(store, idx, rebuilding, bare == "/query");
            context_checkpoint!(2);
            catch_up_recent_nodes(store, idx);
            // L20: min_stamp: wait (capped by SUBSTRATE_MIN_STAMP_WAIT_MS, by the request budget, and by client hangup) until the
            // commit with that stamp is searchable; on cap/hangup the request is still answered, flagged stale in `freshness`.
            let fresh_wait = await_min_stamp_with(
                store,
                idx,
                min_stamp,
                min_stamp_wait_ms,
                context_run.as_ref().map(|r| r.remaining()),
                &|| {
                    conn_guard::request_gone()
                        || context_run.as_ref().is_some_and(|r| r.is_cancelled())
                },
            );
            if crate::ann::enabled() && !crate::ann::building() && crate::ann::take_rebuild_wanted()
            {
                kick_ann(idx, false);
            }
            context_checkpoint!(3);
            #[cfg(test)]
            if REFRESH_DROP_BEFORE_RANK.swap(false, std::sync::atomic::Ordering::SeqCst) {
                drop(idx.write().unwrap().take());
            }
            // hangup-aware, capped and poison-tolerant (see the index_missing read above).
            let rl = match conn_guard::read_idx_or_reply(idx, 3) {
                Ok(g) => g,
                Err(reply) => return reply,
            };
            if rl.is_none() {
                return (
                    503,
                    serde_json::json!({"error":"index refresh in progress","retry_after_s":30}),
                );
            }
            // Query-term document frequencies (read-only, for post-rerank abstention).
            let (qdf, n_units_q): (Vec<(String, usize)>, usize) = match rl.as_ref() {
                Some((_s, ix)) => (
                    crate::index::tokenize(&text)
                        .into_iter()
                        .map(|t| {
                            let d = ix.term_df(&t);
                            (t, d)
                        })
                        .collect(),
                    ix.n_units() as usize,
                ),
                None => (vec![], 0),
            };
            // Structured locator candidates are scoped before hydration and do not
            // require a model reranker to become visible. Metadata remains unverified.
            let navigation_hits: Vec<(u64, f64)> = if bare == "/context" && rv2_flags.refmap {
                rl.as_ref()
                    .map(|(_, ix)| {
                        ix.rank_project_navigation(
                            &text,
                            served_weights(),
                            &ns_fence,
                            &exclude_ns,
                            12,
                        )
                    })
                    .unwrap_or_default()
            } else {
                vec![]
            };
            // refmap: scoped lexical lookup over infra maps for short lookup questions (read-only).
            let map_hits: Vec<(u64, f64)> = if bare == "/context"
                && rv2_flags.refmap
                && crate::recall_adjust::lookup_shaped(&text)
            {
                rl.as_ref()
                    .map(|(_s, ix)| {
                        let mut hits = navigation_hits.clone();
                        let mut seen: std::collections::HashSet<u64> =
                            hits.iter().map(|(id, _)| *id).collect();
                        for hit in ix
                            .rank_scoped(&text, crate::wire::served_weights(), "infra/map")
                            .into_iter()
                            .take(12)
                        {
                            if seen.insert(hit.0) {
                                hits.push(hit);
                            }
                        }
                        hits
                    })
                    .unwrap_or_default()
            } else {
                vec![]
            };
            let refresh_ms = refresh_started.elapsed().as_secs_f64() * 1000.0;
            let retrieval_started = std::time::Instant::now();
            let rm3_diag = crate::rm3_ctx::DiagCtx::new(); // RM3 D1: request-local diagnostics (no global queue, nothing keyed by query text)
                                                           // LANE TELEMETRY: `?meta=1` opts into the response envelope {hits, lane, k,
                                                           // lane_detail}; default shape unchanged.
            let mut want_meta = min_stamp.is_some(); // L20: a caller that sends min_stamp gets the envelope that carries `freshness`
            for pair in raw.split('&') {
                if pair.split_once('=').map(|(k2, _)| k2) == Some("meta") {
                    want_meta = true;
                }
            }
            // HYBRID SERVE PATH: the wire used to serve LEXICAL-ONLY (`ix.rank`), so the dense lane
            // and the native encoder never ran at serve time — the engine had
            // `hybrid_query_parents` (RRF of BM25 + cosine) and the wire never called it. Now:
            // embed the query with the encoder that minted the store's era — `choice_for_era` makes
            // that the native transport by default — refuse if the era cannot be rebuilt (same rule
            // as the CLI query command), and fall back to lexical rank if the encoder cannot open. One
            // store, one era, one encoder, all three lanes.
            let hits: Result<(Vec<(u64, f64)>, String, serde_json::Value), String> = match rl
                .as_ref()
            {
                Some((_stamp, ix)) => {
                    // Dual-query candidates must be appended AFTER its final pool cut. Appending inside each lane only to
                    // truncate the fused union would silently erase the remedy. Keep at most the two request query vectors.
                    let rm3_dualq = crate::rm3_ctx::armed() && !text2.is_empty() && text2 != text;
                    let rm3_dualq_inputs =
                        std::cell::RefCell::new(Vec::<(String, Vec<f32>)>::new());
                    // DUALQ: the hybrid path is parameterized so a second query (?q2=) can reuse
                    // it; the two result lists are RRF-fused (rank-based, both RRF constants 60,
                    // tie-break by node id — deterministic).
                    let hybrid_for =
                        |q_in: &str| -> (Option<Vec<(u64, f64)>>, String, serde_json::Value) {
                            if let Some(ref run) = context_run {
                                if run.checkpoint(4).is_err() {
                                    return (None, "deadline".into(), serde_json::json!({}));
                                }
                            }
                            let era_id = match ix.era() {
                                Some(e) => e,
                                None => {
                                    return (
                                        None,
                                        "era_read_failed".into(),
                                        serde_json::json!({"err": "index carries no era record"}),
                                    )
                                }
                            };
                            // ERA CACHE: see ERA_CACHE above — this used to take store.lock() per
                            // query, which queued every dense query behind the whole Index::build
                            // during rebuilds (the last hang class).
                            let era = match era_cached(store, era_id) {
                                Ok(e) => e,
                                Err(e) => {
                                    return (
                                        None,
                                        "era_load_failed".into(),
                                        serde_json::json!({"era": era_id, "err": e}),
                                    )
                                }
                            };
                            let choice = crate::encode::choice_for_era(&era);
                            let producer = format!("augmem/{} wire", env!("CARGO_PKG_VERSION"));
                            // QUERY-RECOVERY: this path previously did resident_encoder() + a
                            // direct enc.encode while HOLDING the cache guard — a dead cached child
                            // failed every later query until restart (poisoned cache never
                            // cleared), and the held lock made the /embed retry helper unusable
                            // here. Drop the guard, then use the SAME retry helper /embed uses:
                            // attempt on the cached encoder, and on failure reopen fresh and retry
                            // once. Happy path identical: same resident encoder, same query_text
                            // prefix, same first-representation vector.
                            let (enc_era, qvec) =
                                match encode_query_with_retry(choice, era_id, &producer, q_in) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        return (
                                            None,
                                            "encode_failed".into(),
                                            serde_json::json!({"era": era_id, "err": e}),
                                        )
                                    }
                                };
                            if let Some(ref run) = context_run {
                                if run.checkpoint(5).is_err() {
                                    return (None, "deadline".into(), serde_json::json!({}));
                                }
                            }
                            // OPTIONAL NAMESPACE SCOPE: `?ns=` restricts the ranking to that
                            // namespace subtree. Empty = global (bit-identical stock behavior).
                            let mut detail = serde_json::json!({"era": era_id, "encoder_era": enc_era, "q_dims": qvec.len()});
                            // RM3 (RECALL-3) candidate lanes, default OFF (rm3_ctx.rs): additive only, explicit route scope, bounded stage gate. Flags off: `l` is
                            // returned untouched. Every route supplies an explicit namespace fence and the request-local diagnostic context.
                            let rm3_apply =
                                |l: Vec<(u64, f64)>, budget: usize| -> Vec<(u64, f64)> {
                                    if !crate::rm3_ctx::armed() {
                                        return l;
                                    }
                                    if rm3_dualq {
                                        rm3_dualq_inputs
                                            .borrow_mut()
                                            .push((q_in.to_string(), qvec.clone()));
                                        return l;
                                    }
                                    ix.rm3_expand(
                                        q_in,
                                        &qvec,
                                        l,
                                        crate::wire::served_weights(),
                                        budget,
                                        &crate::rm3_ctx::Scope::from_request(
                                            &ns,
                                            &ns_multi,
                                            &exclude_ns,
                                        ),
                                        &rm3_diag,
                                        context_run.as_ref().map(|r| r.remaining()),
                                        &|| {
                                            context_run
                                                .as_ref()
                                                .map(|r| r.is_cancelled())
                                                .unwrap_or(false)
                                        },
                                    )
                                };
                            // TWINDEDUP sub-flag (SUBSTRATE_TWIN_COLLAPSE, default
                            // OFF): over-fetch 3x and fold twin_of members into the
                            // cluster head, then cut to k. Flag off OR a store with
                            // no twin links: kk == k and no fold -- byte-identical.
                            let twin_on =
                                crate::twin::collapse_enabled() && !ix.twin_heads().is_empty();
                            let mut kk = if twin_on { (k * 3).min(1536) } else { k };
                            // S2 v2: widen the retrieval pool for the scorer (offline spec:
                            // top-200; 58 dev golds sit at ranks 21-200). Response still truncates
                            // to k.
                            if crate::lanes_s2::s2_enabled() {
                                let s2p: usize = std::env::var("SUBSTRATE_S2_POOL")
                                    .ok()
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(200);
                                kk = kk.max(s2p).min(1536);
                            }
                            // REACH2: when armed, the kalm pool must be wider than the response k —
                            // REACH1 measured reach-golds at raw fused rank 7..29, all truncated
                            // away at k=10 before kalm ever saw them. Pool = max(k,
                            // RERANK_POOL=40); response truncates back to k AFTER rerank.
                            let kk = if rerank_armed() {
                                kk.max(
                                    std::env::var("SUBSTRATE_RERANK_POOL")
                                        .ok()
                                        .and_then(|s| s.parse::<usize>().ok())
                                        .unwrap_or(40),
                                )
                            } else {
                                kk
                            };
                            // POOLFIX: twin collapse and DUALQ fusion must respect the armed pool
                            // budget (kk), not the response k — collapsing at k evicts rank 11..kk
                            // candidates before the reranker can lift them. Unarmed: pool_k == k,
                            // byte-identical.
                            let pool_k = if rerank_armed() { kk } else { k };
                            let rrf_k_live: f64 = std::env::var("SUBSTRATE_RRF_K")
                                .ok()
                                .and_then(|v| v.trim().parse::<f64>().ok())
                                .filter(|x| x.is_finite() && *x > 0.0)
                                .unwrap_or(crate::wire::RRF_DEFAULT_K);
                            if !ns_multi.is_empty() {
                                let take_n = if fresh_take > 0 {
                                    fresh_take.max(kk)
                                } else {
                                    kk
                                };
                                let lists: Vec<Vec<(u64, f64)>> = ns_multi
                                    .iter()
                                    .map(|n1| {
                                        ix.hybrid_rank_scoped(
                                            q_in,
                                            &qvec,
                                            crate::wire::served_weights(),
                                            n1,
                                            rrf_k_live,
                                        )
                                        .into_iter()
                                        .take(take_n)
                                        .collect::<Vec<(u64, f64)>>()
                                    })
                                    .collect();
                                let boxed_ids: Vec<Vec<u64>> = lists
                                    .iter()
                                    .map(|inner: &Vec<(u64, f64)>| {
                                        inner.iter().map(|(id, _)| *id).collect()
                                    })
                                    .collect();
                                let l = crate::fresh::merge_scoped(lists, take_n);
                                let l = if twin_on {
                                    crate::twin::collapse_list(l, ix.twin_heads(), pool_k)
                                } else {
                                    l
                                };
                                let l = rm3_apply(l, 200); // Scoped lexical ranking uses the existing 200-unit lane budget.
                                                           // F1: reserved slots (multi-ns variant).
                                let lanes_on = std::env::var("SUBSTRATE_LANES")
                                    .map(|v| v.trim() == "1")
                                    .unwrap_or(false);
                                let l = if lanes_on {
                                    let refs: Vec<&[u64]> =
                                        boxed_ids.iter().map(|v| v.as_slice()).collect();
                                    let plan = crate::lanes_reserved::plan_slots(
                                        take_n.min(l.len()),
                                        true,
                                    );
                                    crate::lanes_reserved::fuse_with_reserved(
                                        l, &refs, plan, take_n,
                                    )
                                } else {
                                    l
                                };
                                return (Some(l), "hybrid_scoped_multi".into(), detail);
                            }
                            if !ns.is_empty() {
                                let l = ix
                                    .hybrid_rank_scoped(
                                        // DUALQ-SCOPED: the lexical lane must rank the CLOSURE's query
                                        // (q_in), not the captured primary text — q2+ns fused q2's
                                        // dense vector against q1's words. q_in == text on every non-
                                        // DUALQ request: byte-identical default path.
                                        q_in,
                                        &qvec,
                                        crate::wire::served_weights(),
                                        &ns,
                                        rrf_k_live,
                                    )
                                    .into_iter()
                                    .take(if fresh_take > 0 {
                                        fresh_take.max(kk)
                                    } else {
                                        kk
                                    })
                                    .collect::<Vec<(u64, f64)>>();
                                let l = if twin_on {
                                    crate::twin::collapse_list(l, ix.twin_heads(), pool_k)
                                } else {
                                    l
                                };
                                let l = rm3_apply(l, 200);
                                // F1: interleaved reserved slots behind SUBSTRATE_LANES (scoped
                                // variant: the scoped list IS the lexical lane; dense lane re-
                                // derived).
                                let lanes_on = std::env::var("SUBSTRATE_LANES")
                                    .map(|v| v.trim() == "1")
                                    .unwrap_or(false);
                                let l = if lanes_on {
                                    let lexical: Vec<u64> = l.iter().map(|(id, _)| *id).collect();
                                    let dense: Vec<u64> = ix
                                        .semantic_query_parents(&qvec, 200)
                                        .into_iter()
                                        .map(|(id, _)| id)
                                        .collect();
                                    let lists: Vec<&[u64]> =
                                        vec![&lexical, &dense, &lexical, &dense];
                                    let plan =
                                        crate::lanes_reserved::plan_slots(kk.min(l.len()), true);
                                    crate::lanes_reserved::fuse_with_reserved(l, &lists, plan, kk)
                                } else {
                                    l
                                };
                                // F4 session-day boost (F4-SESSION-DAY-SPEC.md, EXACT): day
                                // from the SESSION/parent "Date:" header; boost the PARENT's
                                // fused rank: score(i,0-based) = 5/(5+i+1) +
                                // [dist<=tol]*wt/(1+dist); pool top-30; ties by fused rank.
                                // Flag SUBSTRATE_LANES_TEMPORAL (reused), off = byte-
                                // identical.
                                let temporal_on = std::env::var("SUBSTRATE_LANES_TEMPORAL")
                                    .map(|v| v.trim() == "1")
                                    .unwrap_or(false);
                                let l = if temporal_on {
                                    let asof_day = asof_p
                                        .as_deref()
                                        .and_then(crate::lanes_temporal::parse_asof_day)
                                        .unwrap_or_else(|| {
                                            std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| (d.as_secs() / 86400) as i64)
                                                .unwrap_or(0)
                                        });
                                    let wt = std::env::var("SUBSTRATE_LANES_TEMPORAL_WT")
                                        .ok()
                                        .and_then(|v| v.trim().parse::<f64>().ok())
                                        .filter(|x| x.is_finite())
                                        .unwrap_or(1.0);
                                    // child -> parent (exact): parent.unwrap_or(id)
                                    let ret = ix.return_map();
                                    // parent -> session day from its content
                                    // "Date: YYYY/MM/DD" header (build-time map)
                                    let sday_of = |id: u64| -> Option<i64> {
                                        let master = ret.get(&id).copied().unwrap_or(id);
                                        ix.node_event_day(master)
                                    };
                                    let master_of =
                                        |id: u64| -> u64 { ret.get(&id).copied().unwrap_or(id) };
                                    crate::lanes_temporal::boost_parents_full(
                                        l, asof_day, q_in, wt, &sday_of, &master_of, kk,
                                    )
                                } else {
                                    l
                                };
                                // F2: exact master-mapping dedup (parent.unwrap_or(id) identity; no
                                // heuristics) behind SUBSTRATE_DEDUP_MASTER, default off. Fold
                                // BEFORE the return so freed slots refill from the fused tail.
                                let dedup_on = std::env::var("SUBSTRATE_DEDUP_MASTER")
                                    .map(|v| v.trim() == "1")
                                    .unwrap_or(false);
                                let mut l = if dedup_on {
                                    let (d2, stat) =
                                        crate::lanes_dedup::dedup_by_master(l, ix.return_map(), kk);
                                    detail["f2fold"] = serde_json::json!(stat.folded);
                                    d2
                                } else {
                                    l
                                };
                                // S2: second-stage scorer (lanes_s2) behind SUBSTRATE_S2=1,
                                // shared by /query + /context (this arm serves both), OFF = byte-
                                // identical. Reranks the fused list with IDF overlap + speaker
                                // match + rank prior + session-neighbour injection.
                                if crate::lanes_s2::s2_enabled() {
                                    let s2 = store.lock().unwrap();
                                    let cache = ix.s2_df();
                                    // S2 v2: pool = fused top S2_POOL (default
                                    // 200; offline spec used top-200 — 58 dev
                                    // golds sit at ranks 21-200).
                                    let s2_pool: usize = std::env::var("SUBSTRATE_S2_POOL")
                                        .ok()
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                        .unwrap_or(200)
                                        .min(l.len());
                                    let mut pool: Vec<crate::lanes_s2::S2Candidate> =
                                        Vec::with_capacity(s2_pool);
                                    for (pos, (id, _)) in l.iter().take(s2_pool).enumerate() {
                                        if let Ok(Some(n)) = s2.get_node(*id) {
                                            // session/sequence: conversation
                                            // provenance when present, else the
                                            // benchmark-generic (ns, master
                                            // source-order pos) — same keying
                                            // python's D<session>:<turn> uses.
                                            let (sess, seq) = match n.conversation.as_ref() {
                                                Some(p) => {
                                                    (Some(p.stream.clone()), Some(p.sequence))
                                                }
                                                None => ix
                                                    .s2_session_pos_of(*id)
                                                    .map(|(s, q)| (Some(s), Some(q)))
                                                    .unwrap_or((None, None)),
                                            };
                                            pool.push(crate::lanes_s2::S2Candidate {
                                                id: *id,
                                                fused_rank: Some(pos),
                                                content: n.content.clone(),
                                                session: sess,
                                                sequence: seq,
                                                speaker: n
                                                    .conversation
                                                    .as_ref()
                                                    .map(|p| p.speaker.clone()),
                                            });
                                        }
                                    }
                                    // Neighbours t+1/t+2/t-1 of seeds are
                                    // pulled from the store when absent from
                                    // the pool: scan the seed's session ids.
                                    let mut neighbours: Vec<crate::lanes_s2::S2Candidate> =
                                        Vec::new();
                                    // S2 v2: OUT-OF-POOL neighbour pulls via
                                    // the build-time (stream,seq)->id map.
                                    // PARITY: python injects into neighbours
                                    // whether or not they are already in the
                                    // pool (inj[nb] applies to pool members
                                    // too). seen_nb only dedupes the pulled
                                    // neighbour LIST, never skips in-pool ids.
                                    let mut seen_nb: std::collections::HashSet<u64> =
                                        std::collections::HashSet::new();
                                    // SEEDS = top-5 pool candidates BY OWN()
                                    // (python parity: score first, then pull
                                    // neighbours of the winners — not the
                                    // fused-head 8).
                                    let seed_ids: Vec<u64> = {
                                        let names = crate::lanes_s2::s2_names(q_in);
                                        let qterms =
                                            crate::lanes_s2::s2_query_terms(q_in, &ns, cache);
                                        let mut scored: Vec<(f64, usize, u64)> = Vec::new();
                                        for (pos, c) in pool.iter().enumerate() {
                                            let (ov, spk) = crate::lanes_s2::s2_features(
                                                &qterms, &names, c, cache, &ns,
                                            );
                                            let o = crate::lanes_s2::s2_own(c.fused_rank, ov, spk);
                                            scored.push((o, pos, c.id));
                                        }
                                        scored.sort_by(|a, b| {
                                            b.0.partial_cmp(&a.0)
                                                .unwrap_or(std::cmp::Ordering::Equal)
                                                .then(a.1.cmp(&b.1))
                                        });
                                        scored
                                            .into_iter()
                                            .take(crate::lanes_s2::S2_SEEDS)
                                            .map(|(_, _, id)| id)
                                            .collect()
                                    };
                                    let _pulled = 0usize;
                                    for sid in &seed_ids {
                                        let c = match pool.iter().find(|x| x.id == *sid) {
                                            Some(c) => c,
                                            None => continue,
                                        };
                                        // Preferred: session-order neighbour
                                        // (ns master order == source order —
                                        // covers LoCoMo/LME rows without
                                        // conversation provenance).
                                        for d in [1i64, 2, -1] {
                                            if let Some(nid) = ix.s2_session_neighbour(c.id, d) {
                                                if seen_nb.insert(nid) {
                                                    if let Ok(Some(n)) = s2.get_node(nid) {
                                                        let (sess2, seq2) =
                                                            match n.conversation.as_ref() {
                                                                Some(p) => (
                                                                    Some(p.stream.clone()),
                                                                    Some(p.sequence),
                                                                ),
                                                                None => ix
                                                                    .s2_session_pos_of(nid)
                                                                    .map(|(s2n, q)| {
                                                                        (Some(s2n), Some(q))
                                                                    })
                                                                    .unwrap_or((None, None)),
                                                            };
                                                        neighbours.push(
                                                            crate::lanes_s2::S2Candidate {
                                                                id: nid,
                                                                fused_rank: None,
                                                                content: n.content.clone(),
                                                                session: sess2,
                                                                sequence: seq2,
                                                                speaker: n
                                                                    .conversation
                                                                    .as_ref()
                                                                    .map(|p| p.speaker.clone()),
                                                            },
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        // Fallback: conversation (stream,seq).
                                        if let (Some(st), Some(sq)) = (&c.session, c.sequence) {
                                            for d in [1i64, 2, -1] {
                                                let nq = sq as i64 + d;
                                                if nq < 0 {
                                                    continue;
                                                }
                                                if let Some(nid) = ix.s2_seq_lookup(st, nq as u64) {
                                                    if seen_nb.insert(nid) {
                                                        if let Ok(Some(n)) = s2.get_node(nid) {
                                                            neighbours.push(
                                                                crate::lanes_s2::S2Candidate {
                                                                    id: nid,
                                                                    fused_rank: None,
                                                                    content: n.content.clone(),
                                                                    session: n
                                                                        .conversation
                                                                        .as_ref()
                                                                        .map(|p| p.stream.clone()),
                                                                    sequence: n
                                                                        .conversation
                                                                        .as_ref()
                                                                        .map(|p| p.sequence),
                                                                    speaker: n
                                                                        .conversation
                                                                        .as_ref()
                                                                        .map(|p| p.speaker.clone()),
                                                                },
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        // cap AFTER all 5 seeds' pulls (python
                                        // injects for every seed; the old 15
                                        // cap truncated the last seed).
                                        if neighbours.len() >= 30 {
                                            break;
                                        }
                                    }
                                    drop(s2);
                                    // S2-dense: optional cosine feature from the nomic + optional adapter vectors.
                                    // SUBSTRATE_S2_WT != 0 arms it; default 0 = identical to
                                    // s2_rescore.
                                    let order_ids = if std::env::var("SUBSTRATE_S2_WT")
                                        .ok()
                                        .and_then(|v| v.trim().parse::<f64>().ok())
                                        .filter(|x| x.is_finite())
                                        .unwrap_or(0.0)
                                        != 0.0
                                    {
                                        // dense cosine feature (nomic encoder with
                                        // the optional adapter only):
                                        // SUBSTRATE_S2_WT arms it.
                                        let qv = qvec.clone();
                                        let cos_of = |id: u64| ix.node_cosine(id, &qv);
                                        crate::lanes_s2::s2_rescore_with_cos(
                                            q_in,
                                            &ns,
                                            cache,
                                            &pool,
                                            &neighbours,
                                            &cos_of,
                                        )
                                    } else {
                                        crate::lanes_s2::s2_rescore(
                                            q_in,
                                            &ns,
                                            cache,
                                            &pool,
                                            &neighbours,
                                        )
                                    };
                                    // Reorder l per s2 order (ids not scored keep fused order at
                                    // the tail). reranker shortlist: expose the S2 top-N as
                                    // lane_detail for cross-encoder arm (default N=40).
                                    let sl_n: usize = std::env::var("SUBSTRATE_S2_SHORTLIST")
                                        .ok()
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                        .unwrap_or(40);
                                    let sl: Vec<u64> =
                                        order_ids.iter().take(sl_n).copied().collect();
                                    detail["s2_shortlist"] = serde_json::json!({
                                        "n": sl.len(), "ids": sl
                                    });
                                    // KALM RECALL v2: KaLM-Reranker-V1-Nano via models-rs-kalm, RAW
                                    // MARGINS (f32, 6 thr, doc_tokens 384) on the S2 shortlist
                                    // top-K. Capability flag SUBSTRATE_KALM_RERANK=1; per-request
                                    // opt-in rerank=1 ONLY (Wiki/health/ per-turn stay fused-only +
                                    // fast). Passage window: prev turn of the SAME session (session
                                    // maps, boundary stop)
                                    // + current, 1500 chars, never <384
                                    // tokens. Fusion: z(margin over K) +
                                    // ALPHA * 5/(5+i+1), ALPHA
                                    // SUBSTRATE_KALM_ALPHA (default 2.0);
                                    // stable sort desc; fail-open to the
                                    // S2 order on ANY error. detail
                                    // ["kalm_recall"] recorded both ways.
                                    #[cfg(feature = "kalm")]
                                    let kalm_recall_armed = false; // LAB: superseded by kalm_wire::recall_apply at the arm exits
                                    #[cfg(feature = "kalm")]
                                    let rerank_param = raw.split('&').any(|p| p == "rerank=1");
                                    #[cfg(all(feature = "kalm", not(test)))]
                                    let kalm_ready = crate::kalm_wire::ready();
                                    #[cfg(all(feature = "kalm", test))]
                                    let kalm_ready = crate::kalm_wire::ready()
                                        || crate::kalm_wire::test_margins_armed();
                                    #[cfg(feature = "kalm")]
                                    {
                                        if kalm_recall_armed
                                            && rerank_param
                                            && !sl.is_empty()
                                            && kalm_ready
                                        {
                                            let topk: usize =
                                                std::env::var("SUBSTRATE_KALM_RECALL_TOPK")
                                                    .ok()
                                                    .and_then(|v| v.trim().parse().ok())
                                                    .unwrap_or(30);
                                            let alpha: f64 = std::env::var("SUBSTRATE_KALM_ALPHA")
                                                .ok()
                                                .and_then(|v| v.trim().parse().ok())
                                                .unwrap_or(2.0);
                                            let kalm_ids: Vec<u64> =
                                                sl.iter().take(topk).copied().collect();
                                            // passage window: prev turn of the SAME session
                                            // via the index session map (s2_seq_lookup),
                                            // session-boundary stop; no prev -> own text.
                                            let mut texts: Vec<String> =
                                                Vec::with_capacity(kalm_ids.len());
                                            let mut id_ok = true;
                                            for id in &kalm_ids {
                                                let Some(c) = pool.iter().find(|c| c.id == *id)
                                                else {
                                                    id_ok = false;
                                                    break;
                                                };
                                                let (Some(st), Some(sq)) = (&c.session, c.sequence)
                                                else {
                                                    id_ok = false;
                                                    break;
                                                };
                                                let (prev_spk, prev_body) = match ix
                                                    .s2_seq_lookup(st, sq.saturating_sub(1))
                                                {
                                                    Some(prev_id) if sq > 1 => {
                                                        match pool
                                                            .iter()
                                                            .find(|c| c.id == prev_id)
                                                            .or_else(|| {
                                                                neighbours
                                                                    .iter()
                                                                    .find(|c| c.id == prev_id)
                                                            }) {
                                                            Some(p) => {
                                                                let (_d, sp, body) = crate::lanes_s2::s2_split_content(&p.content);
                                                                (
                                                                    sp.unwrap_or_default(),
                                                                    body.to_string(),
                                                                )
                                                            }
                                                            None => (String::new(), String::new()),
                                                        }
                                                    }
                                                    _ => (String::new(), String::new()),
                                                };
                                                let (_d, sp, body) =
                                                    crate::lanes_s2::s2_split_content(&c.content);
                                                let speaker = sp.unwrap_or_else(|| {
                                                    c.speaker.clone().unwrap_or_default()
                                                });
                                                let mut doc = if prev_body.is_empty() {
                                                    format!("{speaker}: {body}")
                                                } else {
                                                    format!("{prev_spk}: {prev_body}\n{speaker}: {body}")
                                                };
                                                if doc.chars().count() > 1500 {
                                                    doc = doc.chars().take(1500).collect();
                                                }
                                                texts.push(doc);
                                            }
                                            if id_ok && !texts.is_empty() {
                                                // RAW margins: score_pool_deadline = yes-no margins f32
                                                // (the seat's RAM/SSD doc cache skips repeat docs).
                                                let rerank_ms: u64 = raw
                                                    .split('&')
                                                    .find_map(|p| p.strip_prefix("rerank_ms="))
                                                    .and_then(|v| v.parse::<u64>().ok())
                                                    .unwrap_or(4000);
                                                let margins = crate::kalm_wire::seat_margins(
                                                    q_in,
                                                    &kalm_ids,
                                                    &texts,
                                                    Some(rerank_ms),
                                                );
                                                match margins {
                                                    Ok(m) if m.len() == kalm_ids.len() => {
                                                        // z over the K margins (std 0 -> 1)
                                                        let mf: Vec<f64> =
                                                            m.iter().map(|x| *x as f64).collect();
                                                        let mean = mf.iter().sum::<f64>()
                                                            / mf.len() as f64;
                                                        let var = mf
                                                            .iter()
                                                            .map(|x| (x - mean) * (x - mean))
                                                            .sum::<f64>()
                                                            / mf.len() as f64;
                                                        let std = var.sqrt().max(1.0);
                                                        // fusion: z + alpha * 5/(5+i+1); stable sort desc
                                                        let mut fused: Vec<(u64, f64, usize)> =
                                                            kalm_ids
                                                                .iter()
                                                                .enumerate()
                                                                .map(|(i, id)| {
                                                                    let z =
                                                                        (m[i] as f64 - mean) / std;
                                                                    let prior = 5.0
                                                                        / (5.0 + i as f64 + 1.0);
                                                                    (*id, z + alpha * prior, i)
                                                                })
                                                                .collect();
                                                        fused.sort_by(|a, b| {
                                                            b.1.partial_cmp(&a.1)
                                                                .unwrap_or(
                                                                    std::cmp::Ordering::Equal,
                                                                )
                                                                .then(a.2.cmp(&b.2))
                                                        });
                                                        let pos: std::collections::HashMap<
                                                            u64,
                                                            usize,
                                                        > = fused
                                                            .iter()
                                                            .enumerate()
                                                            .map(|(i, (id, _, _))| (*id, i))
                                                            .collect();
                                                        let mut head: Vec<(usize, (u64, f64))> =
                                                            Vec::new();
                                                        let mut tail: Vec<(u64, f64)> = Vec::new();
                                                        for e in l.into_iter() {
                                                            match pos.get(&e.0) {
                                                                Some(&i) => head.push((i, e)),
                                                                None => tail.push(e),
                                                            }
                                                        }
                                                        head.sort_by_key(|(i, _)| *i);
                                                        let mut outv: Vec<(u64, f64)> = head
                                                            .into_iter()
                                                            .map(|(_, e)| e)
                                                            .collect();
                                                        outv.extend(tail);
                                                        l = outv;
                                                        detail["kalm_recall"] = serde_json::json!({
                                                            "outcome": "model", "topk": kalm_ids.len()
                                                        });
                                                    }
                                                    Ok(_) => {
                                                        detail["kalm_recall"] = serde_json::json!({"outcome": "margin_len_mismatch", "fail_open": true});
                                                    }
                                                    Err(e) => {
                                                        let outcome = if e
                                                            .to_string()
                                                            .to_lowercase()
                                                            .contains("deadline")
                                                        {
                                                            "deadline".to_string()
                                                        } else {
                                                            format!("fail_open: {e}")
                                                        };
                                                        detail["kalm_recall"] = serde_json::json!({"outcome": outcome, "fail_open": true});
                                                    }
                                                }
                                            } else {
                                                detail["kalm_recall"] = serde_json::json!({"outcome": "shortlist_ids_missing_from_pool", "fail_open": true});
                                            }
                                        } else if kalm_recall_armed {
                                            detail["kalm_recall"] =
                                                serde_json::json!({"outcome": "no_rerank_param"});
                                        }
                                    }

                                    // S2-dense SECOND STAGE. SUBSTRATE_DENSE_RERANK=1 exact re-score of
                                    // the shortlist (document shape vs the already-encoded query
                                    // vector) + SUBSTRATE_DENSE_MAXSIM=1 sentence/turn max-sim +
                                    // SUBSTRATE_DENSE_PPR=1 stored-edge propagation; alpha =
                                    // SUBSTRATE_DENSE_ALPHA (default 2). All flags off = pass-
                                    // through. PARITY FIX: the S2 order INCLUDES injected
                                    // neighbours (python out covers set(pool)|set(inj)); emit the
                                    // list IN order_ids sequence, appending scores from l where
                                    // present (neighbours get their final score slot with score 0 —
                                    // order is what the cut uses). PARITY: scores iterate pool ∪
                                    // neighbours; an injected id that is ALSO in the pool is scored
                                    // twice → dedupe order_ids (first occurrence).
                                    let mut seen_sl: std::collections::HashSet<u64> =
                                        std::collections::HashSet::new();
                                    let order_ids: Vec<u64> = {
                                        let mut v = Vec::with_capacity(order_ids.len());
                                        for id in order_ids {
                                            if seen_sl.insert(id) {
                                                v.push(id);
                                            }
                                        }
                                        v
                                    };
                                    let _score_pos: std::collections::HashMap<u64, usize> =
                                        order_ids
                                            .iter()
                                            .enumerate()
                                            .map(|(i, id)| (*id, i))
                                            .collect();
                                    let score_of: std::collections::HashMap<u64, f64> =
                                        l.iter().map(|(id, sc)| (*id, *sc)).collect();
                                    let mut outv: Vec<(u64, f64)> =
                                        Vec::with_capacity(order_ids.len() + l.len());
                                    for id in &order_ids {
                                        let sc = score_of.get(id).copied().unwrap_or(0.0);
                                        outv.push((*id, sc));
                                    }
                                    // ids NOT scored by S2 (tail beyond pool)
                                    // keep fused order after the scored list.
                                    let in_s2: std::collections::HashSet<u64> =
                                        order_ids.iter().copied().collect();
                                    for e in l.into_iter() {
                                        if !in_s2.contains(&e.0) {
                                            outv.push(e);
                                        }
                                    }
                                    l = outv;
                                    // S2-dense second stage runs LAST: it re-orders the parity-fixed
                                    // S2 list so the cross-encoder order survives.
                                    let dense_rerank = std::env::var("SUBSTRATE_DENSE_RERANK")
                                        .as_deref()
                                        == Ok("1");
                                    let dense_maxsim = std::env::var("SUBSTRATE_DENSE_MAXSIM")
                                        .as_deref()
                                        == Ok("1");
                                    let dense_ppr =
                                        std::env::var("SUBSTRATE_DENSE_PPR").as_deref() == Ok("1");
                                    if (dense_rerank || dense_maxsim || dense_ppr) && !sl.is_empty()
                                    {
                                        let cmap: std::collections::HashMap<u64, (String, String)> =
                                            pool.iter()
                                                .map(|c| {
                                                    let title = c
                                                        .content
                                                        .lines()
                                                        .find_map(|l| l.strip_prefix("Title:"))
                                                        .unwrap_or("")
                                                        .trim()
                                                        .to_string();
                                                    (c.id, (title, c.content.clone()))
                                                })
                                                .collect();
                                        // Process-wide dense unit/doc vector cache:
                                        // doc content is store-invariant, so the
                                        // encodes happen ONCE per id (first armed
                                        // query); later queries are pure cosine —
                                        // p95 stays ~0 over the encoder.
                                        static DENSE_VEC_CACHE: std::sync::OnceLock<
                                            std::sync::Mutex<
                                                std::collections::HashMap<
                                                    u64,
                                                    (Option<Vec<f32>>, Vec<Vec<f32>>),
                                                >,
                                            >,
                                        > = std::sync::OnceLock::new();
                                        let cache = DENSE_VEC_CACHE.get_or_init(|| {
                                            std::sync::Mutex::new(std::collections::HashMap::new())
                                        });
                                        let max_units: usize =
                                            std::env::var("SUBSTRATE_DENSE_MAX_UNITS")
                                                .ok()
                                                .and_then(|v| v.parse().ok())
                                                .unwrap_or(12);
                                        let mut miss: Vec<(u64, Option<Vec<String>>)> = Vec::new();
                                        {
                                            let cg =
                                                cache.lock().unwrap_or_else(|e| e.into_inner());
                                            for id in sl.iter() {
                                                if let Some((_, units)) = cg.get(id) {
                                                    let _ = units;
                                                    continue;
                                                }
                                                if let Some((_t, c)) = cmap.get(id) {
                                                    let units = if dense_maxsim {
                                                        crate::lanes_dense::split_units(
                                                            c, max_units,
                                                        )
                                                    } else {
                                                        Vec::new()
                                                    };
                                                    miss.push((
                                                        *id,
                                                        if dense_maxsim {
                                                            Some(units)
                                                        } else {
                                                            None
                                                        },
                                                    ));
                                                }
                                            }
                                        }
                                        if !miss.is_empty() {
                                            if let Ok(mut guard) = cache.lock() {
                                                // one batch through the resident encoder
                                                let enc_cell = RESIDENT_ENCODER
                                                    .get_or_init(|| std::sync::Mutex::new(None));
                                                if let Ok(mut g2) = enc_cell.lock() {
                                                    if let Some((_, enc)) = g2.as_mut() {
                                                        let mut texts: Vec<String> = Vec::new();
                                                        let mut span: Vec<(u64, usize, usize)> =
                                                            Vec::new();
                                                        for (id, units) in &miss {
                                                            let a = texts.len();
                                                            if dense_rerank {
                                                                if let Some((t, c)) = cmap.get(id) {
                                                                    texts.push(crate::encode::EncoderEra::doc_text(t, &ns, c));
                                                                }
                                                            }
                                                            let _d = texts.len() - a;
                                                            if let Some(us) = units {
                                                                for u in us {
                                                                    texts.push(crate::encode::EncoderEra::doc_text("", &ns, u));
                                                                }
                                                            }
                                                            let b = texts.len();
                                                            span.push((*id, a, b));
                                                        }
                                                        let srefs: Vec<&str> = texts
                                                            .iter()
                                                            .map(|s| s.as_str())
                                                            .collect();
                                                        if !srefs.is_empty() {
                                                            if let Ok(reps) = enc.encode(&srefs) {
                                                                let vecs: Vec<Vec<f32>> = reps
                                                                    .into_iter()
                                                                    .map(|r| r.to_f32())
                                                                    .collect();
                                                                for (id, a, b) in span {
                                                                    let docv =
                                                                        if dense_rerank && b > a {
                                                                            Some(vecs[a].clone())
                                                                        } else {
                                                                            None
                                                                        };
                                                                    let uvs: Vec<Vec<f32>> = if b
                                                                        > a + (if dense_rerank {
                                                                            1
                                                                        } else {
                                                                            0
                                                                        }) {
                                                                        vecs[a + if dense_rerank {
                                                                            1
                                                                        } else {
                                                                            0
                                                                        }
                                                                            ..b]
                                                                            .to_vec()
                                                                    } else {
                                                                        Vec::new()
                                                                    };
                                                                    guard.insert(id, (docv, uvs));
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        // score from cache (pure cosine, no encoder)
                                        let cg = cache.lock().unwrap_or_else(|e| e.into_inner());
                                        let doc_cos: Vec<Option<f64>> = sl
                                            .iter()
                                            .map(|id| {
                                                cg.get(id)
                                                    .and_then(|(d, _)| d.as_ref())
                                                    .map(|v| crate::lanes_dense::cosine(&qvec, v))
                                            })
                                            .collect();
                                        let unit_cos: Vec<Option<f64>> = sl
                                            .iter()
                                            .map(|id| {
                                                cg.get(id).and_then(|(_, us)| {
                                                    us.iter()
                                                        .map(|v| {
                                                            crate::lanes_dense::cosine(&qvec, v)
                                                        })
                                                        .fold(None::<f64>, |acc, c| {
                                                            Some(acc.map_or(c, |m| m.max(c)))
                                                        })
                                                })
                                            })
                                            .collect();
                                        let alpha = std::env::var("SUBSTRATE_DENSE_ALPHA")
                                            .ok()
                                            .and_then(|v| v.parse::<f64>().ok())
                                            .filter(|x| x.is_finite())
                                            .unwrap_or(2.0);
                                        let topn = std::env::var("SUBSTRATE_DENSE_TOPN")
                                            .ok()
                                            .and_then(|v| v.parse().ok())
                                            .unwrap_or(sl.len());
                                        let edges = ix.stored_dense_edges();
                                        let new_order = crate::lanes_dense::fuse_dense(
                                            &sl,
                                            &doc_cos,
                                            &unit_cos,
                                            if dense_ppr { edges } else { None },
                                            alpha,
                                            topn,
                                            dense_maxsim,
                                            dense_ppr,
                                        );
                                        let pos: std::collections::HashMap<u64, usize> = new_order
                                            .iter()
                                            .enumerate()
                                            .map(|(i, id)| (*id, i))
                                            .collect();
                                        let mut head: Vec<(usize, (u64, f64))> = Vec::new();
                                        let mut tail: Vec<(u64, f64)> = Vec::new();
                                        for e in l.into_iter() {
                                            match pos.get(&e.0) {
                                                Some(&i) => head.push((i, e)),
                                                None => tail.push(e),
                                            }
                                        }
                                        head.sort_by_key(|(i, _)| *i);
                                        let mut outv: Vec<(u64, f64)> =
                                            head.into_iter().map(|(_, e)| e).collect();
                                        outv.extend(tail);
                                        l = outv;
                                    }
                                }
                                // F6 window filter (KaLM lab follow-up): deterministic FIRST-STAGE
                                // temporal window, flag-gated default-off
                                // (SUBSTRATE_WINDOW_FILTER=1). No cue -> pass-through; cue -> soft
                                // reorder (in-window first, nothing dropped) so the downstream
                                // rerank stage sees a window-respecting order.
                                if std::env::var("SUBSTRATE_WINDOW_FILTER")
                                    .map(|v| v.trim() == "1")
                                    .unwrap_or(false)
                                {
                                    let wf_asof = asof_p
                                        .as_deref()
                                        .and_then(crate::lanes_temporal::parse_asof_day)
                                        .unwrap_or_else(|| {
                                            std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| (d.as_secs() / 86400) as i64)
                                                .unwrap_or(0)
                                        });
                                    let ret = ix.return_map();
                                    let wday_of = |id: u64| -> Option<i64> {
                                        let master = ret.get(&id).copied().unwrap_or(id);
                                        ix.node_event_day(master)
                                    };
                                    let wo = crate::lanes_window::window_filter(
                                        l, q_in, wf_asof, &wday_of,
                                    );
                                    if wo.target.is_some() {
                                        detail["window_filter"] = serde_json::json!({
                                            "in": wo.in_window,
                                            "out": wo.out_window,
                                            "target": wo.target.unwrap().0,
                                            "tol": wo.target.unwrap().1,
                                        });
                                    }
                                    // unconditional: no-cue pass-through
                                    // returns the input list unchanged
                                    l = wo.list;
                                }
                                // F3+F2 (exfn build-order slice, flag-gated DEFAULT-OFF): alias
                                // normalised entity scan + 1-hop session expansion. vote-never-
                                // displace: fused head stays.
                                let f2_on = std::env::var("SUBSTRATE_F2_LANES")
                                    .map(|v| v.trim() == "1")
                                    .unwrap_or(false);
                                if f2_on {
                                    let alias_spec = std::env::var("SUBSTRATE_F3_ALIASES_MAP")
                                        .unwrap_or_default();
                                    let f3_on = std::env::var("SUBSTRATE_F3_ALIASES")
                                        .map(|v| v.trim() == "1")
                                        .unwrap_or(false);
                                    let aliases = if f3_on {
                                        crate::lanes_f2f3::f3_parse_aliases(&alias_spec)
                                    } else {
                                        std::collections::HashMap::new()
                                    };
                                    let qnorm =
                                        crate::lanes_f2f3::f3_normalise_query(q_in, &aliases);
                                    let entities = crate::lanes_f2f3::f2_query_entities(&qnorm);
                                    if !entities.is_empty() {
                                        let s2g = store.lock().unwrap();
                                        let pool_ids: Vec<u64> =
                                            l.iter().take(kk.max(60)).map(|(id, _)| *id).collect();
                                        let matches = crate::lanes_f2f3::f2_entity_matches(
                                            &pool_ids,
                                            &|id| {
                                                s2g.get_node(id).ok().flatten().map(|n| n.content)
                                            },
                                            &entities,
                                        );
                                        drop(s2g);
                                        if !matches.is_empty() {
                                            // expansions: session neighbours of the
                                            // best entity match (t+1/t-1, same session
                                            // only via the build-time session map).
                                            let mut expansions: Vec<(u64, f64)> = Vec::new();
                                            let mut seen_e: std::collections::HashSet<u64> =
                                                l.iter().map(|(id, _)| *id).collect();
                                            let (top_id, _top_hits) = &matches[0];
                                            for d in [1i64, -1] {
                                                if let Some(nid) =
                                                    ix.s2_session_neighbour(*top_id, d)
                                                {
                                                    if seen_e.insert(nid) {
                                                        if let Ok(Some(n)) =
                                                            store.lock().unwrap().get_node(nid)
                                                        {
                                                            let mentions = entities.iter().filter(|e| crate::lanes_f2f3::f2_content_mentions(&n.content, e)).count();
                                                            if mentions > 0 {
                                                                expansions.push((nid, 0.0));
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            l = crate::lanes_f2f3::f2_merge_expansions(
                                                l,
                                                &expansions,
                                                kk,
                                            );
                                            detail["f2_entities"] =
                                                serde_json::json!(matches.len());
                                            detail["f2_expansions"] =
                                                serde_json::json!(expansions.len());
                                        }
                                    }
                                }
                                #[cfg(feature = "kalm")]
                                let l = crate::kalm_wire::recall_apply_typed(
                                    l,
                                    q_in,
                                    raw,
                                    &|ids| kalm_recall_docs_q(ids, ix, store, Some(q_in)),
                                    &|id| kalm_record_kind(id, store),
                                    &mut detail,
                                );
                                return (Some(l), "hybrid_scoped".into(), detail);
                            }
                            // KBUG fix: fusion budgets were derived as max(10*k, 64) inside
                            // hybrid_query_parents, so the RRF fused different lane pools per k —
                            // same query, different top-10. Fixed k-independent budgets make
                            // top-10(k) a stable prefix of top-100. Default 1000 = the k=100
                            // behavior measured to recover 5 golds.
                            let fuse_budget = std::env::var("SUBSTRATE_FUSE_BUDGET")
                                .ok()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1000);
                            // AUTO-EXCLUDE: fuse the full budget, drop excluded ns, then cut to kk.
                            let kk_fetch = if !exclude_ns.is_empty() {
                                fuse_budget.max(kk)
                            } else if fresh_take > 0 {
                                fresh_take.max(kk)
                            } else {
                                kk
                            };
                            let l = ix.hybrid_query_parents_budgeted(
                                q_in,
                                &qvec,
                                kk_fetch,
                                crate::wire::served_weights(),
                                rrf_k_live,
                                fuse_budget,
                                fuse_budget,
                            );
                            // F1/F2: per-lane reserved slots + entity votes behind SUBSTRATE_LANES
                            // (flag-off default = exactly the fused list above).
                            let lanes_on = std::env::var("SUBSTRATE_LANES")
                                .map(|v| v.trim() == "1")
                                .unwrap_or(false);
                            let l = if lanes_on {
                                let entity_ids: Vec<u64> = Vec::new(); // F2 query-entity point reads wire in S2 step
                                crate::lanes_reserved::retrieve_lanes(
                                    ix,
                                    q_in,
                                    &qvec,
                                    kk_fetch,
                                    crate::wire::served_weights(),
                                    60.0,
                                    fuse_budget,
                                    fuse_budget,
                                    true,
                                    true,
                                    &entity_ids,
                                )
                            } else {
                                l
                            };
                            let l = if exclude_ns.is_empty() {
                                l
                            } else {
                                let mut l = ix.drop_ns_prefixes(l, &exclude_ns);
                                l.truncate(if fresh_take > 0 {
                                    fresh_take.max(kk)
                                } else {
                                    kk
                                });
                                l
                            };
                            let l = if twin_on {
                                crate::twin::collapse_list(l, ix.twin_heads(), pool_k)
                            } else {
                                l
                            };
                            let l = rm3_apply(l, fuse_budget); // RM3: global / exclude_ns apply the lanes (additive only)
                            #[cfg(feature = "kalm")]
                            let mut detail = detail;
                            #[cfg(feature = "kalm")]
                            let l = crate::kalm_wire::recall_apply_typed(
                                l,
                                q_in,
                                raw,
                                &|ids| kalm_recall_docs_q(ids, ix, store, Some(q_in)),
                                &|id| kalm_record_kind(id, store),
                                &mut detail,
                            );
                            (Some(l), "hybrid".into(), detail)
                        };
                    // DUALQ: run q; if ?q2= differs, run it too and RRF-fuse.
                    let hybrid = hybrid_for(&text);
                    let (fused, lane, detail) = if !text2.is_empty() && text2 != text {
                        let h2 = hybrid_for(&text2);
                        match (hybrid, h2) {
                            ((Some(a), la, mut da), (Some(b), lb, _db)) => {
                                // RRF k=60, tie-break by node id (deterministic)
                                use std::collections::HashMap;
                                let mut score: HashMap<u64, f64> = HashMap::new();
                                for (rank, (nid, _)) in a.iter().enumerate() {
                                    *score.entry(*nid).or_insert(0.0) +=
                                        1.0 / (60 + rank + 1) as f64;
                                }
                                for (rank, (nid, _)) in b.iter().enumerate() {
                                    *score.entry(*nid).or_insert(0.0) +=
                                        1.0 / (60 + rank + 1) as f64;
                                }
                                let mut fused: Vec<(u64, f64)> =
                                    score.into_iter().collect::<Vec<_>>();
                                fused.sort_by(|x, y| {
                                    y.1.partial_cmp(&x.1)
                                        .unwrap_or(std::cmp::Ordering::Equal)
                                        .then(x.0.cmp(&y.0))
                                });
                                // POOLFIX: DUALQ fusion truncates at the armed
                                // pool budget, not k — same contract as the
                                // hybrid_for closure. Unarmed: == k, byte-identical.
                                let twin_on_q =
                                    crate::twin::collapse_enabled() && !ix.twin_heads().is_empty();
                                let kk_q = if twin_on_q { (k * 3).min(1536) } else { k };
                                let pool_k_q = if rerank_armed() {
                                    kk_q.max(
                                        std::env::var("SUBSTRATE_RERANK_POOL")
                                            .ok()
                                            .and_then(|s| s.parse::<usize>().ok())
                                            .unwrap_or(40),
                                    )
                                } else {
                                    k
                                };
                                fused.truncate(pool_k_q);
                                da["dualq"] = serde_json::json!({"lanes": [la, lb]});
                                (fused, "hybrid_dualq".into(), da)
                            }
                            ((Some(a), la, da), (None, _, _)) => (a, la, da),
                            ((None, _, _), (Some(b), lb, db)) => (b, lb, db),
                            ((None, _, _), (None, _, _)) => (
                                Vec::new(),
                                "dualq_both_failed".into(),
                                serde_json::json!({}),
                            ),
                        }
                    } else {
                        match hybrid {
                            (Some(a), la, da) => (a, la, da),
                            (None, _, d) => (Vec::new(), "hybrid_failed".into(), d),
                        }
                    };
                    let fused = if rm3_dualq {
                        let scope =
                            crate::rm3_ctx::Scope::from_request(&ns, &ns_multi, &exclude_ns);
                        let budget = if !ns.is_empty() || !ns_multi.is_empty() {
                            200
                        } else {
                            std::env::var("SUBSTRATE_FUSE_BUDGET")
                                .ok()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1000)
                        };
                        let mut pool = fused;
                        for (query, vector) in rm3_dualq_inputs.into_inner() {
                            pool = ix.rm3_expand(
                                &query,
                                &vector,
                                pool,
                                crate::wire::served_weights(),
                                budget,
                                &scope,
                                &rm3_diag,
                                context_run.as_ref().map(|r| r.remaining()),
                                &|| {
                                    context_run
                                        .as_ref()
                                        .map(|r| r.is_cancelled())
                                        .unwrap_or(false)
                                },
                            );
                        }
                        pool
                    } else {
                        fused
                    };
                    match (fused.is_empty(), lane.as_str()) {
                        (false, _) => Ok((fused, lane, detail)),
                        (true, reason) => {
                            // TWINDEDUP sub-flag (default off): same fold as the
                            // hybrid branch; off == take(k), byte-identical.
                            let twin_on =
                                crate::twin::collapse_enabled() && !ix.twin_heads().is_empty();
                            let kk = if twin_on { (k * 3).min(1536) } else { k };
                            // POOLFIX: the lexical fallback never had the REACH2
                            // pool widen — fetch and collapse at the armed pool
                            // budget. Unarmed: pool_k == kk == k, byte-identical.
                            let kk = if rerank_armed() {
                                kk.max(
                                    std::env::var("SUBSTRATE_RERANK_POOL")
                                        .ok()
                                        .and_then(|s| s.parse::<usize>().ok())
                                        .unwrap_or(40),
                                )
                            } else {
                                kk
                            };
                            let pool_k_fb = if rerank_armed() { kk } else { k };
                            context_checkpoint!(5);
                            let r = if ns.is_empty() {
                                let all = ix.rank(&text, crate::wire::served_weights());
                                let all = if exclude_ns.is_empty() {
                                    all
                                } else {
                                    ix.drop_ns_prefixes(all, &exclude_ns)
                                };
                                all.into_iter().take(kk).collect::<Vec<_>>()
                            } else if !ns_multi.is_empty() {
                                crate::fresh::merge_scoped(
                                    ns_multi
                                        .iter()
                                        .map(|n1| {
                                            ix.rank_scoped(&text, crate::wire::served_weights(), n1)
                                                .into_iter()
                                                .take(kk)
                                                .collect::<Vec<_>>()
                                        })
                                        .collect(),
                                    kk,
                                )
                            } else {
                                ix.rank_scoped(&text, crate::wire::served_weights(), &ns)
                                    .into_iter()
                                    .take(kk)
                                    .collect::<Vec<_>>()
                            };
                            let r = if twin_on {
                                crate::twin::collapse_list(r, ix.twin_heads(), pool_k_fb)
                            } else {
                                r
                            };
                            Ok((r, format!("lexical_fallback:{reason}"), detail))
                        }
                    }
                }
                None => Err("index unavailable".into()),
            };
            let turn_graph = if crate::turn_context::candidates_enabled()
                || crate::turn_context::scoring_enabled()
                || crate::turn_context::companions_enabled()
            {
                rl.as_ref().map(|(_, ix)| ix.turn_graph())
            } else {
                None
            };
            let served_stamp = rl.as_ref().map(|(stamp, _)| *stamp);
            let specs_candidates: Vec<u64> = if bare == "/context" {
                crate::context::specs_companion_query(&text)
                    .map(|extra| {
                        rl.as_ref()
                            .map(|(_, ix)| {
                                ix.rank(&extra, served_weights())
                                    .into_iter()
                                    .take(8)
                                    .map(|(id, _)| id)
                                    .collect()
                            })
                            .unwrap_or_default()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let report_subject = if bare == "/context" {
                crate::context::report_count_subject(&text)
            } else {
                None
            };
            let report_candidates: Vec<u64> = report_subject
                .as_ref()
                .map(|subject| {
                    rl.as_ref()
                        .map(|(_, ix)| {
                            ix.rank(&format!("{subject} report"), served_weights())
                                .into_iter()
                                .take(32)
                                .map(|(id, _)| id)
                                .collect()
                        })
                        .unwrap_or_default()
                })
                .unwrap_or_default();
            drop(rl);
            let retrieval_ms = retrieval_started.elapsed().as_secs_f64() * 1000.0;
            let rerank_started = std::time::Instant::now();
            match hits {
                Ok((h, lane, detail)) => {
                    // F6 v2: project scope filters by RECORD MEMBERSHIP over the whole-store ranked
                    // list, not namespace-prefix pools (pool approach returned zero hits — the lane
                    // never ranked the bound project's rows). A hit is kept when its parent record
                    // has organization.project_id == alias(project), or is personal/unfiled
                    // (organization None and not under another project's namespace). Over-fetch
                    // already happened via k_pool (k*4 cap 200) set before lane selection.
                    let h = if let Some(scope_key) = project_scope_active.as_ref() {
                        let allowed = project_scope_allowed_ids(store, scope_key);
                        let filtered: Vec<(u64, f64)> = h
                            .into_iter()
                            .filter(|(id, _)| allowed.contains(id))
                            .collect();
                        // restore the caller's k AND cap the list: with the
                        // reranker OFF (deploy posture) no downstream stage
                        // truncates to k, so the response would return the whole
                        // over-fetched pool. Cap here so k is exact.
                        k = k_scope_original;
                        let mut capped = filtered;
                        capped.truncate(k_scope_original);
                        capped
                    } else {
                        h
                    };
                    // r24 recency (since / prior / fresh slots) on the widened fused list; inert unless SUBSTRATE_RECENCY=1 and asked for.
                    let (h, fresh_report) = if fresh_cfg.active() {
                        crate::fresh::adjust_with_additions(
                            store,
                            h,
                            fresh_pool,
                            now_unix,
                            &fresh_cfg,
                            &rm3_diag.admitted_ids(),
                        )
                    } else {
                        (h, serde_json::Value::Null)
                    };
                    let h = if navigation_hits.is_empty() {
                        h
                    } else {
                        let mut merged = navigation_hits.clone();
                        let mut seen: std::collections::HashSet<u64> =
                            merged.iter().map(|(id, _)| *id).collect();
                        for hit in h {
                            if seen.insert(hit.0) {
                                merged.push(hit);
                            }
                        }
                        merged
                    };
                    // W6-P1: drop every hit the requester may not read BEFORE
                    // hydration, scoring and abstention, so neither evidence,
                    // omission counts nor ids reveal it. Flag off: untouched.
                    let h = if crate::acl::enabled() {
                        let g = store.lock().unwrap();
                        crate::acl::retain_hits(&g, h)
                    } else {
                        h
                    };
                    // Source-bound conversation arm runs after freshness has made its final
                    // pool cut. Its bounded additions cannot be silently truncated there.
                    let mut turn_prepared = turn_graph.as_ref().and_then(|graph| {
                        let Ok(s) = store.try_lock() else {
                            return None;
                        };
                        let began = std::time::Instant::now();
                        let max_time = context_run
                            .as_ref()
                            .map(|r| r.remaining() / 4)
                            .unwrap_or(std::time::Duration::from_millis(120))
                            .min(std::time::Duration::from_millis(120));
                        Some(crate::turn_context::prepare_store_with_diagnostics(
                            graph,
                            &s,
                            &h,
                            &qdf,
                            n_units_q,
                            now_unix,
                            crate::turn_context::candidates_enabled(),
                            crate::turn_context::scoring_enabled(),
                            debug_pool,
                            |candidate| {
                                let candidate_ns = candidate.namespace.as_str();
                                let admits = |prefix: &str| {
                                    prefix.is_empty()
                                        || candidate_ns == prefix
                                        || candidate_ns.starts_with(&format!("{prefix}/"))
                                };
                                (if ns_multi.is_empty() {
                                    admits(&ns)
                                } else {
                                    ns_multi.iter().any(|p| admits(p))
                                }) && !exclude_ns.iter().any(|p| candidate_ns.starts_with(p))
                                    && fresh_cfg
                                        .since
                                        .is_none_or(|since| candidate.created_at >= since)
                            },
                            || {
                                began.elapsed() >= max_time
                                    || conn_guard::request_gone()
                                    || context_run.as_ref().is_some_and(|r| r.is_cancelled())
                            },
                        ))
                    });
                    let mut h = turn_prepared.as_ref().map(|p| p.hits.clone()).unwrap_or(h);
                    if let Some(p) = turn_prepared.as_mut() {
                        p.report.candidate_additions_applied =
                            !p.report.admitted_ids.is_empty() && rerank_armed();
                        if !rerank_armed() {
                            p.discard_unapplied(&mut h, "no_reranker", "not_applied_no_reranker");
                            h.truncate(k);
                        }
                    }
                    // Resolve corrections and eligibility BEFORE model scoring. Otherwise
                    // KALM ranks obsolete text and we substitute a different body afterward.
                    // Keep the final hydration below as a second check against concurrent writes.
                    context_checkpoint!(6);
                    let candidate_hydration_started = std::time::Instant::now();
                    let prov_scope =
                        crate::provenance::ProvenanceScope::from_request(&provenance_param, &ns);
                    let mut candidate_hydrated = if bare == "/context" {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let guard = store.lock().unwrap();
                        context_checkpoint!(6);
                        let mut hydrated =
                            crate::context::hydrate(&guard, &h, &ns_fence, now as i64);
                        crate::provenance::demote_nonfactual(&mut hydrated.nodes, prov_scope);
                        Some(hydrated)
                    } else {
                        None
                    };
                    let mut candidate_resolution = candidate_hydrated.as_ref().map(|x| x.report());
                    let mut detail = detail;
                    if let Some(p) = &turn_prepared {
                        detail["turn_context"] =
                            serde_json::to_value(&p.report).unwrap_or_default();
                    }
                    let h = candidate_hydrated
                        .as_ref()
                        .map(|x| x.nodes.iter().map(|(n, s)| (n.id, *s)).collect::<Vec<_>>())
                        .unwrap_or(h);
                    let candidate_hydration_ms =
                        candidate_hydration_started.elapsed().as_secs_f64() * 1000.0;
                    // ENTITY ABSTENTION (SUBSTRATE_ABSTAIN_ENTITY=1): explicit no-match
                    // before any model work when a rare query entity appears in no candidate.
                    let mut abstain_ignored_terms: Option<Vec<String>> = None;
                    let explicit_locator_evidence = candidate_hydrated
                        .as_ref()
                        .map(|hy| {
                            hy.nodes.iter().any(|(n, _)| {
                                prov_scope.admits(n)
                                    && crate::recall_adjust::structured_locator_matches(&text, n)
                            })
                        })
                        .unwrap_or(false);
                    if bare == "/context"
                        && (crate::context::abstain_entity_enabled()
                            || crate::context::entity_anchor_enabled())
                        && !explicit_locator_evidence
                    {
                        let abstain_raw = candidate_hydrated.as_ref().and_then(|x| {
                            crate::context::abstain_missing_terms_supported(
                                &text,
                                &x.nodes,
                                |n| prov_scope.admits(n),
                                crate::provenance::name_support_enabled(),
                            )
                        });
                        // r24 (SUBSTRATE_ABSTAIN_SOFT=1): one unknown token among several known entity terms degrades to the known terms.
                        let (abstain_now, abstain_soft_ignored): (
                            Option<Vec<String>>,
                            Option<Vec<String>>,
                        ) = match abstain_raw {
                            Some(m) if crate::fresh::abstain_soft_enabled() => {
                                let (st, wk) = crate::context::extract_query_terms(&text);
                                if crate::fresh::soft_abstain_decision(
                                    m.len(),
                                    st.len() + wk.len(),
                                    crate::fresh::abstain_soft_frac(),
                                ) {
                                    (Some(m), None)
                                } else {
                                    (None, Some(m))
                                }
                            }
                            other => (other, None),
                        };
                        if let Some(ign) = abstain_soft_ignored {
                            abstain_ignored_terms = Some(ign);
                        }
                        if let Some(missing) = abstain_now {
                            let observed_at = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let stamp = store.lock().unwrap().change_stamp().ok();
                            let index_current = index_current_now(stamp, served_stamp);
                            let msg = format!("Live retrieval engine (observed Unix {observed_at}): native-v2; NO MATCH: no supporting match for query terms {:?} among the {} retrieved candidates admitted by the provenance policy; excluded candidates are not factual support; no evidence delivered. This is a retrieval no-match, not proof the fact never existed; index_current={}.\n", missing, candidate_hydrated.as_ref().map(|x|x.nodes.iter().filter(|(n,_)|prov_scope.admits(n)).count()).unwrap_or(0), index_current);
                            let mut abstain_response = serde_json::json!({
                                "context": msg, "ids": [], "source_refs": [], "truncated": false,
                                "abstained": true, "abstain_reason": "query_entity_not_found", "missing_terms": missing,
                                "nonfactual_candidates_ignored": candidate_hydrated.as_ref().map(|x| crate::provenance::ignored_count(&x.nodes, prov_scope)).unwrap_or(0),
                                "lane": lane, "lane_detail": detail,
                                "reranker": {"outcome":"skipped_entity_abstain","forwards":0,"encoder_cache_totals":serde_json::Value::Null},
                                "store_stamp": stamp, "served_index_stamp": served_stamp, "index_current": index_current,
                                "freshness": freshness_json(idx, stamp, served_stamp, rebuilding.load(std::sync::atomic::Ordering::Acquire), &fresh_wait),
                                "resolution": candidate_resolution, "candidate_resolution": candidate_resolution,
                                "rebuilding": rebuilding.load(std::sync::atomic::Ordering::Acquire), "store": "native-v2",
                                "timing_ms": {"refresh":refresh_ms,"retrieval":retrieval_ms,"rerank":0.0,"candidate_hydration":candidate_hydration_ms,"hydration":0.0,"total":request_started.elapsed().as_secs_f64()*1000.0}
                            });
                            attach_experiment_c(
                                &mut abstain_response, debug_pool, "early_return", "pre_rerank_entity", Some("query_entity_not_found"),
                                turn_prepared.as_ref().map(|p| serde_json::json!({"status":p.report.outcome,"counts":p.report.stage_counts})).unwrap_or_else(|| serde_json::json!({"status":"not_prepared"})),
                                serde_json::json!({"status":"not_reached_before_abstention"}),
                            );
                            return with_v3_abstain(
                                abstain_response,
                                render_v3,
                                &missing,
                                observed_at,
                                context_budget(raw, meta_plan.budget_default),
                            );
                        }
                    }
                    // MONOLITH2: kalm rerank in-process, armed per-request by
                    // AUGMEM_ENGINE_RERANK=1. Feature off -> this block does not exist. Fail-open
                    // on every error path: the fused order is the contract.
                    context_checkpoint!(7);
                    // W1-P3: if the deadline expires during rerank, the 504 carries the fused (unreranked)
                    // evidence labelled partial=true. Built lazily, only on that path; try_lock keeps it bounded.
                    if bare == "/context" {
                        if let Some(ref run) = context_run {
                            let (pstore, ph, pns, ptext) =
                                (Arc::clone(store), h.clone(), ns_fence.clone(), text.clone());
                            let pbudget = raw
                                .split('&')
                                .find_map(|pair| pair.strip_prefix("budget_bytes="))
                                .and_then(|v| v.parse::<usize>().ok())
                                .unwrap_or(meta_plan.budget_default)
                                .clamp(512, 32768);
                            // r23 D (opt-in): reuse the already-hydrated, ACL-filtered, supersession-resolved candidate nodes; no post-deadline store lock.
                            let prehydrated: Option<Vec<(crate::node::Node, f64)>> =
                                if context_deadline::partial_prehydrated_enabled() {
                                    candidate_hydrated.as_ref().map(|x| x.nodes.clone())
                                } else {
                                    None
                                };
                            run.set_partial(Box::new(move || {
                                let observed_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
                                let hy_nodes = if let Some(nodes) = prehydrated { nodes } else {
                                let mut guard = None;
                                for _ in 0..40 { if let Ok(g) = pstore.try_lock() { guard = Some(g); break; } std::thread::sleep(std::time::Duration::from_millis(3)); }
                                let Some(s) = guard else { return Some(serde_json::json!({"partial_unavailable": "store_busy"})); };
                                crate::context::hydrate(&s, &ph, &pns, observed_at).nodes };
                                let note = format!("Live retrieval engine (observed Unix {observed_at}): native-v2; PARTIAL: request deadline expired during rerank; evidence is the fused retrieval order, not reranked.\n");
                                let mut c = crate::context::render(&hy_nodes, pbudget.saturating_sub(note.len()), &ptext);
                                c.text = note + &c.text;
                                Some(serde_json::json!({"context": c.text, "ids": c.ids, "truncated": c.truncated, "rerank_outcome": "deadline_partial"}))
                            }));
                        }
                    }
                    let mut rerank_status =
                        serde_json::json!({"outcome":"disabled_or_empty", "forwards":0});
                    #[allow(unused_mut)]
                    let mut r23_degraded: Option<serde_json::Value> = None;
                    let mut pool_debug = serde_json::Value::Null;
                    let mut adjust_notes: Vec<String> = vec![];
                    let mut sig_cov: Option<f64> = None;
                    let mut sig_margin: Option<f32> = None;
                    let mut sig_weak = false;
                    let mut v3_margins: Vec<(u64, f32)> = vec![]; // W7-P1: rerank margins by id (v3.1 low-margin tail drop + receipts)
                    #[cfg(feature = "kalm")]
                    let (h, lane) = {
                        let mut h = h;
                        if rerank_armed() && !h.is_empty() {
                            #[cfg(test)]
                            if std::env::var("TURN_CONTEXT_TEST_CHILD").as_deref() == Ok("1") {
                                if let Some(mutate) =
                                    turn_context_wire_tests::TURN_CONTEXT_BEFORE_SCORER
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .take()
                                {
                                    mutate(store);
                                }
                            }
                            let stale = if let Some(p) = turn_prepared.as_ref() {
                                match store.try_lock() {
                                    Ok(s) if p.still_current(&s, now_unix) => None,
                                    Ok(_) => Some("source_changed_before_scoring"),
                                    Err(_) => Some("store_busy_before_scoring"),
                                }
                            } else {
                                None
                            };
                            if let Some(outcome) = stale {
                                if let Some(p) = turn_prepared.as_mut() {
                                    let disposition = if outcome == "store_busy_before_scoring" {
                                        "not_applied_store_busy"
                                    } else {
                                        "not_applied_source_changed"
                                    };
                                    p.discard_unapplied(&mut h, outcome, disposition);
                                }
                                // Re-resolve the surviving ranked IDs against the current
                                // store. Direct get_node fallback would score an old body,
                                // including an explicitly superseded one, or fail to omit a
                                // tombstoned row. Hydration is the eligibility boundary.
                                let observed_at = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0)
                                    as i64;
                                let current = {
                                    let guard = store.lock().unwrap();
                                    let mut hydrated =
                                        crate::context::hydrate(&guard, &h, &ns_fence, observed_at);
                                    crate::provenance::demote_nonfactual(
                                        &mut hydrated.nodes,
                                        prov_scope,
                                    );
                                    hydrated
                                };
                                h = current
                                    .nodes
                                    .iter()
                                    .map(|(n, score)| (n.id, *score))
                                    .collect();
                                candidate_resolution = Some(current.report());
                                // Both routes must score the validated snapshot. A second
                                // get_node read in /query could race another correction or
                                // deletion after the eligibility check above.
                                candidate_hydrated = Some(current);
                                detail["turn_context"] = turn_prepared
                                    .as_ref()
                                    .and_then(|p| serde_json::to_value(&p.report).ok())
                                    .unwrap_or_else(|| serde_json::json!({"outcome":outcome}));
                                turn_prepared = None;
                            }
                            let texts: Vec<String> = if let Some(ref hydrated) = candidate_hydrated
                            {
                                hydrated
                                    .nodes
                                    .iter()
                                    .map(|(n, _)| n.content.clone())
                                    .collect()
                            } else {
                                let s = store.lock().unwrap();
                                h.iter()
                                    .map(|(nid, _)| {
                                        s.get_node(*nid)
                                            .ok()
                                            .flatten()
                                            .map(|n| n.content)
                                            .unwrap_or_default()
                                    })
                                    .collect()
                            };
                            // Policy/priority always use the original passage. Model context
                            // follows ids after RM2 reordering and vendor origin-first ordering.
                            let context_by_id = turn_prepared.as_ref().map(|p| &p.texts);
                            let ids: Vec<u64> = h.iter().map(|(nid, _)| *nid).collect();
                            // r23: bounded finish reserve (default 0 = r22). The rerank (and tier-1 admission) may use only
                            // remaining - reserve, so a late reranker returns the fused fallback while the normal render still fits.
                            let finish_reserve = context_run
                                .as_ref()
                                .map(|run| run.finish_reserve())
                                .unwrap_or_default();
                            let model_wait = context_run
                                .as_ref()
                                .map(|run| run.remaining().saturating_sub(finish_reserve));
                            // W1-P4: tier-1 refmap decision (only when SUBSTRATE_RERANK_TIERS=1; flag off = this block never runs).
                            let tier1_refmap = bare == "/context"
                                && crate::kalm_wire::tiers_enabled()
                                && rv2_flags.refmap
                                && match candidate_hydrated.as_ref() {
                                    Some(hyd) => {
                                        let now_s = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(0)
                                            as i64;
                                        let map_nodes: Vec<(crate::node::Node, f64)> = if map_hits
                                            .is_empty()
                                        {
                                            vec![]
                                        } else {
                                            let g = store.lock().unwrap();
                                            crate::context::hydrate(&g, &map_hits, &ns_fence, now_s)
                                                .nodes
                                        };
                                        crate::recall_adjust::refmap_dominates(
                                            &text,
                                            &hyd.nodes,
                                            &map_nodes,
                                            &qdf,
                                            n_units_q,
                                            &rv2_params,
                                            k,
                                        )
                                    }
                                    None => false,
                                };
                            // RM2 flag 1b (SUBSTRATE_PARTIAL_SLICE=1 + PRIO, default OFF): for a request that carries a soft rerank deadline, interleave the pool
                            // order the scorer sees (a pure permutation of ids+texts; nothing added). Off / no soft deadline / no change: both pass through untouched.
                            let rm2_pre_rank: Vec<u64> = if crate::partial_slice::enabled() {
                                ids.clone()
                            } else {
                                Vec::new()
                            };
                            let (ids, texts, rm2_prio) = if crate::partial_slice::enabled() {
                                let rm2_soft = rerank_soft_ms.is_some()
                                    || context_run
                                        .as_ref()
                                        .and_then(|run| {
                                            crate::fresh::derived_soft_ms(
                                                run.remaining().as_millis() as u64,
                                                finish_reserve.as_millis() as u64,
                                            )
                                        })
                                        .is_some();
                                crate::partial_slice::apply_prio(
                                    &text,
                                    ids,
                                    texts,
                                    rm2_soft,
                                    crate::partial_slice::Knobs::from_env(),
                                )
                            } else {
                                (ids, texts, None)
                            };
                            let model_context_ids: Vec<u64> = context_by_id
                                .map(|m| {
                                    ids.iter()
                                        .filter(|id| m.contains_key(id))
                                        .copied()
                                        .collect()
                                })
                                .unwrap_or_default();
                            let model_texts: Option<Vec<String>> = context_by_id.map(|m| {
                                ids.iter()
                                    .zip(&texts)
                                    .map(|(id, original)| m.get(id).unwrap_or(original).clone())
                                    .collect()
                            });
                            let cancel_run = context_run.clone();
                            let cancel_tok: Option<crate::kalm_wire::CancelToken> =
                                cancel_run.map(|r| -> crate::kalm_wire::CancelToken {
                                    Arc::new(move || r.is_cancelled())
                                });
                            #[cfg(test)]
                            if std::env::var("TURN_CONTEXT_TEST_CHILD").as_deref() == Ok("1") {
                                turn_context_wire_tests::TURN_CONTEXT_TEST_INPUT
                                    .lock()
                                    .unwrap()
                                    .push((
                                        ids.clone(),
                                        model_texts.as_deref().unwrap_or(&texts).to_vec(),
                                    ));
                                turn_context_wire_tests::TURN_CONTEXT_POLICY_INPUT
                                    .lock()
                                    .unwrap()
                                    .push((ids.clone(), texts.clone()));
                            }
                            let rer = crate::kalm_wire::rerank_ids_pol_report_cancel_with_context(
                                &text,
                                &ids,
                                &texts,
                                &crate::kalm_wire::PolOv {
                                    tier1_refmap,
                                    budget_total_ms: context_run.as_ref().map(|run| {
                                        context_deadline::tier_effective_total_ms(
                                            run.started.elapsed(),
                                            run.remaining(),
                                            finish_reserve,
                                        )
                                    }),
                                    guard_t: pol_ov.as_deref().and_then(|p| {
                                        p.split(',').find_map(|f| {
                                            f.strip_prefix("g:").and_then(|v| v.parse::<f32>().ok())
                                        })
                                    }),
                                    verbatim: pol_ov.as_deref().and_then(|p| {
                                        p.split(',').find_map(|f| {
                                            f.strip_prefix("v:")
                                                .and_then(|v| v.parse::<bool>().ok())
                                        })
                                    }),
                                    origin_first: pol_ov.as_deref().and_then(|p| {
                                        p.split(',').find_map(|f| {
                                            f.strip_prefix("o:")
                                                .and_then(|v| v.parse::<bool>().ok())
                                        })
                                    }),
                                    soft_ms: rerank_soft_ms
                                        .map(|ms| {
                                            ms.saturating_sub(
                                                request_started.elapsed().as_millis() as u64
                                            )
                                        })
                                        .or_else(|| {
                                            context_run.as_ref().and_then(|run| {
                                                crate::fresh::derived_soft_ms(
                                                    run.remaining().as_millis() as u64,
                                                    finish_reserve.as_millis() as u64,
                                                )
                                            })
                                        }),
                                    shortlist_m: pol_ov.as_deref().and_then(|p| {
                                        p.split(',').find_map(|f| {
                                            f.strip_prefix("m:")
                                                .and_then(|v| v.parse::<usize>().ok())
                                        })
                                    }),
                                },
                                model_wait,
                                cancel_tok,
                                model_texts.as_deref(),
                            );
                            if let Some(p) = turn_prepared.as_mut() {
                                p.record_scoring_result(
                                    &rer.outcome,
                                    &model_context_ids,
                                    &rer.scored_ids,
                                    &rer.forwarded_ids,
                                );
                                detail["turn_context"] =
                                    serde_json::to_value(&p.report).unwrap_or_default();
                            }
                            // REACH2: rerank the POOL, return the REQUESTED k.
                            rerank_status = serde_json::json!({"outcome":rer.outcome,"forwards":rer.forwards,"encoder_cache_totals":if matches!(rer.outcome.as_str(),"model"|"model_cache"|"model_partial") {crate::kalm_wire::cache_status()}else{serde_json::Value::Null}});
                            if finish_reserve > std::time::Duration::ZERO
                                && rer.outcome == "deadline"
                            {
                                r23_degraded = Some(
                                    serde_json::json!({"reason":"rerank_deadline","fallback":"fused_order","candidates_retained":rer.ids.len(),"finish_reserve_ms":finish_reserve.as_millis() as u64}),
                                );
                            }
                            // W1-P4: tier visibility only when tiers are armed (flag off = identical JSON).
                            if crate::kalm_wire::tiers_enabled() {
                                rerank_status["rerank_tier"] =
                                    serde_json::json!(crate::kalm_wire::tier_of(&rer.outcome));
                            }
                            let tier1_note: Option<String> = if matches!(
                                rer.outcome.as_str(),
                                "tier1_margin" | "tier1_refmap"
                            ) {
                                Some("reason=rerank_tier1".into())
                            } else if rer.outcome.starts_with("tier1") {
                                Some(format!("reason=rerank_{}", rer.outcome))
                            } else {
                                None
                            };
                            if let Some(hyd) = candidate_hydrated.as_ref() {
                                if debug_pool {
                                    pool_debug = crate::recall_adjust::debug_pool(
                                        &hyd.nodes,
                                        &h,
                                        &rer.ids,
                                        &rer.margins,
                                        &qdf,
                                        n_units_q,
                                    );
                                }
                            }
                            let rer_margins = rer.margins.clone();
                            if render_v3 && rer.margins.len() == rer.ids.len() {
                                let mut seen_m = std::collections::HashSet::new();
                                v3_margins = rer
                                    .ids
                                    .iter()
                                    .copied()
                                    .zip(rer.margins.iter().copied())
                                    .filter(|(i, m)| m.is_finite() && seen_m.insert(*i))
                                    .collect();
                            }
                            // r24 (SUBSTRATE_V3_PARTIAL_KEEP=1): a partial rerank has floor margins for its unscored tail; never drop on them.
                            if crate::fresh::v3_partial_keep_enabled()
                                && rer.outcome == "model_partial"
                            {
                                v3_margins.clear();
                            }
                            let rm2_rr_ids: Vec<u64> = if crate::partial_slice::enabled() {
                                rer.ids.clone()
                            } else {
                                Vec::new()
                            };
                            let mut rer_full: Vec<u64> = rer.ids;
                            if bare == "/context" {
                                if let Some(hyd) = candidate_hydrated.as_ref() {
                                    let now_s = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0)
                                        as i64;
                                    let map_nodes: Vec<(crate::node::Node, f64)> =
                                        if map_hits.is_empty() {
                                            vec![]
                                        } else {
                                            let g = store.lock().unwrap();
                                            crate::context::hydrate(&g, &map_hits, &ns_fence, now_s)
                                                .nodes
                                        };
                                    let adj = crate::recall_adjust::run(
                                        &text,
                                        &hyd.nodes,
                                        &map_nodes,
                                        &rer_full,
                                        &rer_margins,
                                        &qdf,
                                        n_units_q,
                                        &rv2_flags,
                                        &rv2_params,
                                        k,
                                    );
                                    if let Some(sg) = adj.signals.as_ref() {
                                        sig_cov = Some(sg.coverage);
                                        sig_margin = sg.top_margin;
                                        sig_weak = sg.weak;
                                    }
                                    if let Some(ab) = adj.abstain {
                                        let observed_at = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(0);
                                        let stamp = store.lock().unwrap().change_stamp().ok();
                                        let index_current = index_current_now(stamp, served_stamp);
                                        let msg = format!("Live retrieval engine (observed Unix {observed_at}): native-v2; NO MATCH: distinctive query terms {:?} appear in none of the top retrieved candidates and the reranker found no strong match (top margin {:?}); no evidence delivered. This is a retrieval no-match, not proof the fact never existed; index_current={}.\n", ab.missing, ab.top_margin, index_current);
                                        let mut abstain_response = serde_json::json!({
                                            "context": msg, "ids": [], "source_refs": [], "truncated": false,
                                            "abstained": true, "abstain_reason": "weak_evidence", "missing_terms": ab.missing,
                                            "abstain_coverage": ab.coverage, "abstain_top_margin": ab.top_margin,
                                            "lane": lane, "lane_detail": detail, "reranker": rerank_status,
                                            "store_stamp": stamp, "served_index_stamp": served_stamp, "index_current": index_current,
                                            "freshness": freshness_json(idx, stamp, served_stamp, rebuilding.load(std::sync::atomic::Ordering::Acquire), &fresh_wait),
                                            "resolution": candidate_resolution, "candidate_resolution": candidate_resolution,
                                            "rebuilding": rebuilding.load(std::sync::atomic::Ordering::Acquire), "store": "native-v2",
                                            "timing_ms": {"refresh":refresh_ms,"retrieval":retrieval_ms,"rerank":rerank_started.elapsed().as_secs_f64()*1000.0,"candidate_hydration":candidate_hydration_ms,"hydration":0.0,"total":request_started.elapsed().as_secs_f64()*1000.0}
                                        });
                                        attach_experiment_c(
                                            &mut abstain_response, debug_pool, "early_return", "post_rerank_evidence_policy", Some("weak_evidence"),
                                            turn_prepared.as_ref().map(|p| serde_json::json!({"status":p.report.outcome,"counts":p.report.stage_counts})).unwrap_or_else(|| serde_json::json!({"status":"not_prepared"})),
                                            serde_json::json!({"status":"not_reached_before_abstention"}),
                                        );
                                        let rerank_outcome =
                                            rerank_status["outcome"].as_str().unwrap_or("unknown");
                                        if v3_weak_evidence_route_eligible(
                                            v3_weak_evidence_enabled(),
                                            render_v3,
                                            index_current,
                                            &lane,
                                            rerank_outcome,
                                        ) {
                                            if let Some(candidate) = candidate_hydrated.as_ref() {
                                                let candidate_ids: std::collections::HashSet<u64> =
                                                    candidate
                                                        .nodes
                                                        .iter()
                                                        .map(|(n, _)| n.id)
                                                        .collect();
                                                let ranked: Vec<(u64, f64)> = rer_full
                                                    .iter()
                                                    .take(k)
                                                    .enumerate()
                                                    .filter(|(_, id)| candidate_ids.contains(id))
                                                    .map(|(rank, id)| {
                                                        (*id, 1.0 - rank as f64 * 1e-6)
                                                    })
                                                    .collect();
                                                let ranked_empty = ranked.is_empty();
                                                let store_guard = store.lock().unwrap();
                                                let final_stamp = store_guard.change_stamp().ok();
                                                let final_index_current =
                                                    index_current_now(final_stamp, served_stamp);
                                                abstain_response["store_stamp"] =
                                                    serde_json::json!(final_stamp);
                                                abstain_response["index_current"] =
                                                    serde_json::json!(final_index_current);
                                                abstain_response["freshness"] = freshness_json(
                                                    idx,
                                                    final_stamp,
                                                    served_stamp,
                                                    rebuilding
                                                        .load(std::sync::atomic::Ordering::Acquire),
                                                    &fresh_wait,
                                                );
                                                if final_index_current && !ranked_empty {
                                                    let ranked = crate::srs_prior::apply(
                                                        &store_guard,
                                                        ranked,
                                                        crate::srs_prior::strength_for(raw),
                                                        observed_at as i64,
                                                    );
                                                    let ranked = if render_v3 {
                                                        ranked
                                                    } else {
                                                        meta_plan.filter(ranked)
                                                    };
                                                    let mut final_hydrated =
                                                        crate::context::hydrate(
                                                            &store_guard,
                                                            &ranked,
                                                            &ns_fence,
                                                            observed_at as i64,
                                                        );
                                                    crate::provenance::demote_nonfactual(
                                                        &mut final_hydrated.nodes,
                                                        prov_scope,
                                                    );
                                                    final_hydrated.nodes.retain(|(node, _)| {
                                                        let node_ns = node.namespace.as_str();
                                                        let admits = |prefix: &str| {
                                                            prefix.is_empty()
                                                                || node_ns == prefix
                                                                || node_ns.starts_with(&format!(
                                                                    "{prefix}/"
                                                                ))
                                                        };
                                                        prov_scope.admits(node)
                                                            && (if ns_multi.is_empty() {
                                                                admits(&ns)
                                                            } else {
                                                                ns_multi
                                                                    .iter()
                                                                    .any(|prefix| admits(prefix))
                                                            })
                                                            && !exclude_ns.iter().any(|prefix| {
                                                                node_ns.starts_with(prefix)
                                                            })
                                                            && fresh_cfg.since.is_none_or(|since| {
                                                                node.created_at >= since
                                                            })
                                                    });
                                                    let final_resolution = final_hydrated.report();
                                                    abstain_response["resolution"] =
                                                        final_resolution.clone();
                                                    abstain_response["final_resolution"] =
                                                        final_resolution;
                                                    if !final_hydrated.nodes.is_empty() {
                                                        match with_v3_weak_evidence(
                                                            abstain_response.clone(),
                                                            &final_hydrated.nodes,
                                                            &text,
                                                            observed_at,
                                                            context_budget(
                                                                raw,
                                                                meta_plan.budget_default,
                                                            ),
                                                            rerank_outcome,
                                                            final_index_current,
                                                            Some(ab.coverage),
                                                            &final_hydrated.substitutions,
                                                            &v3_shown,
                                                            &v3_margins,
                                                        ) {
                                                            Ok(Some(weak_response)) => {
                                                                return (200, weak_response);
                                                            }
                                                            Ok(None) => {
                                                                abstain_response["weak_evidence_revalidation"] = serde_json::json!({
                                                                    "status":"withheld", "reason":"no_nonempty_source_excerpt"
                                                                });
                                                            }
                                                            Err(_) => {
                                                                // Do not expose formatter internals or claim source validation
                                                                // succeeded when the delivery receipt could not be built.
                                                                abstain_response["weak_evidence_revalidation"] = serde_json::json!({
                                                                    "status":"withheld", "reason":"v3_delivery_validation_failed"
                                                                });
                                                            }
                                                        }
                                                    }
                                                }
                                                if abstain_response
                                                    .get("weak_evidence_revalidation")
                                                    .is_none()
                                                {
                                                    abstain_response
                                                        ["weak_evidence_revalidation"] = serde_json::json!({
                                                        "status":"withheld",
                                                        "reason": if !final_index_current { "index_stale_at_delivery" } else if ranked_empty { "no_ranked_candidate_after_filters" } else { "no_source_excerpt_survived_scope_or_integrity_validation" }
                                                    });
                                                }
                                            }
                                        } else if v3_weak_evidence_enabled()
                                            && render_v3
                                            && !index_current
                                            && v3_weak_evidence_route_eligible(
                                                true,
                                                true,
                                                true,
                                                &lane,
                                                rerank_outcome,
                                            )
                                        {
                                            abstain_response["weak_evidence_revalidation"] = serde_json::json!({
                                                "status":"withheld", "reason":"index_stale_at_delivery"
                                            });
                                        }
                                        return with_v3_abstain(
                                            abstain_response,
                                            render_v3,
                                            &ab.missing,
                                            observed_at,
                                            context_budget(raw, meta_plan.budget_default),
                                        );
                                    }
                                    if rv2_flags.any() {
                                        if !adj.ids.is_empty() {
                                            rer_full = adj.ids;
                                        }
                                        adjust_notes = adj.notes;
                                        // W3-P2: correction decisions -> pending `supersedes` edge proposals.
                                        // Off unless SUBSTRATE_EDGE_PROPOSALS=1; never changes this reply.
                                        if !adj.edge_proposals.is_empty()
                                            && crate::edges::propose_enabled()
                                        {
                                            if let Ok(mut g) = store.lock() {
                                                if let Err(e) =
                                                    crate::edges::stage_correction_proposals(
                                                        &mut g,
                                                        &adj.edge_proposals,
                                                        now_s,
                                                    )
                                                {
                                                    eprintln!(
                                                        "augmem: edge proposal staging failed: {e}"
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(n) = tier1_note {
                                adjust_notes.push(n);
                            }
                            // RM2 (default OFF; any of SUBSTRATE_PARTIAL_SLICE / SUBSTRATE_LEX_VARIANT_LANE / SUBSTRATE_CLAUSE_REPR / SUBSTRATE_RM2_DIAG): per-stage
                            // diagnostics (candidate -> rerank-scored -> delivered) under reranker.rm2, plus the partial-rerank delivery plan. This runs AFTER
                            // recall_adjust::run (an abstain has already returned above), so it cannot change an abstain. All flags off: skipped entirely.
                            if crate::rm2_diag::enabled() {
                                let rm2_lane = rm3_diag.take_for_request(!crate::acl::enabled()); // Request-local; pre-ACL probes are never exposed to an authenticated principal.
                                if crate::partial_slice::enabled() {
                                    let kn = crate::partial_slice::Knobs::from_env();
                                    let rm2_outcome =
                                        rerank_status["outcome"].as_str().unwrap_or("").to_string();
                                    let rm2_margins: std::collections::HashMap<u64, f32> =
                                        rm2_rr_ids
                                            .iter()
                                            .copied()
                                            .zip(rer_margins.iter().copied())
                                            .collect();
                                    let plan = crate::partial_slice::plan_delivery(
                                        &rer_full,
                                        &rm2_pre_rank,
                                        &rm2_margins,
                                        &rm2_outcome,
                                        k,
                                        kn,
                                    );
                                    let mut stage = crate::partial_slice::diag_json(
                                        kn,
                                        k,
                                        &rm2_pre_rank,
                                        rm2_prio.as_deref(),
                                        &rm2_outcome,
                                        rerank_status["forwards"].as_u64().unwrap_or(0),
                                        &rm2_margins,
                                        &plan,
                                    );
                                    if !plan.weak.is_empty() {
                                        adjust_notes.push(format!(
                                            "reason=partial_unscored weak_ids={:?}",
                                            plan.weak
                                        ));
                                        v3_margins.retain(|(i, _)| !plan.weak.contains(i)); // the v3 renderer must not tail-drop them on floor margins
                                        if !plan.delivered.iter().any(|i| {
                                            rm2_margins.get(i).map(|m| *m > 0.0).unwrap_or(false)
                                        }) {
                                            sig_weak = true;
                                        }
                                    }
                                    stage["lane_diag"] = rm2_lane;
                                    crate::rm2_diag::log_line(&stage);
                                    rerank_status["rm2"] = stage;
                                    rer_full = plan.order;
                                } else if !rm2_lane.is_null() {
                                    crate::rm2_diag::log_line(&rm2_lane);
                                    rerank_status["rm2"] =
                                        serde_json::json!({"lane_diag": rm2_lane});
                                }
                            }
                            let rer: Vec<u64> = rer_full.into_iter().take(k).collect();
                            let scored: Vec<(u64, f64)> = rer
                                .into_iter()
                                .enumerate()
                                .map(|(rank, nid)| (nid, 1.0 - rank as f64 * 1e-6))
                                .collect();
                            (scored, format!("{lane}+kalm"))
                        } else {
                            (h, lane)
                        }
                    };
                    let mut h = h;
                    if bare == "/context" {
                        let mut ids: Vec<u64> = h.iter().map(|(id, _)| *id).collect();
                        if let Some(hyd) = candidate_hydrated.as_ref() {
                            let heads: Vec<(u64, String, f32)> = hyd
                                .nodes
                                .iter()
                                .map(|(n, _)| {
                                    let mut head = n.title.clone();
                                    head.push(' ');
                                    head.extend(n.content.chars().take(280));
                                    (n.id, head, n.importance)
                                })
                                .collect();
                            let notes: Vec<(u64, &str, f32)> = heads
                                .iter()
                                .map(|(id, head, importance)| (*id, head.as_str(), *importance))
                                .collect();
                            crate::context::pin_identity_canons(&text, &notes, &mut ids);
                        }
                        ids.truncate(k.max(1));
                        h = ids
                            .into_iter()
                            .enumerate()
                            .map(|(rank, id)| (id, 1.0 - rank as f64 * 1e-6))
                            .collect();
                    }
                    let rerank_ms = rerank_started.elapsed().as_secs_f64() * 1000.0;
                    if bare == "/context" {
                        context_checkpoint!(8);
                        let hydration_started = std::time::Instant::now();
                        let budget = context_budget(raw, meta_plan.budget_default);
                        let s = store.lock().unwrap();
                        context_checkpoint!(8);
                        let stamp = s.change_stamp().ok();
                        let observed_at = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        if let Some(id) = specs_candidates.iter().copied().find(|id| {
                            s.get_node(*id).ok().flatten().is_some_and(|n| {
                                let blob = format!(
                                    "{} {}",
                                    n.title,
                                    n.content.chars().take(900).collect::<String>()
                                )
                                .to_lowercase();
                                [
                                    "hetzner", "ubuntu", "cores", "core", "ryzen", "ram", "germany",
                                ]
                                .iter()
                                .filter(|w| blob.contains(*w))
                                .count()
                                    >= 2
                            })
                        }) {
                            h.retain(|(existing, _)| *existing != id);
                            h.insert(0, (id, 1.0));
                            h.truncate(k.max(1));
                        }
                        let h = crate::srs_prior::apply(
                            &s,
                            h,
                            crate::srs_prior::strength_for(raw),
                            observed_at as i64,
                        ); // E29: identity at strength 0
                        let mut h = if render_v3 {
                            h
                        } else {
                            meta_plan.filter(h) // RECALL-META: session trail (identity without session_id)
                        };
                        let mut report_preamble = String::new();
                        if let Some(subject) = report_subject.as_deref() {
                            let mut titled: Vec<(u64, String)> = Vec::new();
                            let mut seen_title = std::collections::HashSet::new();
                            for id in report_candidates
                                .iter()
                                .copied()
                                .chain(h.iter().map(|(id, _)| *id))
                            {
                                if !seen_title.insert(id) {
                                    continue;
                                }
                                if let Some(n) = s.get_node(id).ok().flatten() {
                                    titled.push((id, n.title));
                                }
                            }
                            let refs: Vec<(u64, &str)> = titled
                                .iter()
                                .map(|(id, title)| (*id, title.as_str()))
                                .collect();
                            let pins = crate::context::distinct_report_pins(subject, &refs);
                            if !pins.is_empty() {
                                let codes: Vec<&str> =
                                    pins.iter().map(|(code, _)| code.as_str()).collect();
                                report_preamble = format!("Distinct reports for this question, one per series code: {}. Count = {}. A receipt or a note that cites one of these reports is not an additional report, and node ids are not the count.\n", codes.join(", "), codes.len());
                                let mut merged = Vec::with_capacity(h.len() + pins.len());
                                let mut seen = std::collections::HashSet::new();
                                for (_, id) in &pins {
                                    if seen.insert(*id) {
                                        merged.push((*id, 1.0));
                                    }
                                }
                                for (id, score) in h.drain(..) {
                                    if seen.insert(id) {
                                        merged.push((id, score));
                                    }
                                }
                                merged.truncate(k.max(1));
                                h = merged;
                            }
                        }
                        let hydrated =
                            crate::context::hydrate(&s, &h, &ns_fence, observed_at as i64);
                        let nodes = &hydrated.nodes;
                        let index_current = index_current_now(stamp, served_stamp);
                        let runtime = format!("Live retrieval engine (observed Unix {observed_at}): native-v2; reranker configured={}; model loaded={}; rerank_outcome={}; index_current={}; supersession_links_followed={}; delivery_omissions={}. This is engine state, not a claim that historical source text is current.\n",
                            rerank_armed(), rerank_ready(), rerank_status["outcome"].as_str().unwrap_or("unknown"), index_current, hydrated.substitutions.len(), hydrated.omitted());
                        let mut context = crate::context::render(
                            nodes,
                            budget.saturating_sub(runtime.len() + report_preamble.len()),
                            &text,
                        );
                        context.text = report_preamble.clone() + &runtime + &context.text;
                        let primary_ids = context.ids.clone();
                        let mut companion_report = crate::turn_context::CompanionReport {
                            outcome: "disabled".into(),
                            ..Default::default()
                        };
                        let mut companion_refs = Vec::new();
                        let mut companion_candidates = Vec::new();
                        if crate::turn_context::companions_enabled() && !render_v3 {
                            if let Some(graph) = turn_graph.as_ref() {
                                let anchors = context.ids.clone();
                                let primary_ids = context.ids.clone();
                                let (companions, mut report) =
                                    crate::turn_context::companions_store_with_diagnostics(
                                        graph,
                                        &s,
                                        &anchors,
                                        &primary_ids,
                                        observed_at as i64,
                                        debug_pool,
                                        |candidate| {
                                            let candidate_ns = candidate.namespace.as_str();
                                            let admits = |prefix: &str| {
                                                prefix.is_empty()
                                                    || candidate_ns == prefix
                                                    || candidate_ns
                                                        .starts_with(&format!("{prefix}/"))
                                            };
                                            (if ns_multi.is_empty() {
                                                admits(&ns)
                                            } else {
                                                ns_multi.iter().any(|p| admits(p))
                                            }) && !exclude_ns
                                                .iter()
                                                .any(|p| candidate_ns.starts_with(p))
                                                && fresh_cfg.since.is_none_or(|since| {
                                                    candidate.created_at >= since
                                                })
                                                && prov_scope.admits(candidate)
                                                && (render_v3
                                                    || !meta_plan
                                                        .suppresses_context_id(candidate.id))
                                                && !v3_shown.contains(&candidate.id)
                                        },
                                        || {
                                            conn_guard::request_gone()
                                                || context_run
                                                    .as_ref()
                                                    .is_some_and(|r| r.is_cancelled())
                                        },
                                    );
                                if report.outcome != "cancelled" {
                                    companion_candidates = companions;
                                    let remaining_ids = 32usize.saturating_sub(primary_ids.len());
                                    report.skipped_for_count_limit =
                                        companion_candidates.len().saturating_sub(remaining_ids);
                                    companion_candidates.truncate(remaining_ids);
                                }
                                companion_report = report;
                            } else {
                                companion_report.outcome = if render_v3 {
                                    "deferred_v3_anchor_selection"
                                } else {
                                    "graph_unavailable"
                                }
                                .into();
                            }
                        } else if crate::turn_context::companions_enabled() {
                            companion_report.outcome = "deferred_v3_anchor_selection".into();
                        }
                        let mut source_refs = match crate::context::source_refs(nodes, &primary_ids)
                        {
                            Ok(v) => v,
                            Err(e) => return (500, serde_json::json!({"error":e})),
                        };
                        // W3-P4: ranked delivery remains the session/feedback unit; companions are separately labeled sources.
                        if !meta_plan.skip_feedback() {
                            crate::recall_feedback::note_render_session(
                                &primary_ids,
                                observed_at as i64,
                                meta_plan.session(),
                            );
                        }
                        if !render_v3 {
                            meta_plan.after_render(&primary_ids, observed_at as i64);
                        }
                        crate::recall_feedback::ensure_folder(store);
                        context_checkpoint!(9);
                        let mut resp = serde_json::json!({
                            "context": context.text, "ids": context.ids, "source_refs":source_refs,"truncated": context.truncated,
                            "lane": lane, "lane_detail": detail, "reranker": rerank_status, "store_stamp": stamp,
                            "served_index_stamp": served_stamp, "index_current": index_current, "resolution": hydrated.report(), "candidate_resolution":candidate_resolution,
                            "rebuilding": rebuilding.load(std::sync::atomic::Ordering::Acquire),
                            "store": "native-v2",
                            "timing_ms": {"refresh":refresh_ms,"retrieval":retrieval_ms,"rerank":rerank_ms,"candidate_hydration":candidate_hydration_ms,"hydration":hydration_started.elapsed().as_secs_f64()*1000.0,"total":request_started.elapsed().as_secs_f64()*1000.0}
                        });
                        if crate::turn_context::companions_enabled() {
                            resp["source_companions"] = serde_json::json!({
                                "report": companion_report, "source_refs": companion_refs,
                                "semantics": "Adjacent source turns; not ranked hits or independent retrieval evidence."
                            });
                        }
                        resp["recall_meta"] = meta_plan.json(budget);
                        if !rerank_status["rerank_tier"].is_null()
                        /* W1-P4: set only when SUBSTRATE_RERANK_TIERS=1 (kalm builds); feature-agnostic */
                        {
                            resp["rerank_tier"] = rerank_status["rerank_tier"].clone();
                        }
                        if let Some(d) = r23_degraded {
                            resp["degraded"] = d;
                        }
                        if !fresh_report.is_null() {
                            resp["fresh"] = fresh_report.clone();
                        }
                        resp["freshness"] = freshness_json(
                            idx,
                            stamp,
                            served_stamp,
                            rebuilding.load(std::sync::atomic::Ordering::Acquire),
                            &fresh_wait,
                        ); // L20
                        if let Some(ign) = abstain_ignored_terms.as_ref() {
                            resp["abstain_soft_ignored"] = serde_json::json!(ign);
                        }
                        // W1-P5: abstain evidence is ALWAYS reported (null when the reranker produced no margins/signals).
                        resp["abstain_coverage"] = serde_json::json!(sig_cov);
                        resp["abstain_top_margin"] = serde_json::json!(sig_margin);
                        if render_v3 {
                            // supersession is resolved on the CANDIDATE hydration (before rerank); the final pass sees only heads.
                            let mut subs3: Vec<serde_json::Value> = candidate_hydrated
                                .as_ref()
                                .map(|x| x.substitutions.clone())
                                .unwrap_or_default();
                            subs3.extend(hydrated.substitutions.iter().cloned());
                            #[cfg(test)]
                            let reranker_outcome = if A4_TEST_RERANK_OUTCOME_OK
                                .load(std::sync::atomic::Ordering::Acquire)
                            {
                                "model"
                            } else {
                                rerank_status["outcome"].as_str().unwrap_or("unknown")
                            };
                            #[cfg(not(test))]
                            let reranker_outcome =
                                rerank_status["outcome"].as_str().unwrap_or("unknown");
                            let ctx3 = crate::context::V3Ctx {
                                now: observed_at as i64,
                                reranker_outcome,
                                index_current,
                                coverage: sig_cov,
                                weak: sig_weak,
                                substitutions: &subs3,
                                rcpt: None,
                                shown: &v3_shown,
                                margins: &v3_margins,
                            };
                            let (drive_nodes, drive_report) =
                                if crate::v3::drive_grounding::enabled() {
                                    let (v, r) = crate::v3::drive_grounding::rerank_nodes(
                                        &s,
                                        nodes,
                                        observed_at as i64,
                                    );
                                    (Some(v), r)
                                } else {
                                    (None, serde_json::Value::Null)
                                };
                            let nodes: &[(crate::node::Node, f64)] =
                                drive_nodes.as_deref().unwrap_or(nodes);
                            if !drive_report.is_null() {
                                resp["v3_drive_grounding"] = drive_report;
                            }
                            let mut input3 = crate::context::build_v3_input(nodes, &text, &ctx3);
                            #[cfg(test)]
                            let status_lane = if A4_TEST_RERANK_OUTCOME_OK
                                .load(std::sync::atomic::Ordering::Acquire)
                            {
                                "hybrid"
                            } else {
                                lane.as_str()
                            };
                            #[cfg(not(test))]
                            let status_lane = lane.as_str();
                            crate::context::v3_retrieval_status(&mut input3, status_lane);
                            if crate::v3::evidence_ledger::receipt_enabled() {
                                let shown_ids: std::collections::HashSet<u64> = input3["hits"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(|h| h["id"].as_u64()).collect())
                                    .unwrap_or_default();
                                let delivered: Vec<&crate::node::Node> = nodes
                                    .iter()
                                    .map(|(n, _)| n)
                                    .filter(|n| shown_ids.contains(&n.id))
                                    .collect();
                                resp["v3_evidence_receipt"] =
                                    crate::v3::evidence_ledger::context_receipt(&delivered, &text);
                            }
                            let (mut v3doc, v3_budget) = match crate::v3::render::fit(
                                &mut input3,
                                budget,
                            ) {
                                Ok(value) => value,
                                Err(error) => {
                                    return (
                                        500,
                                        serde_json::json!({"error":error,"stage":"v3_render_budget"}),
                                    )
                                }
                            };
                            let mut parent_context_refs = Vec::new();
                            let mut parent_context_source_nodes: Vec<(crate::node::Node, f64)> =
                                Vec::new();
                            if std::env::var_os("SUBSTRATE_V3_PARENT_CHUNK_CONTEXT").as_deref()
                                == Some(std::ffi::OsStr::new("1"))
                            {
                                context_checkpoint!(9);
                                // A chunk's explicit parent can be absent from the index
                                // candidate pool. Derive only direct parent IDs from
                                // primary IDs that the fitted V3 document actually rendered,
                                // then re-read those bounded rows under the current
                                // ACL/store lock before delivery.
                                let mut parent_ids: Vec<(u64, f64)> = Vec::new();
                                let mut seen_parent_ids = std::collections::HashSet::new();
                                if let Ok(primary_receipt) =
                                    crate::v3::render::receipt(nodes, &v3doc, &v3_budget)
                                {
                                    let rendered_ids: std::collections::HashSet<u64> =
                                        primary_receipt["source_refs"]
                                            .as_array()
                                            .into_iter()
                                            .flatten()
                                            .filter_map(|reference| reference["id"].as_u64())
                                            .collect();
                                    for child_id in primary_receipt["header_ids"]
                                        .as_array()
                                        .into_iter()
                                        .flatten()
                                        .filter_map(serde_json::Value::as_u64)
                                    {
                                        if !rendered_ids.contains(&child_id) {
                                            continue;
                                        }
                                        let Some((child, _)) =
                                            nodes.iter().find(|(node, _)| node.id == child_id)
                                        else {
                                            continue;
                                        };
                                        if let Some(parent_id) = child.parent {
                                            if seen_parent_ids.insert(parent_id) {
                                                parent_ids.push((parent_id, 0.0));
                                            }
                                        }
                                    }
                                }
                                if !parent_ids.is_empty() {
                                    let mut current_parents = crate::context::hydrate(
                                        &s,
                                        &parent_ids,
                                        &ns_fence,
                                        observed_at as i64,
                                    );
                                    crate::provenance::demote_nonfactual(
                                        &mut current_parents.nodes,
                                        prov_scope,
                                    );
                                    current_parents.nodes.retain(|(parent, _)| {
                                        let namespace = parent.namespace.as_str();
                                        let admits = |prefix: &str| {
                                            prefix.is_empty()
                                                || namespace == prefix
                                                || namespace.starts_with(&format!("{prefix}/"))
                                        };
                                        (if ns_multi.is_empty() {
                                            admits(&ns)
                                        } else {
                                            ns_multi.iter().any(|prefix| admits(prefix))
                                        }) && !exclude_ns
                                            .iter()
                                            .any(|prefix| namespace.starts_with(prefix))
                                            && fresh_cfg
                                                .since
                                                .is_none_or(|since| parent.created_at >= since)
                                            && prov_scope.admits(parent)
                                            && !meta_plan.suppresses_context_id(parent.id)
                                    });
                                    parent_context_source_nodes = current_parents.nodes;
                                }
                                let mut parent_candidates = nodes.to_vec();
                                for (parent, score) in &parent_context_source_nodes {
                                    if !parent_candidates
                                        .iter()
                                        .any(|(existing, _)| existing.id == parent.id)
                                    {
                                        parent_candidates.push((parent.clone(), *score));
                                    }
                                }
                                let (document, attachments, skipped) =
                                    crate::context::append_parent_chunk_context(
                                        &mut input3,
                                        &v3doc,
                                        v3_budget.limit,
                                        &parent_candidates,
                                        &text,
                                        observed_at as i64,
                                        true,
                                    );
                                v3doc = document;
                                for attachment in attachments {
                                    parent_context_refs.push(attachment.reference);
                                }
                                context_checkpoint!(9);
                                resp["source_parent_context"] = serde_json::json!({
                                    "status": if parent_context_refs.is_empty() { "no_verified_parent_context" } else { "delivered" },
                                    "delivered": parent_context_refs.len(),
                                    "skipped": skipped,
                                    "source_refs": parent_context_refs.clone(),
                                    "semantics": "Bounded same-parent context for an actually rendered chunk; not an independent ranked hit or answer authorization."
                                });
                            }
                            let mut v3_node_ids: Vec<u64> =
                                nodes.iter().map(|(n, _)| n.id).collect();
                            if crate::turn_context::companions_enabled()
                                && companion_report.outcome != "cancelled"
                            {
                                if let Some(graph) = turn_graph.as_ref() {
                                    let anchors = crate::context::v3_companion_anchor_ids(
                                        &primary_ids,
                                        &input3,
                                    );
                                    let mut dedup_ids = primary_ids.clone();
                                    dedup_ids.extend(crate::context::v3_companion_hit_ids(&input3));
                                    dedup_ids.sort_unstable();
                                    dedup_ids.dedup();
                                    let (companions, mut report) =
                                        crate::turn_context::companions_store_with_diagnostics(
                                            graph,
                                            &s,
                                            &anchors,
                                            &dedup_ids,
                                            observed_at as i64,
                                            debug_pool,
                                            |candidate| {
                                                let candidate_ns = candidate.namespace.as_str();
                                                let admits = |prefix: &str| {
                                                    prefix.is_empty()
                                                        || candidate_ns == prefix
                                                        || candidate_ns
                                                            .starts_with(&format!("{prefix}/"))
                                                };
                                                (if ns_multi.is_empty() {
                                                    admits(&ns)
                                                } else {
                                                    ns_multi.iter().any(|p| admits(p))
                                                }) && !exclude_ns
                                                    .iter()
                                                    .any(|p| candidate_ns.starts_with(p))
                                                    && fresh_cfg.since.is_none_or(|since| {
                                                        candidate.created_at >= since
                                                    })
                                                    && prov_scope.admits(candidate)
                                                    && (render_v3
                                                        || !meta_plan
                                                            .suppresses_context_id(candidate.id))
                                                    && !v3_shown.contains(&candidate.id)
                                            },
                                            || {
                                                conn_guard::request_gone()
                                                    || context_run
                                                        .as_ref()
                                                        .is_some_and(|r| r.is_cancelled())
                                            },
                                        );
                                    companion_candidates = companions;
                                    let remaining_ids = 32usize.saturating_sub(primary_ids.len());
                                    report.skipped_for_count_limit =
                                        companion_candidates.len().saturating_sub(remaining_ids);
                                    companion_candidates.truncate(remaining_ids);
                                    companion_report = report;
                                } else {
                                    companion_report.outcome = "graph_unavailable".into();
                                }
                                let (full_text, full_v3, skipped, refs) =
                                    crate::context::append_source_companions(
                                        &context.text,
                                        budget,
                                        &companion_candidates,
                                        Some(&v3doc),
                                        observed_at as i64,
                                    );
                                context.text = full_text;
                                if let Some(rendered) = full_v3 {
                                    v3doc = rendered;
                                }
                                for reference in &refs {
                                    let id = reference["id"].as_u64().unwrap_or_default();
                                    if let Some(item) =
                                        companion_candidates.iter().find(|c| c.node.id == id)
                                    {
                                        if let Some(hits) = input3["hits"].as_array_mut() {
                                            hits.push(crate::context::v3_companion_hit(
                                                item,
                                                reference["content_blake3"]
                                                    .as_str()
                                                    .unwrap_or("unknown"),
                                                observed_at as i64,
                                            ))
                                        }
                                        context.ids.push(id);
                                        v3_node_ids.push(id);
                                    }
                                }
                                companion_report.skipped_for_budget = skipped;
                                companion_report.delivered = refs.len();
                                companion_report.companion_ids =
                                    refs.iter().filter_map(|r| r["id"].as_u64()).collect();
                                companion_refs = refs;
                                for reference in source_refs.as_array_mut().into_iter().flatten() {
                                    reference["kind"] = serde_json::json!("ranked_center");
                                }
                                if let Some(all) = source_refs.as_array_mut() {
                                    all.extend(companion_refs.iter().cloned())
                                }
                                resp["context"] = serde_json::json!(context.text);
                                resp["ids"] = serde_json::json!(context.ids);
                                resp["source_refs"] = source_refs.clone();
                                resp["source_companions"] = serde_json::json!({
                                    "report": companion_report, "source_refs": companion_refs,
                                    "semantics": "Adjacent source turns; not ranked hits or independent retrieval evidence."
                                });
                            }
                            let mut delivered_nodes = nodes.to_vec();
                            for item in &companion_candidates {
                                if !delivered_nodes.iter().any(|(n, _)| n.id == item.node.id) {
                                    delivered_nodes.push((item.node.clone(), 0.0));
                                }
                            }
                            for (parent, score) in &parent_context_source_nodes {
                                if parent_context_refs
                                    .iter()
                                    .any(|reference| reference["id"].as_u64() == Some(parent.id))
                                    && !delivered_nodes.iter().any(|(n, _)| n.id == parent.id)
                                {
                                    delivered_nodes.push((parent.clone(), *score));
                                }
                            }
                            resp["v3_delivery"] = match crate::v3::render::receipt(
                                &delivered_nodes,
                                &v3doc,
                                &v3_budget,
                            ) {
                                Ok(value) => value,
                                Err(error) => {
                                    return (
                                        500,
                                        serde_json::json!({"error":error,"stage":"v3_delivery_receipt"}),
                                    )
                                }
                            };
                            let mut exact_parent_refs = Vec::new();
                            if let Some(delivered_refs) =
                                resp["v3_delivery"]["source_refs"].as_array_mut()
                            {
                                for reference in delivered_refs {
                                    if let Some(parent_ref) = parent_context_refs
                                        .iter()
                                        .find(|parent| parent["id"] == reference["id"])
                                    {
                                        for key in [
                                            "kind",
                                            "anchor_id",
                                            "anchor_rank",
                                            "chunk_ix",
                                            "chunk_span",
                                            "semantics",
                                        ] {
                                            reference[key] = parent_ref[key].clone();
                                        }
                                        exact_parent_refs.push(reference.clone());
                                    }
                                }
                            }
                            if !exact_parent_refs.is_empty() {
                                resp["source_parent_context"]["source_refs"] =
                                    serde_json::Value::Array(exact_parent_refs);
                            }
                            let v3_pure_doc = v3doc.clone();
                            if !report_preamble.is_empty() {
                                v3doc.insert_str(0, &report_preamble);
                            }
                            resp["context_v3"] = serde_json::json!(v3doc);
                            resp["v3"] = input3;
                            // W7-P1: the margins the renderer saw (receipt; lets an offline reference rebuild the same input)
                            resp["v3_margins"] = serde_json::json!(v3_margins
                                .iter()
                                .map(|(i, m)| serde_json::json!([i, *m as f64]))
                                .collect::<Vec<_>>());
                            resp["v3_nodes"] = serde_json::json!(v3_node_ids);
                            if bare == "/context" && !meta_req.tuner_probe {
                                if let Some(slot) = pending_slot {
                                    if let Some(sid) = meta_req.session_id.as_deref() {
                                        let mut eligible_ids = v3_node_ids.clone();
                                        for parent_ref in &parent_context_refs {
                                            if let Some(pid) = parent_ref["id"].as_u64() {
                                                if !eligible_ids.contains(&pid) {
                                                    eligible_ids.push(pid);
                                                }
                                            }
                                        }
                                        let structured_full_ids =
                                            crate::context::v3_delivered_full_hit_ids(&resp["v3"]);
                                        if let Ok(mut tracker) = v3_shown_tracker().lock() {
                                            let turn = tracker.assemble_turn(
                                                sid,
                                                &eligible_ids,
                                                &v3_pure_doc,
                                            );
                                            if let Ok(mut guard) = slot.lock() {
                                                *guard = Some(PendingV3Commit {
                                                    session_id: sid.to_string(),
                                                    turn,
                                                    structured_full_ids,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if crate::turn_context::companions_enabled() && !render_v3 {
                            let (full_text, _, skipped, refs) =
                                crate::context::append_source_companions(
                                    &context.text,
                                    budget,
                                    &companion_candidates,
                                    None,
                                    observed_at as i64,
                                );
                            context.text = full_text;
                            for reference in &refs {
                                context
                                    .ids
                                    .push(reference["id"].as_u64().unwrap_or_default());
                            }
                            companion_report.skipped_for_budget = skipped;
                            companion_report.delivered = refs.len();
                            companion_report.companion_ids =
                                refs.iter().filter_map(|r| r["id"].as_u64()).collect();
                            companion_refs = refs;
                            for reference in source_refs.as_array_mut().into_iter().flatten() {
                                reference["kind"] = serde_json::json!("ranked_center");
                            }
                            if let Some(all) = source_refs.as_array_mut() {
                                all.extend(companion_refs.iter().cloned())
                            }
                            resp["context"] = serde_json::json!(context.text);
                            resp["ids"] = serde_json::json!(context.ids);
                            resp["source_refs"] = source_refs.clone();
                            resp["source_companions"] = serde_json::json!({
                                "report": companion_report, "source_refs": companion_refs,
                                "semantics": "Adjacent source turns; not ranked hits or independent retrieval evidence."
                            });
                        }
                        if debug_pool && bare == "/context" {
                            let turn_candidates = turn_prepared.as_ref().map(|p| serde_json::json!({
                                "status": p.report.outcome,
                                "counts": p.report.stage_counts
                            })).unwrap_or_else(|| serde_json::json!({ "status": "not_prepared_or_invalidated" }));
                            let source_companions = if companion_report.outcome == "prepared" {
                                serde_json::json!({
                                    "status": companion_report.outcome,
                                    "anchors_considered": companion_report.anchors_considered,
                                    "candidates": companion_report.candidates,
                                    "delivered": companion_report.delivered,
                                    "skipped_for_budget": companion_report.skipped_for_budget,
                                    "skipped_for_count_limit": companion_report.skipped_for_count_limit,
                                    "drop_counts": companion_report.stage_counts
                                })
                            } else {
                                serde_json::json!({ "status": companion_report.outcome })
                            };
                            attach_experiment_c(
                                &mut resp,
                                true,
                                "context_render_complete",
                                "post_rerank_evidence_policy",
                                None,
                                turn_candidates,
                                source_companions,
                            );
                        }
                        if !pool_debug.is_null() {
                            resp["pool_debug"] = pool_debug;
                        }
                        if bare == "/context"
                            && crate::context::entity_anchor_enabled()
                            && !explicit_locator_evidence
                        {
                            if let Some(hyd) = candidate_hydrated.as_ref() {
                                // subject-scoped anchoring (seq 92): phrase must be ABOUT the candidate
                                match crate::context::subject_anchor_missing(&text, &hyd.nodes) {
                                    Some(missing) => {
                                        resp["entity_anchored"] = serde_json::json!(false);
                                        resp["anchor_missing_terms"] = serde_json::json!(missing);
                                        resp["anchor_scope"] = serde_json::json!("subject");
                                    }
                                    None => {
                                        resp["entity_anchored"] = serde_json::json!(true);
                                    }
                                }
                            }
                        }
                        if !adjust_notes.is_empty() {
                            resp["adjust_notes"] = serde_json::json!(adjust_notes);
                        }
                        return (200, resp);
                    }
                    // HYDRATE: the first N hits' records, read from the store now, under the same read rule as /node/{id}.
                    let hydrated = if hydrate_n > 0 {
                        Some(hydrate_hits(store, &h, hydrate_n))
                    } else {
                        None
                    };
                    if want_meta {
                        let stamp = store.try_lock().ok().and_then(|s| s.change_stamp().ok());
                        let mut resp = serde_json::json!({"hits": h, "lane": lane, "k": k, "lane_detail": detail, "reranker": rerank_status,
                                "store_stamp":stamp,"served_index_stamp":served_stamp,"index_current":index_current_now(stamp, served_stamp),
                                "rebuilding":rebuilding.load(std::sync::atomic::Ordering::Acquire),
                                "freshness":freshness_json(idx, stamp, served_stamp, rebuilding.load(std::sync::atomic::Ordering::Acquire), &fresh_wait),
                                "timing_ms":{"refresh":refresh_ms,"retrieval":retrieval_ms,"rerank":rerank_ms,"total":request_started.elapsed().as_secs_f64()*1000.0}});
                        if let Some(nodes) = hydrated {
                            resp["nodes"] = nodes;
                        }
                        if let Some(v) = resp["lane_detail"].get("kalm_recall").cloned() {
                            if v.get("best").is_some() {
                                resp["rerank"] = v;
                            }
                        }
                        (200, resp)
                    } else if let Some(nodes) = hydrated {
                        // the reranker's verdict travels with the records: absent when the reranker
                        // did not run
                        let mut resp = serde_json::json!({"hits": h, "nodes": nodes});
                        if let Some(v) = detail.get("kalm_recall") {
                            if v.get("best").is_some() {
                                resp["rerank"] = v.clone();
                            }
                        }
                        (200, resp)
                    } else {
                        (
                            200,
                            serde_json::to_value(h).unwrap_or(serde_json::Value::Null),
                        )
                    }
                }
                Err(e) => (500, serde_json::json!({"error": e.to_string()})),
            }
        }

        // R3 / C2. This is the endpoint the board grades: it does WORK, it
        // reports the number the system exists to move, and it goes wrong in a
        // way a negtest can force.
        "/census" => census_route(store, path),
        // W3-P4: recall feedback / FSRS arm status (read-only).
        "/feedback/status" => crate::recall_feedback::status(store, path),
        "/sleep/run" if crate::recall_feedback::sleep_route_enabled() => {
            crate::recall_feedback::sleep_route(store, path)
        }
        // W3-P6 replication (see ship.rs).
        "/ship/status" => ship_status_route(store, path),
        "/ship/local" => {
            let s = store.lock().unwrap();
            let _ = s.refresh();
            match crate::ship::local_pending(&s) {
                Ok(v) => (200, serde_json::json!({"count": v.len(), "items": v})),
                Err(e) => (500, serde_json::json!({"error": e.to_string()})),
            }
        }
        "/ship/apply" => ship_apply_route(store, content_length, reader),
        "/ship/local-ack" => ship_local_ack_route(store, content_length, reader),
        p if p.starts_with("/why/") => {
            let id: u64 = match p.trim_start_matches("/why/").parse() {
                Ok(v) => v,
                Err(_) => return (400, serde_json::json!({"error": "bad node id"})),
            };
            let s = store.lock().unwrap();
            match s.get_node(id) {
                Err(e) => (500, serde_json::json!({"error": e.to_string()})),
                Ok(None) => (404, serde_json::json!({"error": "no such node", "id": id})),
                Ok(Some(n))
                    if crate::acl::active()
                        .is_some_and(|r| !crate::acl::can_read_in(&s, &r, &n)) =>
                {
                    crate::acl::hidden(id)
                }
                Ok(Some(n)) => match n.why_not_retrievable() {
                    None => (
                        200,
                        serde_json::json!({
                            "id": id, "retrievable": true,
                            "reach": n.reach, "reach_reason": n.reach_reason
                        }),
                    ),
                    Some((reach, reason, explain)) => (
                        200,
                        serde_json::json!({
                            "id": id, "retrievable": false,
                            "reach": reach, "reach_reason": reason, "explain": explain
                        }),
                    ),
                },
            }
        }

        p if p.starts_with("/neighbors/") => {
            // /neighbors/{id}?k=N — (additive). Strictly additive, read-
            // only: exact brute cosine over the resident index vectors. k is capped server-side
            // (64) so a probe cannot ask for the whole store; anything larger is clamped, not
            // rejected, to stay diagnostic- friendly. Mirrors the /why handler's error surface.
            let body = p.trim_start_matches("/neighbors/");
            let id_part = body.split('?').next().unwrap_or("");
            let id: u64 = match id_part.parse() {
                Ok(v) => v,
                Err(_) => return (400, serde_json::json!({"error": "bad node id"})),
            };
            // FIX (real one): `route` matches on the BARE path —
            // the querystring was stripped before this arm, so parsing ?k=
            // from `p` never saw it and k always fell back to 16. Parse from
            // the FULL `path` exactly like /embed does.
            let raw = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut k: usize = 16;
            for pair in raw.split('&') {
                let (key, val) = pair.split_once('=').unwrap_or(("", ""));
                if key == "k" {
                    if let Ok(v) = val.parse::<usize>() {
                        k = v;
                    } else {
                        return (
                            400,
                            serde_json::json!({"error": "bad k", "usage": "/neighbors/{id}?k=N (1..64)"}),
                        );
                    }
                }
            }
            if k == 0 || k > 64 {
                k = k.clamp(1, 64);
            }
            // W6-P1: the anchor must be readable (else the same 404 a node
            // without a vector gets) and only readable neighbours are listed.
            let who = crate::acl::active();
            if let Some(r) = &who {
                if !crate::acl::readable_id(&store.lock().unwrap(), r, id) {
                    return (
                        404,
                        serde_json::json!({"error": "no vector for id", "id": id}),
                    );
                }
            }
            let rl = idx.read().unwrap();
            let found = rl.as_ref().map(|(_stamp, ix)| ix.cos_neighbors(id, k));
            drop(rl); // never hold the index read lock while taking the store lock
            let found = match (&who, found) {
                (Some(r), Some(Some(v))) => {
                    let s = store.lock().unwrap();
                    Some(Some(
                        v.into_iter()
                            .filter(|x| crate::acl::readable_id(&s, r, x.0))
                            .collect::<Vec<_>>(),
                    ))
                }
                (_, f) => f,
            };
            match found {
                None => (500, serde_json::json!({"error": "index unavailable"})),
                Some(found) => match found {
                    None => (
                        404,
                        serde_json::json!({"error": "no vector for id", "id": id}),
                    ),
                    Some(v) => (
                        200,
                        serde_json::json!({
                            "id": id,
                            "k": k,
                            "neighbors": v,
                        }),
                    ),
                },
            }
        }

        "/embed" => {
            // EMBED-AS-A-SERVICE: return the 768-d dense query vector for `?q=` using the SAME
            // resident encoder the /query path uses — one era, one encoder, no drift. Consumers
            // that keep their own vector stores (the recall lane shim) need the QUERY side of the
            // era, not a full ranking. (v2 fix: `route` matches on the BARE path — the querystring
            // was stripped before this match, so the old "/embed?q=" arm was unreachable. Parse ?q=
            // from `path` exactly like /query does.)
            let raw = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut text = String::new();
            for pair in raw.split('&') {
                let (key, val) = pair.split_once('=').unwrap_or(("", ""));
                if key == "q" {
                    text = percent_decode(val);
                }
            }
            let q = text;
            if q.trim().is_empty() {
                return (
                    400,
                    serde_json::json!({"error": "missing ?q=", "usage": "/embed?q=text"}),
                );
            }
            let rl = idx.read().unwrap();
            let Some((_stamp, ix)) = rl.as_ref() else {
                return (500, serde_json::json!({"error": "index unavailable"}));
            };
            let era_id = match ix.era() {
                Some(e) => e,
                None => {
                    return (
                        500,
                        serde_json::json!({"error": "index carries no era record"}),
                    )
                }
            };
            // ERA CACHE: same rationale as the query path.
            let era = match era_cached(store, era_id) {
                Ok(e) => e,
                Err(e) => return (500, serde_json::json!({"error": e, "era": era_id})),
            };
            let choice = crate::encode::choice_for_era(&era);
            let producer = format!("augmem/{} wire", env!("CARGO_PKG_VERSION"));
            // Dead-child retry: a corpse in the cache self-heals here.
            match encode_query_with_retry(choice, era_id, &producer, &q) {
                // helper now also returns the encoder era it actually used
                Ok((_used_era, vec)) => (
                    200,
                    serde_json::json!({"dim": vec.len(), "vec": vec, "era": era_id}),
                ),
                Err(e) => (500, serde_json::json!({"error": e})),
            }
        }

        // SUPERSEDE-APPROVAL: proposals are durable and mutate nothing; decide/lock need an ed25519
        // token from the approver key (env SUBSTRATE_APPROVER_PUBKEY, fail closed).
        "/supersede/propose" | "/supersede/decide" | "/lock" => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            if crate::acl::enabled() {
                if let Err(reply) = crate::acl::authorize_post(&store.lock().unwrap(), bare, &body)
                {
                    return reply;
                }
            }
            match bare {
                "/supersede/propose" => crate::supersede::propose(store, &body),
                "/supersede/decide" => crate::supersede::decide(store, &body),
                _ => crate::supersede::lock(store, &body),
            }
        }
        "/supersede/proposals" => crate::supersede::list(store, path),

        // APPROVAL-V2 (engine-r11): owner decisions over the loopback wire,
        // each with an append-only audit row; signed mode = 403 here.
        "/supersede/apply" | "/retire" | "/prune" | "/drift/revert" => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            if crate::owner::mode() != crate::owner::Mode::Owner {
                return crate::owner::owner_only();
            }
            if crate::acl::enabled() {
                if let Err(reply) = crate::acl::authorize_post(&store.lock().unwrap(), bare, &body)
                {
                    return reply;
                }
            }
            let now = crate::supersede::now_secs();
            match bare {
                "/supersede/apply" => crate::owner::apply_at(store, &body, now),
                "/retire" => crate::owner::retire_at(store, &body, now),
                "/prune" => crate::owner::prune_at(store, &body, now),
                _ => crate::owner::revert_at(store, &body, now),
            }
        }
        "/locks" => crate::owner::locks(store, path),
        "/drift" => crate::owner::drift(store, path),

        // W1-P1 PROJECT CORE BLOCK (SUBSTRATE_BLOCKS=1; otherwise these arms
        // do not exist and the router answers 404 exactly as before).
        "/block/propose" if crate::block::enabled() => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            crate::block::propose(store, &body)
        }
        // 0013 PROJECT CORE INITIAL SETUP (W1-P1.5): additive route, exists only when
        // SUBSTRATE_BLOCKS=1 AND SUBSTRATE_BLOCK_SETUP=1; otherwise the router answers 404 exactly
        // as before.
        "/block/setup" if crate::block_setup::enabled() => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            crate::block_setup::setup(store, &body)
        }
        "/blocks" if crate::block::enabled() => crate::block::list(store, path),
        "/block/setup" if crate::block::enabled() => {
            (404, serde_json::json!({"error":"not_found"}))
        }
        p if p.starts_with("/block/") && crate::block::enabled() => crate::block::get(store, path),

        // W3-P3 PROPOSAL PLANNER (flag SUBSTRATE_PROPOSE_ROUTE=1; unset = 404).
        // /propose plans and persists, never writes a node; /propose/decide
        // needs a human signature (self-approval and replay refused), then
        // writes the ADD items through /save (idempotency key per item) and
        // applies the SUPERSEDE items with the Decider's approval.
        "/propose" if crate::propose::route_enabled() => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let ns = req.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
            let content = req.get("content").and_then(|v| v.as_str()).unwrap_or("");
            let mut cands: Vec<u64> = Vec::new();
            if !ns.is_empty() && !content.is_empty() {
                let rl = idx.read().unwrap();
                if let Some((_, ix)) = rl.as_ref() {
                    cands.extend(ix.existing_id_for(ns, content));
                    cands.extend(
                        ix.rank_scoped(content, served_weights(), ns)
                            .into_iter()
                            .take(8)
                            .map(|(id, _)| id),
                    );
                }
            }
            crate::propose::propose_at(store, &body, &cands, crate::supersede::now_secs())
        }
        "/propose/plans" if crate::propose::route_enabled() => crate::propose::list(store, path),
        "/propose/decide" if crate::propose::route_enabled() => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            let now = crate::supersede::now_secs();
            let decided = if crate::owner::mode() == crate::owner::Mode::Owner {
                crate::propose::decide_plan_owner_at(store, &body, now)
            } else {
                crate::propose::decide_plan_at(
                    store,
                    &body,
                    crate::supersede::approver_key_from_env().as_deref(),
                    now,
                )
            };
            let approved = match decided {
                Ok(a) => a,
                Err(reply) => return reply,
            };
            // MG-3: refuse BEFORE the first ADD is written (see propose::preflight_before_add).
            if let Err(reply) = crate::propose::preflight_before_add(store, &approved, now) {
                return reply;
            }
            let mut added: Vec<u64> = Vec::new();
            for (i, it) in approved.plan.items.iter().enumerate() {
                if it.op != crate::propose::Op::Add {
                    continue;
                }
                let save = serde_json::json!({
                    "namespace": approved.plan.namespace,
                    "content": it.content.clone().unwrap_or_default(),
                    "title": approved.plan.title,
                    "actor": format!("plan:{}", approved.plan.id),
                    "idempotency_key": format!("{}:{i}", approved.plan.id),
                });
                let b = save.to_string().into_bytes();
                let len = Some(b.len());
                let (c, v) = route_inner(
                    store,
                    idx,
                    "/save",
                    rebuilding,
                    &len,
                    &mut std::io::Cursor::new(b),
                    None,
                );
                match (c, v.get("id").and_then(|x| x.as_u64())) {
                    (200, Some(id)) => added.push(id),
                    _ => {
                        // MG-3: ADD items before this one were already written by /save; retire this
                        // plan's own unreferenced nodes (propose::retract_orphans) instead of leaving
                        // live orphans behind a plan stuck at `approved`.
                        let orphans =
                            crate::propose::retract_orphans(store, &approved, &added, now);
                        return (
                            c.max(500),
                            serde_json::json!({
                            "error": "plan approved but an ADD item was not written",
                            "plan_id": approved.plan.id, "item": i, "save": v, "orphans": orphans,
                            "note": "plan stays state=approved; earlier ADD nodes of this plan were retired"}),
                        );
                    }
                }
            }
            crate::propose::finish_plan(store, &approved, &added, now)
        }
        "/lock/preview" => crate::supersede::lock_preview(store, path),

        // W3-P1 PATHS + TIERS (SUBSTRATE_PATHS=1). Flag unset: this arm never
        // matches and the request falls through to the unchanged 404 below.
        p if crate::paths::is_route(p) && crate::paths::enabled() => {
            crate::paths::route(store, path)
        }

        // W3-P2 TYPED EDGES (SUBSTRATE_EDGES=1; unset = these arms never match
        // and the request falls through to the unchanged 404 below).
        // POST /link only stages a proposal; GET /edges/{id}?rel&as_of reads.
        "/link" if crate::edges::routes_enabled() => {
            let body = match crate::supersede::read_body(content_length, reader) {
                Ok(b) => b,
                Err(reply) => return reply,
            };
            crate::edges::link_at(store, &body, crate::supersede::now_secs())
        }
        p if crate::edges::is_route(p) && crate::edges::routes_enabled() => {
            crate::edges::get_route(store, path)
        }

        p if p.starts_with("/node/") => {
            let id: u64 = match p.trim_start_matches("/node/").parse() {
                Ok(v) => v,
                Err(_) => return (400, serde_json::json!({"error": "bad node id"})),
            };
            let s = store.lock().unwrap();
            match s.get_node(id) {
                Err(e) => (500, serde_json::json!({"error": e.to_string()})),
                Ok(None) => (404, serde_json::json!({"error": "no such node", "id": id})),
                Ok(Some(n))
                    if crate::acl::active()
                        .is_some_and(|r| !crate::acl::can_read_in(&s, &r, &n)) =>
                {
                    crate::acl::hidden(id)
                }
                Ok(Some(n)) => (
                    200,
                    serde_json::to_value(n).unwrap_or(serde_json::Value::Null),
                ),
            }
        }

        _ => (
            404,
            serde_json::json!({
                "error": "no such route",
                "routes": ["/alive", "/version", "/census", "/why/{id}", "/node/{id}", "/neighbors/{id}", "/query", "/embed", "POST /ingest", "POST /save", "/ingest-status", "POST /supersede/propose", "POST /supersede/decide", "GET /supersede/proposals", "POST /lock", "GET /lock/preview?node_id=N", "GET /locks", "POST /supersede/apply", "POST /retire", "POST /prune", "GET /drift", "POST /drift/revert"]
            }),
        ),
    }
}

/// HYDRATE (?hydrate=N on /query): the records of the first `n` hits, keyed by id, each what
/// /node/{id} returns at this moment, read from the store (not from the search index) under the
/// same read rule, WITHOUT the `representation` field. A record that /node would refuse (missing,
/// or hidden by the read ACL) is left out, so the caller treats it as it would a failed /node read.
/// Why: a recall that shows k records cost 1 + k requests; through a tunnel each is about 0.22 s.
/// `representation` (how the record is encoded for search) is left out because no reader of a
/// recall uses it and it was 4.1 KB of a 5.7 KB record on a live store: 30 records were 229 KB,
/// about 0.33 s of transfer through the tunnel. Every other field is exactly /node's. /node itself
/// is unchanged.
fn hydrate_hits<S>(store: &Arc<Mutex<Store>>, hits: &[(u64, S)], n: usize) -> serde_json::Value {
    let s = store.lock().unwrap();
    let mut out = serde_json::Map::new();
    for (id, _) in hits.iter().take(n) {
        if let Ok(Some(node)) = s.get_node(*id) {
            if crate::acl::active().is_some_and(|r| !crate::acl::can_read_in(&s, &r, &node)) {
                continue;
            }
            let mut v = serde_json::to_value(node).unwrap_or(serde_json::Value::Null);
            if let Some(obj) = v.as_object_mut() {
                obj.remove("representation");
            }
            out.insert(id.to_string(), v);
        }
    }
    serde_json::Value::Object(out)
}

/// Minimal percent-decoding for querystring values (V2 /query route). Handles
/// + as space and %XX hex escapes; anything malformed passes through as-is.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if bytes.len() - i >= 3 => {
                let hex = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    }
                };
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(h), Some(l)) if i + 2 < bytes.len() => {
                        out.push(h * 16 + l);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// delta-write: POST /ingest -- the serving engine accepts new memories itself, so V2 is the ONLY store
// anything writes.
//
// WHY IN-PROCESS: the native floor is single-writer (augmemdb.rs header: "an
// open truncates any tail another handle may still be staging"), and the
// serving process already holds the store open read-write. A second writing
// process (the nightly v2fresh CLI ingest) can only run on a COPY, which is
// exactly why V2 froze when that nightly gate failed. /relations-load (above)
// is the precedent: a write into the served store from the serving process.
//
// PIPELINE, and which locks each stage takes:
//   1. read + validate the body          no lock          (bounded: MAX_INGEST_BODY)
//   2. prepare rows (class, title, ...)  no lock          (ingest::prepare_live -- the
//                                                          SAME decisions ingest_jsonl makes)
//   3. encode missing vectors            no store lock    (a SEPARATE reniced encoder
//                                                          child; era asserted == index era)
//   4. mint ids + put + ONE delta commit store lock, per bounded batch (INGEST_BATCH rows)
//   5. append to the served index        index write lock (O(new rows); falls back to the
//                                                          existing rebuild-on-drift if refused)
// A single INGEST_LOCK serialises whole requests, so ids are minted in order
// and the index append always sees ids above everything it holds.
//
// ATOMICITY PER BATCH: a batch is visible only after its delta commit's fsync.
// On any error inside stage 4 the store is reverted to its last seal
// (Store::discard_staged) before the lock is released, so a reader never sees
// a half-written batch and a crash leaves an unacked tail that the next open
// truncates.
// ---------------------------------------------------------------------------

/// Max request body for /ingest (bytes). Over this: 413.
const MAX_INGEST_BODY: usize = 8 * 1024 * 1024;
/// Max rows per request. Over this: 413 (callers split; v2save/replay do).
const MAX_INGEST_ROWS: usize = 2_000;
/// Rows per store-lock hold (one delta commit each). Bounds lock hold time so
/// /query is never starved by a large request.
const INGEST_BATCH: usize = 64;
/// Delta-directory entries before a commit re-bases with a full chain.
const MAX_DELTA_ENTRIES: usize = 50_000;

static INGEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static INGEST_ENCODER: OnceLock<
    Mutex<Option<(crate::encode::EraId, Box<dyn crate::encode::Encoder>)>>,
> = OnceLock::new();
static CLASS_TABLE: OnceLock<Result<crate::ingest::ClassTable, String>> = OnceLock::new();
static SELECT_POLICY: OnceLock<Result<crate::ingest::SelectPolicy, String>> = OnceLock::new();

/// The v2 selection policy (generated from v2delta/select_delta.py). FAIL
/// CLOSED: no readable policy = every /ingest is refused (the writer spools),
/// never "admit everything". SUBSTRATE_INGEST_SELECT overrides the path;
/// the literal value `off` disables filtering (lab only).
fn select_policy() -> Result<Option<&'static crate::ingest::SelectPolicy>, String> {
    let path = std::env::var("SUBSTRATE_INGEST_SELECT")
        .unwrap_or_else(|_| "/etc/augmem/select.conf".into());
    if path == "off" {
        return Ok(None);
    }
    let r = SELECT_POLICY.get_or_init(|| {
        let src = read_wire_config_utf8_nofollow(&path)?;
        crate::ingest::SelectPolicy::parse(&src)
    });
    r.as_ref().map(Some).map_err(|e| e.clone())
}

/// The class table the live path classifies with: SUBSTRATE_INGEST_CONF, else
/// the same default path the CLI `ingest` command reads. Loaded once; a parse
/// error refuses every /ingest (never a silent default class).
fn class_table() -> Result<&'static crate::ingest::ClassTable, String> {
    let r = CLASS_TABLE.get_or_init(|| {
        let p = std::env::var("SUBSTRATE_INGEST_CONF")
            .unwrap_or_else(|_| "/var/lib/augmem/base/infra/recall-class/classes.conf".into());
        let src = read_wire_config_utf8_nofollow(&p)?;
        crate::ingest::ClassTable::parse(&src)
    });
    r.as_ref().map_err(|e| e.clone())
}

/// Parse Content-Length out of the header block (case-insensitive). The
/// header drain in handle() is bounded; this re-reads the block it consumed.
fn content_length(headers: &str) -> Option<usize> {
    let mut found: Option<usize> = None;
    for l in headers.split('\n') {
        let l = l.strip_suffix('\r').unwrap_or(l);
        if let Some((k, v)) = l.split_once(':') {
            if k.is_empty() || k.contains([' ', '\t']) {
                return None;
            }
            if k.eq_ignore_ascii_case("content-length") {
                if found.is_some() {
                    return None; // reject duplicate Content-Length headers
                }
                let val = v.trim_matches(|c| c == ' ' || c == '\t');
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                found = val.parse().ok();
            }
        }
    }
    found
}

/// Bounded header drain that ALSO returns the header text (for /ingest's
/// Content-Length). Same limits and errors as `drain_headers`.
fn drain_headers_keep<R: BufRead>(reader: &mut R) -> Result<String, HeaderError> {
    let mut used = 0usize;
    let mut count = 0usize;
    let mut all = String::new();
    loop {
        let mut line = String::new();
        let n = (&mut *reader)
            .take((MAX_HEADER_BYTES - used + 1) as u64)
            .read_line(&mut line)?;
        if n == 0 {
            return Err(HeaderError::Incomplete);
        }
        if n > MAX_HEADER_BYTES - used {
            return Err(HeaderError::TooLarge);
        }
        if !line.ends_with('\n') {
            return Err(HeaderError::Incomplete);
        }
        used += n;
        if line == "\r\n" || line == "\n" {
            return Ok(all);
        }
        let raw_line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line.as_str());
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            return Err(HeaderError::Incomplete);
        }
        if raw_line
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(HeaderError::Incomplete);
        }
        if let Some((name, _)) = raw_line.split_once(':') {
            if name.is_empty() || name.contains([' ', '\t']) {
                return Err(HeaderError::Incomplete);
            }
        }
        count += 1;
        if count > MAX_HEADER_COUNT {
            return Err(HeaderError::TooMany);
        }
        all.push_str(&line);
    }
}

/// Read exactly `len` body bytes (the 5 s inactivity timeout still applies).
fn read_body<R: Read>(reader: &mut R, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn ingest_encode(
    era: &crate::encode::EncoderEra,
    era_id: crate::encode::EraId,
    texts: &[&str],
) -> Result<Vec<crate::encode::Representation>, String> {
    let cell = INGEST_ENCODER.get_or_init(|| Mutex::new(None));
    let producer = format!("augmem/{} wire-ingest", env!("CARGO_PKG_VERSION"));
    let choice = crate::encode::choice_for_era(era);
    let attempt = |reopen: bool| -> Result<Vec<crate::encode::Representation>, String> {
        let mut g = cell
            .lock()
            .map_err(|_| "ingest encoder poisoned".to_string())?;
        if reopen {
            *g = None;
        }
        if g.as_ref().map(|(e, _)| *e != era_id).unwrap_or(true) {
            let enc = crate::encode::open_encoder_for_ingest(
                choice,
                &producer,
                &crate::encode::now_utc(),
            )
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no encoder for the store's era".to_string())?;
            if enc.era_id() != era_id {
                return Err(format!(
                    "ingest encoder mints era {} but the served index is era {} -- refusing to write a vector from another geometry",
                    enc.era_id(),
                    era_id
                ));
            }
            *g = Some((era_id, enc));
        }
        let (_, enc) = g.as_mut().expect("set above");
        let reps = enc.encode(texts).map_err(|e| e.to_string())?;
        if reps.len() != texts.len() {
            return Err(format!(
                "encoder returned {} vectors for {} texts",
                reps.len(),
                texts.len()
            ));
        }
        for r in &reps {
            if r.era() != era_id {
                return Err(format!("vector era {} != index era {}", r.era(), era_id));
            }
            quarantine_check(&r.to_f32(), r.dim())?;
        }
        Ok(reps)
    };
    attempt(false).or_else(|_| attempt(true))
}

/// The /ingest handler. Returns (status, json). See the block comment above.
fn ingest_route(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<std::sync::RwLock<Option<Served>>>,
    rebuilding: &std::sync::atomic::AtomicBool,
    body: &[u8],
    dedupe: bool,
) -> (u16, serde_json::Value) {
    let t0 = std::time::Instant::now();
    let jsonl = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => return (400, serde_json::json!({"error": "body is not UTF-8"})),
    };
    let nonblank = jsonl.lines().filter(|l| !l.trim().is_empty()).count();
    if nonblank == 0 {
        return (
            400,
            serde_json::json!({"error": "empty body: send JSONL rows {id,namespace,content,importance,actor,source[,type]}"}),
        );
    }
    if nonblank > MAX_INGEST_ROWS {
        return (
            413,
            serde_json::json!({"error": "too many rows", "max_rows": MAX_INGEST_ROWS, "got": nonblank}),
        );
    }
    if crate::twin::link_enabled() {
        return (
            500,
            serde_json::json!({"error": "SUBSTRATE_TWIN_LINK is on: twin stamping is offline-ingest only; refusing live writes rather than diverging"}),
        );
    }
    let select = match select_policy() {
        Ok(s) => s,
        Err(e) => {
            return (
                500,
                serde_json::json!({"error": format!("select policy: {e}")}),
            )
        }
    };
    let table = match class_table() {
        Ok(t) => t,
        Err(e) => {
            return (
                500,
                serde_json::json!({"error": format!("class table: {e}")}),
            )
        }
    };
    // The era is the SERVED INDEX's era. No index yet (cold boot) = refuse:
    // the dense lane's geometry is unknown, and guessing it is how two eras
    // end up in one store.
    let era_id = match idx.read().unwrap().as_ref().and_then(|(_, ix)| ix.era()) {
        Some(e) => e,
        None => {
            return (
                503,
                serde_json::json!({"error": "index warming up (era unknown); retry", "retry_after_s": 30}),
            )
        }
    };
    let era = match era_cached(store, era_id) {
        Ok(e) => e,
        Err(e) => return (500, serde_json::json!({"error": e})),
    };
    let recipe = crate::encode::EncoderEra::recipe_from_env();
    if era.text_recipe != recipe {
        return (
            500,
            serde_json::json!({"error": format!(
            "SUBSTRATE_TEXT_RECIPE resolves to {recipe:?} but the store's era was minted with {:?}; refusing",
            era.text_recipe)}),
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let _serial = INGEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (prepared, mut skipped) = crate::ingest::prepare_live(table, select, jsonl, recipe, now);
    let mut duplicates: Vec<serde_json::Value> = Vec::new();
    let prepared: Vec<crate::ingest::PreparedRow> = if dedupe {
        // Within the batch: the same (namespace, content) twice -> keep the
        // row with the highest source id (v2fresh select's "newest wins").
        let mut best: std::collections::HashMap<[u8; 32], usize> = std::collections::HashMap::new();
        for (i, r) in prepared.iter().enumerate() {
            let k = crate::index::conversation_content_key(
                &r.node.namespace,
                &r.node.content_hash,
                r.node.conversation.as_ref(),
            );
            match best.get(&k) {
                Some(&j) if prepared[j].source_id >= r.source_id => {}
                _ => {
                    best.insert(k, i);
                }
            }
        }
        let keep: std::collections::HashSet<usize> = best.values().copied().collect();
        let rl = idx.read().unwrap();
        let ix = rl.as_ref().map(|(_, ix)| ix);
        let mut out = Vec::new();
        for (i, r) in prepared.into_iter().enumerate() {
            if !keep.contains(&i) {
                skipped.push((
                    r.line_no,
                    Some(r.source_id),
                    crate::ingest::RowSkip::Refused(
                        "duplicate within batch (newer row kept)".into(),
                    ),
                ));
                continue;
            }
            if let Some(id) = ix.and_then(|ix| {
                ix.existing_conversation_id_for(
                    &r.node.namespace,
                    &r.node.content,
                    r.node.conversation.as_ref(),
                )
            }) {
                duplicates.push(
                    serde_json::json!({"line": r.line_no, "source_id": r.source_id, "v2_id": id}),
                );
                continue;
            }
            out.push(r);
        }
        out
    } else {
        prepared
    };
    let t_prep = t0.elapsed().as_secs_f64();

    let mut written: Vec<serde_json::Value> = Vec::new();
    let mut appended = 0usize;
    let mut append_fallback: Option<String> = None;
    let mut enc_secs = 0.0f64;
    let mut store_secs = 0.0f64;
    let mut max_lock_ms = 0.0f64;
    let mut it = prepared.into_iter().peekable();
    while it.peek().is_some() {
        let mut batch: Vec<crate::ingest::PreparedRow> = it.by_ref().take(INGEST_BATCH).collect();
        // ---- 3. encode, no store lock
        let te = std::time::Instant::now();
        let texts: Vec<&str> = batch.iter().map(|r| r.doc_text.as_str()).collect();
        let reps = match ingest_encode(&era, era_id, &texts) {
            Ok(r) => r,
            Err(e) => {
                return (
                    500,
                    serde_json::json!({
                    "error": format!("encode failed: {e}"),
                    "written_before_failure": written,
                    "note": "rows listed in written_before_failure ARE committed; resend only the rest"}),
                );
            }
        };
        enc_secs += te.elapsed().as_secs_f64();
        for (r, rep) in batch.iter_mut().zip(reps) {
            r.node.representation = Some(rep);
        }
        // ---- 4+5. commit, then append to the served index, BOTH under the
        // store lock. Appending after releasing the store lock leaves a window
        // in which a concurrent /query sees the stamp drift and starts a full
        // Index::build (~2 min holding the store lock). The index write lock is
        // taken with try_write (never blocks): store -> idx is the same order
        // the rebuild path uses, and a try can never deadlock against a reader
        // that wants the store. If the index stays busy (> ~2 s of readers),
        // the batch is still committed and the next /query rebuilds over it.
        let snap = if append_fallback.is_none() {
            let rl = idx.read().unwrap();
            match rl.as_ref() {
                Some((_, ix)) if ix.needs_mmr_intern() => Some(ix.mmr_intern_snapshot()),
                _ => None,
            }
        } else {
            None
        };
        let ts = std::time::Instant::now();
        let committed = {
            let mut st = store.lock().unwrap();
            let h0 = std::time::Instant::now();
            let _ = st.refresh();
            let pre = st.change_stamp().unwrap_or(0);
            let r = crate::ingest::commit_prepared(&mut st, batch, MAX_DELTA_ENTRIES);
            let r = match r {
                Ok(rows) => {
                    let stamp = st.change_stamp().unwrap_or(0);
                    if append_fallback.is_none() {
                        if rebuilding.load(std::sync::atomic::Ordering::Acquire) {
                            append_fallback =
                                Some("a rebuild is in flight; it will pick these rows up".into());
                        } else {
                            let nodes: Vec<crate::node::Node> =
                                rows.iter().map(|(_, _, n)| n.clone()).collect();
                            let mut wl = None;
                            for _ in 0..200 {
                                if let Ok(g) = idx.try_write() {
                                    wl = Some(g);
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                            match wl {
                                None => append_fallback = Some(
                                    "served index busy > 2 s; next /query rebuilds over these rows"
                                        .into(),
                                ),
                                Some(mut wl) => match wl.as_mut() {
                                    // APPEND ONLY ONTO AN EXACTLY-CURRENT INDEX.
                                    Some((st_stamp, _)) if *st_stamp != pre => {
                                        append_fallback = Some(format!(
                                            "served index stamp {} != pre-commit stamp {}; rebuild will cover these rows",
                                            st_stamp, pre
                                        ));
                                    }
                                    Some((st_stamp, ix)) => {
                                        if let Some(m) = snap {
                                            let _ = ix.install_mmr_intern(m);
                                        }
                                        match ix.append_live_nodes(&nodes) {
                                            Ok(n) => {
                                                appended += n;
                                                *st_stamp = stamp;
                                            }
                                            Err(e) => append_fallback = Some(e),
                                        }
                                    }
                                    None => append_fallback = Some("no served index".into()),
                                },
                            }
                        }
                    }
                    Ok(rows)
                }
                Err(e) => {
                    let d = st.discard_staged();
                    Err(format!(
                        "{e}; store reverted to last seal: {:?}",
                        d.err().map(|x| x.to_string())
                    ))
                }
            };
            let held = h0.elapsed().as_secs_f64() * 1000.0;
            if held > max_lock_ms {
                max_lock_ms = held;
            }
            r
        };
        store_secs += ts.elapsed().as_secs_f64();
        let rows = match committed {
            Ok(v) => v,
            Err(e) => {
                return (
                    500,
                    serde_json::json!({
                    "error": format!("commit failed: {e}"),
                    "written_before_failure": written,
                    "note": "rows listed in written_before_failure ARE committed; resend only the rest"}),
                );
            }
        };
        for (ln, sid, n) in rows {
            written.push(serde_json::json!({"line": ln, "source_id": sid, "v2_id": n.id, "namespace": n.namespace}));
        }
    }
    let skipped_json: Vec<serde_json::Value> = skipped
        .iter()
        .map(|(ln, sid, why)| serde_json::json!({"line": ln, "source_id": sid, "reason": format!("{why:?}")}))
        .collect();
    if append_fallback.is_some() {
        fresh_poke();
    } // L20: rows committed but not appended: wake the freshness pump (tail catch-up / blocked-tail rebuild)
    (
        200,
        serde_json::json!({
            "written": written,
            "skipped": skipped_json,
            "n_written": written.len(),
            "n_skipped": skipped_json.len(),
            "duplicates": duplicates,
            "queryable": if append_fallback.is_none() { "now (live index append)" } else { "after the background rebuild (next /query triggers it)" },
            "append_fallback_reason": append_fallback,
            "commit_stamp": store.try_lock().ok().and_then(|g| g.change_stamp().ok()).or_else(committed_seen), // upper bound: >= this request's last commit
            "index_rows_appended": appended,
            "era": era_id.to_string(),
            "timing": {
                "total_s": t0.elapsed().as_secs_f64(),
                "prepare_s": t_prep,
                "encode_s": enc_secs,
                "store_s": store_secs,
                "max_store_lock_ms": max_lock_ms,
            },
        }),
    )
}

fn respond(stream: &mut TcpStream, code: u16, body: &serde_json::Value) -> std::io::Result<()> {
    respond_to(stream, code, body)
}

fn respond_to<W: std::io::Write>(
    stream: &mut W,
    code: u16,
    body: &serde_json::Value,
) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(body).unwrap_or_else(|_| "{}".into());
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        499 => "Client Closed Request",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    write!(
        stream,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{text}",
        text.len(), response_extra_headers(code, body)
    )?;
    stream.flush()
}

#[cfg(all(test, unix))]
mod relations_fence_tests {
    use super::fenced_file;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    // NATIVE-RELATIONS-FENCE: 11 cases on a REAL synthetic filesystem (regular,
    // nested, internal link must be admitted; outside, prefix-sibling, ../ traversal, file symlink,
    // dir symlink, missing, directory, dangling must be refused), plus returned-path and TOCTOU-
    // documentation checks.
    struct Lab(PathBuf);
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn lab(tag: &str) -> (Lab, PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("wire1-fence-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("lab");
        std::fs::create_dir_all(root.join("nested")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::create_dir_all(base.join("lab-sibling")).unwrap();
        for f in [
            root.join("good"),
            root.join("nested/good"),
            base.join("outside/edges"),
            base.join("lab-sibling/edges"),
        ] {
            std::fs::write(&f, b"CONTROL-ONLY-NO-RELATION-DATA").unwrap();
        }
        symlink(root.join("good"), root.join("inside-link")).unwrap();
        symlink(base.join("outside/edges"), root.join("outside-link")).unwrap();
        symlink(base.join("outside"), root.join("outside-dir")).unwrap();
        symlink(base.join("missing"), root.join("dangling")).unwrap();
        (Lab(base.clone()), base, root)
    }
    /// admitted == fenced_file Ok AND the returned path is readable
    fn reads(root: &Path, file: &str) -> bool {
        fenced_file(root, file).and_then(std::fs::read).is_ok()
    }
    #[test]
    fn controls_admitted() {
        let (_g, _b, root) = lab("ok");
        for f in ["good", "nested/good", "inside-link"] {
            assert!(
                reads(&root, root.join(f).to_str().unwrap()),
                "{f} must be admitted"
            );
        }
    }
    #[test]
    fn outside_and_sibling_refused() {
        let (_g, base, root) = lab("out");
        assert!(!reads(&root, base.join("outside/edges").to_str().unwrap()));
        assert!(!reads(
            &root,
            base.join("lab-sibling/edges").to_str().unwrap()
        ));
    }
    #[test]
    fn parent_traversal_refused() {
        let (_g, _b, root) = lab("dotdot");
        let p = format!("{}/../outside/edges", root.display());
        assert!(!reads(&root, &p));
    }
    #[test]
    fn external_file_symlink_refused() {
        let (_g, _b, root) = lab("flink");
        assert!(!reads(&root, root.join("outside-link").to_str().unwrap()));
    }
    #[test]
    fn external_dir_symlink_refused() {
        let (_g, _b, root) = lab("dlink");
        assert!(!reads(
            &root,
            root.join("outside-dir/edges").to_str().unwrap()
        ));
    }
    #[test]
    fn missing_directory_dangling_refused() {
        let (_g, _b, root) = lab("miss");
        assert!(!reads(&root, root.join("absent").to_str().unwrap()));
        assert!(!reads(&root, root.join("nested").to_str().unwrap()));
        assert!(!reads(&root, root.join("dangling").to_str().unwrap()));
    }
    #[test]
    fn returns_the_canonical_path_not_the_input() {
        let (_g, _b, root) = lab("canon");
        let got = fenced_file(&root, root.join("inside-link").to_str().unwrap()).unwrap();
        assert_eq!(got, root.canonicalize().unwrap().join("good"));
        let dotted = format!("{}/nested/../good", root.display());
        let got2 = fenced_file(&root, &dotted).unwrap();
        assert_eq!(got2, root.canonicalize().unwrap().join("good"));
    }
    #[test]
    fn symlinked_root_is_canonicalised_too() {
        // root itself reached through a symlink: both sides canonicalise, so
        // admission is by real location, not by spelling.
        let (_g, base, root) = lab("rootlink");
        let alias = base.join("lab-alias");
        symlink(&root, &alias).unwrap();
        assert!(reads(&alias, root.join("good").to_str().unwrap()));
        assert!(reads(&root, alias.join("good").to_str().unwrap()));
        assert!(!reads(&alias, base.join("outside/edges").to_str().unwrap()));
    }
}

#[cfg(test)]
mod header_frame_tests {
    use super::{drain_headers, HeaderError, MAX_HEADER_BYTES, MAX_HEADER_COUNT};
    use std::io::Cursor;
    // NATIVE-HEADER-FRAME: 8 frozen cases (as Cursor fixtures) plus error-class,
    // CRLF/LF-mix and leftover-bytes checks.
    fn run(text: &str) -> Result<(), HeaderError> {
        drain_headers(&mut Cursor::new(text.as_bytes().to_vec()))
    }
    #[test]
    fn limits_are_the_proposed_ones() {
        assert_eq!(MAX_HEADER_BYTES, 32768);
        assert_eq!(MAX_HEADER_COUNT, 100);
    }
    #[test]
    fn empty_block_ok() {
        assert!(run("\r\n").is_ok());
        assert!(run("\n").is_ok());
    }
    #[test]
    fn normal_block_ok() {
        assert!(run("Host: localhost\r\nAccept: application/json\r\n\r\n").is_ok());
    }
    #[test]
    fn mixed_crlf_lf_ok() {
        assert!(run("A: 1\nB: 2\r\nC: 3\n\r\n").is_ok());
    }
    #[test]
    fn hundred_lf_headers_ok() {
        assert!(run(&("X: y\n".repeat(100) + "\n")).is_ok());
    }
    #[test]
    fn hundred_one_rejected_431() {
        assert!(matches!(
            run(&("X: y\n".repeat(101) + "\n")),
            Err(HeaderError::TooMany)
        ));
    }
    #[test]
    fn oversized_line_rejected_431() {
        let t = format!("X: {}\r\n\r\n", "a".repeat(32768));
        assert!(matches!(run(&t), Err(HeaderError::TooLarge)));
    }
    #[test]
    fn oversized_total_rejected_431() {
        // The 101st line trips the COUNT limit first (TooMany) long before the byte total; both are
        // the 431 class.
        let t = "X: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"
            .repeat(600)
            + "\r\n";
        assert!(matches!(run(&t), Err(HeaderError::TooMany)));
    }
    #[test]
    fn byte_total_trips_with_few_headers() {
        // 90 lines x 400 B = 36000 B > 32768, count stays under 100 -> the
        // running-total check (TooLarge) is what rejects it.
        let t = format!("X: {}\r\n", "a".repeat(394)).repeat(90) + "\r\n";
        assert!(matches!(run(&t), Err(HeaderError::TooLarge)));
    }
    #[test]
    fn unterminated_line_rejected_400() {
        assert!(matches!(run("X: y"), Err(HeaderError::Incomplete)));
    }
    #[test]
    fn eof_before_blank_rejected_400() {
        assert!(matches!(run("X: y\r\n"), Err(HeaderError::Incomplete)));
        assert!(matches!(run(""), Err(HeaderError::Incomplete)));
    }
    #[test]
    fn exactly_at_byte_budget_ok_one_over_rejected() {
        // total = header line + "\r\n" terminator; budget counts both.
        let line_ok = format!("X: {}\r\n", "a".repeat(MAX_HEADER_BYTES - 2 - 3 - 2));
        assert_eq!(line_ok.len() + 2, MAX_HEADER_BYTES);
        assert!(run(&(line_ok.clone() + "\r\n")).is_ok());
        let line_over = format!("X: {}\r\n", "a".repeat(MAX_HEADER_BYTES - 2 - 3 - 2 + 1));
        assert!(matches!(
            run(&(line_over + "\r\n")),
            Err(HeaderError::TooLarge)
        ));
    }
    #[test]
    fn body_bytes_after_terminator_are_left_unread() {
        let mut c = Cursor::new(b"A: 1\r\n\r\n{\"body\":1}".to_vec());
        assert!(drain_headers(&mut c).is_ok());
        assert_eq!(c.position(), 8);
    }
}

#[cfg(test)]
mod request_line_tests {
    use super::parse_request_line;
    // NATIVE-REQUEST-LINE: 8 frozen cases, plus a few tokenization-compat extras.
    // Valid lines must return the identical (method, target) the old two-field parser returned.
    #[test]
    fn valid_get_http11() {
        assert_eq!(
            parse_request_line("GET /alive HTTP/1.1\r\n"),
            Some(("GET", "/alive"))
        );
    }
    #[test]
    fn valid_get_http10_with_query() {
        assert_eq!(
            parse_request_line("GET /query?q=hello HTTP/1.0\r\n"),
            Some(("GET", "/query?q=hello"))
        );
    }
    #[test]
    fn valid_post_http11() {
        assert_eq!(
            parse_request_line("POST /relations-load HTTP/1.1\r\n"),
            Some(("POST", "/relations-load"))
        );
    }
    #[test]
    fn valid_bare_lf_and_tabs() {
        assert_eq!(
            parse_request_line("GET /alive HTTP/1.1\n"),
            Some(("GET", "/alive"))
        );
        assert_eq!(
            parse_request_line("GET\t/alive\tHTTP/1.1\r\n"),
            Some(("GET", "/alive"))
        );
    }
    #[test]
    fn missing_version_rejected() {
        assert_eq!(parse_request_line("GET /alive\r\n"), None);
    }
    #[test]
    fn wrong_version_rejected() {
        assert_eq!(parse_request_line("GET /alive HTTP/9.9\r\n"), None);
        assert_eq!(parse_request_line("GET /alive http/1.1\r\n"), None);
        assert_eq!(parse_request_line("GET /alive HTTP/2\r\n"), None);
    }
    #[test]
    fn extra_field_rejected() {
        assert_eq!(parse_request_line("GET /alive HTTP/1.1 extra\r\n"), None);
    }
    #[test]
    fn missing_target_rejected() {
        assert_eq!(parse_request_line("GET\r\n"), None);
        assert_eq!(parse_request_line("GET HTTP/1.1\r\n"), None);
    }
    #[test]
    fn empty_and_blank_rejected() {
        assert_eq!(parse_request_line(""), None);
        assert_eq!(parse_request_line("\r\n"), None);
        assert_eq!(parse_request_line("   \r\n"), None);
    }
}

#[cfg(test)]
mod percent_decode_tests {
    use super::percent_decode;
    // NATIVE-URL-DECODE-01: "query%A"-class inputs panicked in ISOLATED extraction of this function
    // (bytes[i+2] evaluated before the inner bound guard) — never sent to the live endpoint; no
    // whole-engine or deployed- binary crash was observed. Guard = bytes.len() - i >= 3.
    #[test]
    fn plain() {
        assert_eq!(percent_decode("hello"), "hello");
    }
    #[test]
    fn plus() {
        assert_eq!(percent_decode("a+b"), "a b");
    }
    #[test]
    fn space() {
        assert_eq!(percent_decode("a%20b"), "a b");
    }
    #[test]
    fn unicode() {
        assert_eq!(percent_decode("%CE%94"), "\u{394}");
    }
    #[test]
    fn bare_percent() {
        assert_eq!(percent_decode("%"), "%");
    }
    #[test]
    fn one_hex() {
        assert_eq!(percent_decode("%A"), "%A");
    } // PANICKED before fix
    #[test]
    fn one_nonhex() {
        assert_eq!(percent_decode("%G"), "%G");
    } // PANICKED before fix
    #[test]
    fn tail_hex() {
        assert_eq!(percent_decode("query%A"), "query%A");
    } // PANICKED before fix
    #[test]
    fn tail_partial() {
        assert_eq!(percent_decode("a%2"), "a%2");
    }
    #[test]
    fn bad_pair() {
        assert_eq!(percent_decode("a%ZZb"), "a%ZZb");
    }
    #[test]
    fn nested_percent() {
        assert_eq!(percent_decode("a%%20b"), "a% b");
    }
    #[test]
    fn encoded_plus() {
        assert_eq!(percent_decode("a%2Bb"), "a+b");
    }
    #[test]
    fn empty() {
        assert_eq!(percent_decode(""), "");
    }
}

#[cfg(test)]
mod encoder_retry_tests {
    use super::{encode_with_retry_in, Mutex};

    #[test]
    fn prepared_document_encoding_does_not_apply_query_recipe() {
        let era = fake_era();
        let cell: Cell = Mutex::new(None);
        let open = || Ok(nomic_fake("text-shape"));
        let doc = crate::encode::EncoderEra::doc_text("Title", "project/a", "body");
        let (_, doc_vec) = super::encode_prepared_with_retry_in(&cell, era, &doc, &open).unwrap();
        let (_, query_vec) = encode_with_retry_in(&cell, era, &doc, &open).unwrap();
        assert!((doc_vec[0] / doc_vec[1] - doc.len() as f32).abs() < 0.001);
        let query_len = crate::encode::EncoderEra::query_text(&doc).len();
        assert!((query_vec[0] / query_vec[1] - query_len as f32).abs() < 0.001);
        assert_ne!(
            doc.len(),
            query_len,
            "the fixture distinguishes the two recipes"
        );
    }

    // ---- ENC1 item 9: bounded reopen of the resident encoder ----
    // Real NomicChild over OS pipes to a protocol fake (NOT a model).
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn nomic_fake(mode: &str) -> Box<dyn crate::encode::Encoder> {
        let mut c = std::process::Command::new("python3");
        c.arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/fake_nomic_child.py"
        ))
        .arg(mode);
        Box::new(crate::encode::NomicChild::spawn_for_test(c, 2).expect("fake child"))
    }
    fn fake_era() -> crate::encode::EraId {
        nomic_fake("ordered").era_id()
    }
    type Cell = Mutex<Option<(crate::encode::EraId, Box<dyn crate::encode::Encoder>)>>;

    /// A cached encoder whose stream is quarantined/misaligned (first reply
    /// carries the wrong id) must NOT strand /query: the next call drops it,
    /// reopens a healthy one and answers; later calls reuse the warm encoder.
    #[test]
    fn quarantined_cached_encoder_reopens_instead_of_staying_failed() {
        let era = fake_era();
        let cell: Cell = Mutex::new(Some((era, nomic_fake("wrongid"))));
        let opens = AtomicUsize::new(0);
        let open = || {
            opens.fetch_add(1, Ordering::SeqCst);
            Ok(nomic_fake("ordered"))
        };
        let (used, v) = encode_with_retry_in(&cell, era, "first", &open).expect("must self-heal");
        assert_eq!(used, era);
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|x| x.is_finite()));
        assert_eq!(opens.load(Ordering::SeqCst), 1, "exactly one reopen");
        // warm reuse: no further open
        encode_with_retry_in(&cell, era, "second", &open).expect("warm");
        assert_eq!(opens.load(Ordering::SeqCst), 1, "healthy encoder is reused");
    }

    /// Control: WITHOUT the retry/reopen (the pre-b5b6a39 /query shape: use the
    /// cached encoder directly) the poisoned encoder fails every later call.
    #[test]
    fn control_cached_poisoned_encoder_without_reopen_stays_failed() {
        let mut enc = nomic_fake("wrongid");
        assert!(enc.encode(&["search_query: first"]).is_err());
        assert!(
            enc.encode(&["search_query: first"]).is_err(),
            "quarantine persists"
        );
        assert!(enc.encode(&["search_query: first"]).is_err());
    }

    /// Bounded: a reopen that is ALSO broken gives an error after exactly one
    /// reopen, never a loop.
    #[test]
    fn persistent_failure_reopens_once_then_errors() {
        let era = fake_era();
        let cell: Cell = Mutex::new(Some((era, nomic_fake("wrongid"))));
        let opens = AtomicUsize::new(0);
        let open = || {
            opens.fetch_add(1, Ordering::SeqCst);
            Ok(nomic_fake("wrongid"))
        };
        assert!(encode_with_retry_in(&cell, era, "first", &open).is_err());
        assert_eq!(opens.load(Ordering::SeqCst), 1);
    }

    /// Era check is preserved: a reopened encoder of another era is refused,
    /// and no encode call is made on it.
    #[test]
    fn reopened_encoder_of_wrong_era_is_refused() {
        let era = fake_era();
        let cell: Cell = Mutex::new(None);
        let open = || Ok(nomic_fake("ordered"));
        let want = crate::encode::EraId([0xAB; 8]); // != the fake's era
        let r = encode_with_retry_in(&cell, want, "first", &open);
        assert!(r.unwrap_err().contains("refusing to blend"));
        assert!(
            cell.lock().unwrap().is_none(),
            "wrong-era encoder must not be cached"
        );
    }

    /// No self-deadlock: the helper takes the cache lock itself, so a caller
    /// must not hold it. Two sequential calls on one cell complete.
    #[test]
    fn helper_releases_cache_lock_between_calls() {
        let era = fake_era();
        let cell: Cell = Mutex::new(None);
        let open = || Ok(nomic_fake("ordered"));
        encode_with_retry_in(&cell, era, "first", &open).unwrap();
        assert!(cell.try_lock().is_ok(), "lock released after the call");
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::quarantine_check;

    #[test]
    fn good_vector_passes() {
        let v = vec![0.1, -0.2, 0.3];
        assert!(quarantine_check(&v, 3).is_ok());
    }
    #[test]
    fn nan_refused() {
        let v = vec![0.1, f32::NAN, 0.3];
        let e = quarantine_check(&v, 3).unwrap_err();
        assert!(e.contains("non_finite=true"), "{e}");
    }
    #[test]
    fn inf_refused() {
        let v = vec![f32::INFINITY, 0.2];
        assert!(quarantine_check(&v, 2).is_err());
    }
    #[test]
    fn zero_vector_refused() {
        let v = vec![0.0; 768];
        let e = quarantine_check(&v, 768).unwrap_err();
        assert!(e.contains("zero_norm=true"), "{e}");
    }
    #[test]
    fn dim_mismatch_refused() {
        let v = vec![0.1; 512];
        let e = quarantine_check(&v, 768).unwrap_err();
        assert!(e.contains("expected 768"), "{e}");
    }
    #[test]
    fn empty_refused() {
        // empty vector = encoder produced nothing; refuse rather than blend
        assert!(quarantine_check(&[], 768).is_err());
    }
}

// ── CHANNELS: fleet group-chat fabric ───────────────── One Channels registry per process. Root:
// SUBSTRATE_CHANNELS_DIR (default legacy channels path — the live dir, so
// the live unit needs no env change; lab servers set it to a scratch dir for isolation).

fn channels_dir() -> std::path::PathBuf {
    std::env::var("SUBSTRATE_CHANNELS_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(concat!("/var/lib/augmem/base/infra/sub", "strate/channels"))
        })
}

fn channels_registry() -> &'static crate::channels::Channels {
    static REG: std::sync::OnceLock<crate::channels::Channels> = std::sync::OnceLock::new();
    REG.get_or_init(|| match crate::channels::Channels::open(channels_dir()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("augmem: channels open FAILED ({e}) — channel routes will 500");
            // A failed open must not panic the server; use a path that will
            // keep failing per-request instead.
            crate::channels::Channels::open(std::path::PathBuf::from("/dev/null")).unwrap()
        }
    })
}

const MAX_CHANNEL_BODY: usize = 16 * 1024;

fn channels_route(
    bare: &str,
    full_path: &str,
    method: &str,
    content_length: Option<usize>,
    reader: &mut dyn std::io::BufRead,
) -> (u16, serde_json::Value) {
    let ch = channels_registry();
    if bare == "/channels" {
        if method != "GET" {
            return (405, serde_json::json!({"error": "GET only for /channels"}));
        }
        return (200, serde_json::json!({"channels": ch.list()}));
    }
    let name = bare.trim_start_matches("/channel/");
    if method == "POST" {
        let Some(len) = content_length.filter(|n| *n > 0 && *n <= MAX_CHANNEL_BODY) else {
            return (
                400,
                serde_json::json!({"error": "Content-Length must be 1..16384 for POST /channel/{name}"}),
            );
        };
        let mut bytes = vec![0u8; len];
        if reader.read_exact(&mut bytes).is_err() {
            return (400, serde_json::json!({"error": "incomplete body"}));
        }
        let req: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                return (
                    400,
                    serde_json::json!({"error": format!("invalid JSON: {e}")}),
                )
            }
        };
        let from = req.get("from").and_then(|v| v.as_str()).unwrap_or("");
        let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
        let kind = req.get("kind").and_then(|v| v.as_str()).unwrap_or("chat");
        match ch.post(name, from, text, kind) {
            Ok(seq) => (200, serde_json::json!({"channel": name, "seq": seq})),
            Err(e) => (400, serde_json::json!({"error": e})),
        }
    } else if method == "GET" {
        // /channel/{name}?since=N&limit=M
        let mut since: u64 = 0;
        let mut limit: usize = 200;
        for kv in full_path.split('?').nth(1).unwrap_or("").split('&') {
            let (k, v) = match kv.split_once('=') {
                Some(kv) => kv,
                None => continue,
            };
            match k {
                "since" => since = v.parse().unwrap_or(0),
                "limit" => limit = v.parse().unwrap_or(200).min(1000),
                _ => {}
            }
        }
        match ch.read(name, since, limit) {
            Ok((lines, latest)) => (
                200,
                serde_json::json!({"channel": name, "since": since, "latest": latest, "lines": lines}),
            ),
            Err(e) => (400, serde_json::json!({"error": e})),
        }
    } else {
        (405, serde_json::json!({"error": "GET or POST only"}))
    }
}

#[cfg(test)]
mod recent_tail_tests {
    use super::*;
    #[test]
    fn capture_survives_stale_snapshot_swap_without_false_freshness() {
        let dir = std::env::temp_dir().join(format!("recent-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::open(&dir, 1).unwrap();
        let first = crate::node::Node::new(
            1,
            "old",
            "original historical value",
            "project/tail",
            crate::node::Class::Memory,
            "test",
            1,
        );
        store.put_node(&first).unwrap();
        store.commit().unwrap();
        let stamp = store.change_stamp().unwrap();
        let old = crate::index::Index::build(&store).unwrap();
        let old_again = crate::index::Index::build(&store).unwrap();
        let fresh = crate::node::Node::new(
            2,
            "new",
            "recent correction evidence",
            "project/tail",
            crate::node::Class::Memory,
            "test",
            2,
        );
        store.put_node(&fresh).unwrap();
        store.commit().unwrap();
        let store = Arc::new(Mutex::new(store));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, old))));
        for snapshot in [None, Some(old_again)] {
            if let Some(snapshot) = snapshot {
                *idx.write().unwrap() = Some((stamp, snapshot));
            }
            catch_up_recent_nodes(&store, &idx);
            let lock = idx.read().unwrap();
            let (served_stamp, ix) = lock.as_ref().unwrap();
            assert_eq!(
                ix.existing_id_for("project/tail", "recent correction evidence"),
                Some(2)
            );
            assert_eq!(*served_stamp, stamp);
            assert_ne!(*served_stamp, store.lock().unwrap().change_stamp().unwrap());
        }
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod recall_mint_equiv_tests {
    use super::*;
    fn block(id: u64, body: &str) -> crate::node::Node {
        let mut n = crate::node::Node::new(
            id,
            "project/x/core",
            body,
            "project/x/core",
            crate::node::Class::Memory,
            "test",
            id as i64,
        );
        n.block = Some(crate::node::BlockMeta {
            label: "core".into(),
            limit_chars: 4000,
            read_only: false,
            owner_scope: "project/x".into(),
        });
        n
    }
    // RECALL-MINT E1: a core-block rotation in the tail no longer hides later captures, the index is
    // reported current once every tail id is examined, and an overwrite of a live row makes it stale.
    #[test]
    fn block_rotation_does_not_hide_captures_and_equivalence_is_honest() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SUBSTRATE_INDEX_EQUIV", "1");
        let dir = std::env::temp_dir().join(format!("recall-mint-equiv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::open(&dir, 1).unwrap();
        store
            .put_node(&crate::node::Node::new(
                1,
                "old",
                "original historical value",
                "project/tail",
                crate::node::Class::Memory,
                "test",
                1,
            ))
            .unwrap();
        store.commit().unwrap();
        let stamp = store.change_stamp().unwrap();
        let ix = crate::index::Index::build(&store).unwrap();
        equiv_installed(store.retrieval_dirty());
        // block head 2, then a capture 3, then the rotation: head 4 supersedes head 2 (rewrite of a block row)
        store.put_node(&block(2, "core block rev 1")).unwrap();
        store.commit().unwrap();
        store
            .put_node(&crate::node::Node::new(
                3,
                "cap",
                "fresh capture zanzibarite evidence",
                "project/tail",
                crate::node::Class::Memory,
                "test",
                3,
            ))
            .unwrap();
        store.commit().unwrap();
        store.put_node(&block(4, "core block rev 2")).unwrap();
        let mut old_head = store.get_node(2).unwrap().unwrap();
        old_head.state = crate::node::State::Superseded { by_id: 4 };
        old_head.superseded_by = Some(4);
        store.put_node(&old_head).unwrap();
        store.commit().unwrap();
        let now = store.change_stamp().unwrap();
        assert_ne!(now, stamp);
        let store = Arc::new(Mutex::new(store));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        catch_up_recent_nodes(&store, &idx);
        {
            let lock = idx.read().unwrap();
            let (_, ix) = lock.as_ref().unwrap();
            assert_eq!(
                ix.existing_id_for("project/tail", "fresh capture zanzibarite evidence"),
                Some(3),
                "capture after a block row must be searchable"
            );
        }
        assert!(
            index_current_now(Some(now), Some(stamp)),
            "only block rows and appends changed: retrieval-equivalent"
        );
        // the /save shape: alloc_ids then put_node of a fresh id is an append, not an overwrite
        {
            let mut st = store.lock().unwrap();
            let id = st.alloc_ids(1);
            st.put_node(&crate::node::Node::new(
                id,
                "saved",
                "allocated capture quokkastone",
                "project/tail",
                crate::node::Class::Memory,
                "test",
                5,
            ))
            .unwrap();
            st.commit().unwrap();
        }
        let now = store.lock().unwrap().change_stamp().unwrap();
        catch_up_recent_nodes(&store, &idx);
        assert!(
            index_current_now(Some(now), Some(stamp)),
            "alloc+put append stays equivalent"
        );
        assert!(equiv_skips_rebuild(now));
        // an overwrite of a live, index-eligible row is not equivalent any more
        {
            let mut st = store.lock().unwrap();
            let mut n1 = st.get_node(1).unwrap().unwrap();
            n1.content = "edited historical value".into();
            st.put_node(&n1).unwrap();
            st.commit().unwrap();
        }
        let now2 = store.lock().unwrap().change_stamp().unwrap();
        catch_up_recent_nodes(&store, &idx);
        assert!(
            !index_current_now(Some(now2), Some(stamp)),
            "a live-row edit needs the full rebuild"
        );
        assert!(!equiv_skips_rebuild(now2));
        std::env::remove_var("SUBSTRATE_INDEX_EQUIV");
        assert!(
            !index_current_now(Some(now), Some(stamp)),
            "flag off: stamp equality only"
        );
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod serving_policy_tests {
    use super::*;
    #[test]
    fn request_cannot_enable_lossy_shortlist_on_serving_engine() {
        assert_ne!(
            std::env::var("SUBSTRATE_LAB_POLICY_OVERRIDES").as_deref(),
            Ok("1"),
            "run serving contract tests without lab override flag"
        );
        let dir = std::env::temp_dir().join(format!("serving-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Mutex::new(Store::open_native(&dir).unwrap()));
        let idx = Arc::new(std::sync::RwLock::new(None));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        for path in ["/context?q=test&pol=m:3", "/query?q=test&pol=g:0,m:3"] {
            let mut reader = std::io::Cursor::new(Vec::<u8>::new());
            let (code, body) = route(&store, &idx, path, &rebuilding, &None, &mut reader);
            assert_eq!(code, 400);
            assert!(body["error"].as_str().unwrap().contains("lab mode"));
        }
        drop(idx);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod source_event_time_tests {
    use super::parse_event_at;
    use serde_json::json;
    #[test]
    fn source_time_validation_is_explicit() {
        assert_eq!(parse_event_at(None, 1000), Ok(None));
        assert_eq!(parse_event_at(Some(&json!(null)), 1000), Ok(None));
        assert_eq!(parse_event_at(Some(&json!(12.5)), 1000), Ok(Some(12.5)));
        assert_eq!(parse_event_at(Some(&json!(1300)), 1000), Ok(Some(1300.0)));
        for value in [
            json!(-1),
            json!(1301),
            json!("12"),
            json!(true),
            json!([]),
            json!({}),
        ] {
            assert!(parse_event_at(Some(&value), 1000).is_err());
        }
    }
}

#[cfg(test)]
mod source_local_time_wire_tests {
    use serde_json::json;

    #[test]
    fn direct_save_field_parser_matches_bulk_validation_and_preserves_unknown_zone() {
        let value = json!({"schema":"source-local-time/1", "local_datetime":"2023-05-20T02:21",
            "timezone":"unspecified", "raw":"May 20, 2023 at 02:21 local"});
        let direct = crate::node::parse_source_local_time(Some(&value)).unwrap();
        let row = json!({"id":1,"namespace":"project/date","content":"x","importance":0.5,
            "actor":"agent:test","source":"fixture","source_local_time":value});
        let bulk = crate::ingest::Row::from_json(&row)
            .unwrap()
            .source_local_time;
        assert_eq!(direct, bulk);
        for invalid in [
            json!({"schema":"source-local-time/1", "local_datetime":"2023-02-29T02:21", "timezone":"unspecified", "raw":"bad date"}),
            json!({"schema":"source-local-time/1", "local_datetime":"2023-05-20T02:21Z", "timezone":"unspecified", "raw":"offset is forbidden"}),
            json!({"schema":"source-local-time/1", "local_datetime":"2023-05-20T02:21", "timezone":"UTC", "raw":"timezone invented"}),
        ] {
            assert!(crate::node::parse_source_local_time(Some(&invalid)).is_err());
        }
    }
}

#[cfg(test)]
mod context_pipeline_deadline_tests {
    use super::*;
    // Run wire context tests serially: admission is intentionally process-wide.
    #[test]
    fn context_pipeline_bounds_index_lock_and_does_not_gate_query_routes() {
        let dir = std::env::temp_dir().join(format!(
            "context-deadline-{}-{}",
            std::process::id(),
            crate::encode::now_utc().replace(':', "_")
        ));
        let store = Arc::new(Mutex::new(Store::open(&dir, 1).unwrap()));
        let idx = Arc::new(std::sync::RwLock::new(None));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard = idx.write().unwrap();
        let start = std::time::Instant::now();
        let reply = route(
            &store,
            &idx,
            "/context?q=fixture&deadline_ms=25",
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(reply.0, 504);
        assert_eq!(reply.1["context"], "");
        assert_eq!(reply.1["ids"], serde_json::json!([]));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        std::thread::sleep(std::time::Duration::from_millis(200)); // abandon grace (100 ms) frees the slot
        let busy = route(
            &store,
            &idx,
            "/context?q=fixture&deadline_ms=25",
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        // W1-P3: the 504 above freed its slot (abandon grace), so this request is admitted and
        // deadlines too; before W1-P3 it was rejected as "busy" for as long as the stuck worker lived.
        assert_eq!(busy.0, 504);
        assert_ne!(busy.1["outcome"], "busy");
        // Legacy /query missing-input validation executes independently of admission.
        assert_eq!(
            route(
                &store,
                &idx,
                "/query",
                &rebuilding,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new())
            )
            .0,
            400
        );
        drop(guard);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let r = route(
                &store,
                &idx,
                "/context",
                &rebuilding,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
            );
            if r.0 == 400 {
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "timed out worker did not release admission"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod w3p1_paths_flag_tests {
    use super::*;
    fn call(
        store: &Arc<Mutex<Store>>,
        idx: &Arc<std::sync::RwLock<Option<Served>>>,
        p: &str,
    ) -> (u16, serde_json::Value) {
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        route(
            store,
            idx,
            p,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        )
    }
    /// SUBSTRATE_PATHS unset: every paths route is exactly the pre-W3-P1 404
    /// (same body as any unknown route). Set: the routes answer.
    #[test]
    fn paths_routes_absent_when_flag_off_present_when_on() {
        let dir = std::env::temp_dir().join(format!(
            "w3p1-wireflag-{}-{}",
            std::process::id(),
            crate::encode::now_utc().replace(':', "_")
        ));
        let store = Arc::new(Mutex::new(Store::open(&dir, 1).unwrap()));
        {
            let mut s = store.lock().unwrap();
            s.put_node(&crate::node::Node::new(
                1,
                "t",
                "body text here.",
                "p/q",
                crate::node::Class::Memory,
                "a",
                0,
            ))
            .unwrap();
            s.commit().unwrap();
        }
        let idx = Arc::new(std::sync::RwLock::new(None));
        crate::paths::set_test_override(Some(false));
        let unknown = call(&store, &idx, "/definitely-not-a-route");
        for p in [
            "/ls?uri=mx://local/",
            "/read?uri=mx://local/p/q/t-1&tier=0",
            "/abstract?uri=x",
            "/overview?uri=x",
            "/find?id=1",
            "/tree",
            "/paths/status",
        ] {
            let r = call(&store, &idx, p);
            assert_eq!(
                r, unknown,
                "flag off must be byte-identical to an unknown route: {p}"
            );
        }
        crate::paths::set_test_override(Some(true));
        assert_eq!(
            call(&store, &idx, "/ls?uri=mx://local/").0,
            409,
            "on but not built"
        );
        {
            let mut s = store.lock().unwrap();
            crate::paths::rebuild(&mut s, &crate::paths::Options::default()).unwrap();
        }
        let (c, v) = call(&store, &idx, "/read?uri=mx://local/p/q/t-1&tier=0");
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["text"], "body text here.");
        let (c, v) = call(&store, &idx, "/ls?uri=mx://local/p/");
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["status"], "fresh");
        crate::paths::set_test_override(None);
    }
}

#[cfg(test)]
static WIRE_ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod ship_status_nonblocking_tests {
    use super::*;
    #[test]
    fn typed_tag_change_is_stale_while_feedback_only_is_equivalent() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SUBSTRATE_INDEX_EQUIV", "1");
        let d = std::env::temp_dir().join(format!("tag-feedback-equiv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        st.put_node(&crate::node::Node::new(
            1,
            "plain",
            "body",
            "ship/test",
            crate::node::Class::Memory,
            "test",
            1,
        ))
        .unwrap();
        st.commit().unwrap();
        let stamp = st.change_stamp().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        equiv_installed(st.retrieval_dirty());
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        {
            let mut g = store.lock().unwrap();
            for table in [
                crate::recall_feedback::LEDGER,
                crate::recall_feedback::MEMORY,
            ] {
                g.ensure_table(table).unwrap();
                g.apply_replicated_raw(table, b"fixture", Some(b"evidence"))
                    .unwrap();
            }
            g.commit().unwrap();
        }
        catch_up_recent_nodes(&store, &idx);
        assert!(
            index_current_now(store.lock().unwrap().change_stamp().ok(), Some(stamp)),
            "proven feedback-only commit stays equivalent"
        );
        {
            let mut g = store.lock().unwrap();
            assert!(crate::tagsfiles::tag_node(&mut g, 1, "newlydiscoverabletag").unwrap());
        }
        catch_up_recent_nodes(&store, &idx);
        assert!(
            !index_current_now(store.lock().unwrap().change_stamp().ok(), Some(stamp)),
            "tagof is a real lexical index input"
        );
        let rebuilt = crate::index::Index::build(&store.lock().unwrap()).unwrap();
        assert_eq!(rebuilt.term_df("newlydiscoverabletag"), 1);
        std::env::remove_var("SUBSTRATE_INDEX_EQUIV");
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn raw_index_inputs_invalidate_equivalence_but_metadata_does_not() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SUBSTRATE_INDEX_EQUIV", "1");
        let d = std::env::temp_dir().join(format!("raw-index-input-equiv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        st.put_node(&crate::node::Node::new(
            1,
            "original",
            "body",
            "ship/test",
            crate::node::Class::Memory,
            "test",
            1,
        ))
        .unwrap();
        st.commit().unwrap();
        let store = Arc::new(Mutex::new(st));
        for table in ["relations", "edges", "tagof", "nodes"] {
            let (stamp, ix) = {
                let g = store.lock().unwrap();
                (
                    g.change_stamp().unwrap(),
                    crate::index::Index::build(&g).unwrap(),
                )
            };
            equiv_installed(store.lock().unwrap().retrieval_dirty());
            let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
            {
                let mut g = store.lock().unwrap();
                g.ensure_table(table).unwrap();
                // Valid node bytes for nodes, arbitrary opaque graph payload otherwise.
                let key = if table == "nodes" {
                    1u64.to_be_bytes().to_vec()
                } else {
                    b"fixture".to_vec()
                };
                let value = if table == "nodes" {
                    let mut n = g.get_node(1).unwrap().unwrap();
                    n.content = "raw changed".into();
                    serde_json::to_vec(&n).unwrap()
                } else {
                    b"raw changed".to_vec()
                };
                let before = g.retrieval_dirty();
                g.put_raw(table, &key, &value).unwrap();
                assert!(g.retrieval_dirty() > before);
                let dirty = g.retrieval_dirty();
                g.put_raw(table, &key, &value).unwrap();
                assert_eq!(g.retrieval_dirty(), dirty);
                g.commit().unwrap();
            }
            catch_up_recent_nodes(&store, &idx);
            assert!(
                !index_current_now(store.lock().unwrap().change_stamp().ok(), Some(stamp)),
                "{table}"
            );
        }
        {
            let mut g = store.lock().unwrap();
            let before = g.retrieval_dirty();
            g.put_raw("meta", b"test-observation", b"receipt").unwrap();
            g.commit().unwrap();
            assert_eq!(g.retrieval_dirty(), before);
            for table in ["relations", "edges", "tagof", "nodes"] {
                let key = if table == "nodes" {
                    1u64.to_be_bytes().to_vec()
                } else {
                    b"fixture".to_vec()
                };
                let before = g.retrieval_dirty();
                assert!(g.del_raw(table, &key).unwrap());
                assert!(g.retrieval_dirty() > before);
                let dirty = g.retrieval_dirty();
                assert!(!g.del_raw(table, &key).unwrap());
                assert_eq!(g.retrieval_dirty(), dirty);
            }
        }
        std::env::remove_var("SUBSTRATE_INDEX_EQUIV");
        drop(store);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn typed_delete_invalidates_equivalence_and_absent_delete_is_noop() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SUBSTRATE_INDEX_EQUIV", "1");
        let d = std::env::temp_dir().join(format!("typed-delete-equiv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        st.put_node(&crate::node::Node::new(
            1,
            "original",
            "body",
            "ship/test",
            crate::node::Class::Memory,
            "test",
            1,
        ))
        .unwrap();
        st.commit().unwrap();
        let stamp = st.change_stamp().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        let before = st.retrieval_dirty();
        equiv_installed(before);
        assert!(st.delete_node(1).unwrap());
        assert!(st.retrieval_dirty() > before);
        st.commit().unwrap();
        let dirty = st.retrieval_dirty();
        assert!(!st.delete_node(1).unwrap());
        assert_eq!(st.retrieval_dirty(), dirty);
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        catch_up_recent_nodes(&store, &idx);
        assert!(!index_current_now(
            store.lock().unwrap().change_stamp().ok(),
            Some(stamp)
        ));
        std::env::remove_var("SUBSTRATE_INDEX_EQUIV");
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn replicated_raw_edit_delete_cannot_claim_index_equivalence() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SUBSTRATE_INDEX_EQUIV", "1");
        let d = std::env::temp_dir().join(format!("ship-index-equivalence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        let n = crate::node::Node::new(
            1,
            "before",
            "old body",
            "ship/test",
            crate::node::Class::Memory,
            "test",
            1,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let stamp = st.change_stamp().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        equiv_installed(st.retrieval_dirty());
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        {
            let mut g = store.lock().unwrap();
            let mut n = n.clone();
            n.content = "replacement body".into();
            let bytes = serde_json::to_vec(&n).unwrap();
            g.apply_replicated_raw("nodes", &1u64.to_be_bytes(), Some(&bytes))
                .unwrap();
            g.commit().unwrap();
        }
        catch_up_recent_nodes(&store, &idx);
        assert!(!index_current_now(
            store.lock().unwrap().change_stamp().ok(),
            Some(stamp)
        ));
        // Rebuild establishes a new proof; subsequent shipped deletion invalidates it too.
        let stamp2;
        {
            let mut g = store.lock().unwrap();
            stamp2 = g.change_stamp().unwrap();
            *idx.write().unwrap() = Some((stamp2, crate::index::Index::build(&g).unwrap()));
            equiv_installed(g.retrieval_dirty());
            g.apply_replicated_raw("nodes", &1u64.to_be_bytes(), None)
                .unwrap();
            g.commit().unwrap();
        }
        catch_up_recent_nodes(&store, &idx);
        assert!(!index_current_now(
            store.lock().unwrap().change_stamp().ok(),
            Some(stamp2)
        ));
        std::env::remove_var("SUBSTRATE_INDEX_EQUIV");
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn held_store_returns_retryable_status_without_waiting() {
        let d = std::env::temp_dir().join(format!("ship-status-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let s = Arc::new(Mutex::new(Store::open_native(&d).unwrap()));
        let g = s.lock().unwrap();
        let t = std::time::Instant::now();
        let (code, body) = ship_status_route(&s, "/ship/status");
        assert_eq!(code, 503);
        assert_eq!(body["retry_after_s"], 5);
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        drop(g);
        drop(s);
        let _ = std::fs::remove_dir_all(d);
    }
}

#[cfg(test)]
mod lowmemory_refresh_tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        RwLock,
    };
    struct Old(Arc<AtomicBool>);
    impl Drop for Old {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    #[test]
    fn reservation_does_not_destroy_large_index_on_request_thread() {
        let dropped = Arc::new(AtomicBool::new(false));
        let idx = RwLock::new(Some(Old(dropped.clone())));
        let owned = reserve_refresh_index(&idx, true).unwrap();
        assert!(idx.read().unwrap().is_none());
        assert!(!dropped.load(Ordering::SeqCst));
        std::thread::spawn(move || drop(owned)).join().unwrap();
        assert!(dropped.load(Ordering::SeqCst));
    }
    #[test]
    fn old_index_is_dropped_before_replacement_builder() {
        let dropped = Arc::new(AtomicBool::new(false));
        let idx = RwLock::new(Some(Old(dropped.clone())));
        assert!(prepare_refresh_index(&idx, true));
        let builder = || {
            assert!(dropped.load(Ordering::SeqCst));
            assert!(idx.read().unwrap().is_none());
        };
        builder();
    }
    #[test]
    fn normal_mode_retains_old_index_while_building() {
        let dropped = Arc::new(AtomicBool::new(false));
        let idx = RwLock::new(Some(Old(dropped.clone())));
        assert!(prepare_refresh_index(&idx, false));
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(idx.read().unwrap().is_some());
    }
    #[test]
    fn reader_contention_defers_without_clearing_or_waiting() {
        let idx = RwLock::new(Some(7));
        let reader = idx.read().unwrap();
        assert!(!prepare_refresh_index(&idx, true));
        assert_eq!(*reader, Some(7));
        drop(reader);
        assert!(prepare_refresh_index(&idx, true));
    }
    #[test]
    fn failure_resets_admission_and_missing_index_can_retry() {
        let gate = Arc::new(AtomicBool::new(true));
        let idx = RwLock::new(Some(7));
        let attempt = || -> Result<(), ()> {
            let _reset = RebuildReset(gate.clone());
            assert!(prepare_refresh_index(&idx, true));
            Err(())
        };
        assert!(attempt().is_err());
        assert!(!gate.load(Ordering::Acquire));
        assert!(idx.read().unwrap().is_none());
        assert!(gate
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok());
        {
            let _reset = RebuildReset(gate.clone());
            assert!(prepare_refresh_index(&idx, true));
            *idx.write().unwrap() = Some(8);
        }
        assert!(!gate.load(Ordering::Acquire));
        assert_eq!(*idx.read().unwrap(), Some(8));
    }
    #[test]
    fn stale_some_reader_defers_then_route_refreshes_changed_existing_node() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct Env(Option<String>);
        impl Drop for Env {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => std::env::set_var("SUBSTRATE_LOWMEMORY_REFRESH", v),
                    None => std::env::remove_var("SUBSTRATE_LOWMEMORY_REFRESH"),
                };
            }
        }
        let _env = Env(std::env::var("SUBSTRATE_LOWMEMORY_REFRESH").ok());
        std::env::set_var("SUBSTRATE_LOWMEMORY_REFRESH", "1");
        let dir = std::env::temp_dir().join(format!("lowmemory-stale-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut st = Store::open_native(&dir).unwrap();
        let mut n = crate::node::Node::new(
            1,
            "fixture",
            "oldquokkarecord",
            "project/fixture",
            crate::node::Class::Memory,
            "test",
            1,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let old_stamp = st.change_stamp().unwrap();
        let old_ix = crate::index::Index::build(&st).unwrap();
        equiv_installed(st.retrieval_dirty());
        n.content = "newquokkarecord".to_string();
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let new_stamp = st.change_stamp().unwrap();
        assert_ne!(new_stamp, old_stamp);
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(RwLock::new(Some((old_stamp, old_ix))));
        let gate = Arc::new(AtomicBool::new(false));
        let held = idx.read().unwrap();
        let began = std::time::Instant::now();
        refresh_if_stale(&store, &idx, &gate, false);
        assert!(began.elapsed() < std::time::Duration::from_millis(250));
        assert!(!gate.load(Ordering::Acquire));
        assert_eq!(held.as_ref().unwrap().0, old_stamp);
        drop(held);
        let reply = route(
            &store,
            &idx,
            "/query?q=newquokkarecord&k=1",
            &gate,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(
            reply.0, 503,
            "triggering request must reserve index before reading: {reply:?}"
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while gate.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        {
            let g = idx.read().unwrap();
            let (stamp, ix) = g.as_ref().unwrap();
            assert_eq!(*stamp, new_stamp);
            assert_eq!(ix.term_df("newquokkarecord"), 1);
            assert_eq!(ix.term_df("oldquokkarecord"), 0);
            assert!(index_current_now(Some(new_stamp), Some(*stamp)));
        }
        let ready = route(
            &store,
            &idx,
            "/query?q=newquokkarecord&k=1",
            &gate,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(ready.0, 200);
        assert_eq!(ready.1[0][0], 1);
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn actual_context_failure_then_query_retries_native_snapshot() {
        let _env_lock = WIRE_ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct Env(Option<String>);
        impl Drop for Env {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => std::env::set_var("SUBSTRATE_LOWMEMORY_REFRESH", v),
                    None => std::env::remove_var("SUBSTRATE_LOWMEMORY_REFRESH"),
                };
            }
        }
        let _env = Env(std::env::var("SUBSTRATE_LOWMEMORY_REFRESH").ok());
        std::env::set_var("SUBSTRATE_LOWMEMORY_REFRESH", "1");
        let dir = std::env::temp_dir().join(format!(
            "lowmemory-real-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut st = Store::open_native(&dir).unwrap();
        st.put_node(&crate::node::Node::new(
            1,
            "quokkafossil",
            "quokkafossil verified source",
            "project/fixture",
            crate::node::Class::Memory,
            "test",
            1,
        ))
        .unwrap();
        st.commit().unwrap();
        *REFRESH_FAIL_ONCE.lock().unwrap() = st.snapshot_path();
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(RwLock::new(None));
        let gate = Arc::new(AtomicBool::new(false));
        let call = |path: &str| {
            route(
                &store,
                &idx,
                path,
                &gate,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
            )
        };
        let wait = || {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while gate.load(Ordering::Acquire) {
                assert!(std::time::Instant::now() < until);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        };
        REFRESH_FAIL_SPAWN.store(true, Ordering::SeqCst);
        let spawn_failed = call("/context?q=quokkafossil&deadline_ms=1000");
        assert_eq!(spawn_failed.0, 503);
        assert!(!gate.load(Ordering::Acquire));
        assert!(idx.read().unwrap().is_none());
        let failed = call("/context?q=quokkafossil&deadline_ms=1000");
        assert_eq!(failed.0, 503, "{failed:?}");
        assert!(failed.1.get("hits").is_none());
        wait();
        assert!(idx.read().unwrap().is_none());
        assert!(REFRESH_FAIL_ONCE.lock().unwrap().is_none());
        let retry = call("/query?q=quokkafossil&k=1");
        assert_eq!(retry.0, 503, "{retry:?}");
        wait();
        assert!(
            idx.read().unwrap().is_some(),
            "real snapshot retry installed index"
        );
        let ready = call("/query?q=quokkafossil&k=1");
        assert_eq!(ready.0, 200, "{ready:?}");
        assert_eq!(ready.1[0][0], 1, "retrieved exact fixture node: {ready:?}");
        REFRESH_DROP_BEFORE_RANK.store(true, Ordering::SeqCst);
        let raced = call("/query?q=quokkafossil&k=1");
        assert_eq!(raced.0, 503, "{raced:?}");
        assert!(raced.1.get("hits").is_none());
        assert!(idx.read().unwrap().is_none());
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod project_locator_wire_tests {
    use super::*;
    #[test]
    fn context_locator_works_without_reranker_and_respects_scope_exclusions() {
        let vars = [
            ("SUBSTRATE_RECALL_V2", "refmap"),
            ("AUGMEM_ENGINE_RERANK", "0"),
            ("SUBSTRATE_ABSTAIN_ENTITY", "1"),
        ];
        let old: Vec<_> = vars
            .iter()
            .map(|(k, _)| (*k, std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            std::env::set_var(k, v);
        }
        let d = std::env::temp_dir().join(format!("wire-project-locator-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        let mut n = crate::node::Node::new(
            1,
            "opaque record",
            "Historical excerpt, no live attestation",
            "project/finch/navigation",
            crate::node::Class::Reference,
            "fixture",
            1,
        );
        n.project_navigation=Some(serde_json::from_value(serde_json::json!({"project":"Copper Finch","wiki":"/var/lib/augmem/wiki/index.md"})).unwrap());
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        let stamp = st.change_stamp().unwrap();
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request = |p: &str| {
            route(
                &store,
                &idx,
                p,
                &rebuilding,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
            )
        };
        let (code, v) =
            request("/context?q=Where%20is%20the%20Copper%20Finch%20wiki%3F&k=3&deadline_ms=3000");
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["ids"][0], 1, "{v}");
        assert!(v["context"]
            .as_str()
            .unwrap()
            .contains("live state unverified"));
        for p in [
            "/context?q=Where%20is%20the%20Copper%20Finch%20Zephyr%20wiki%3F&deadline_ms=3000",
            "/context?q=Copper%20Finch%20wiki&ns=project/fin&deadline_ms=3000",
            "/context?q=Copper%20Finch%20wiki&exclude_ns=project/finch&deadline_ms=3000",
            "/context?q=Copper%20Finch%20bot%20ledger&deadline_ms=3000",
        ] {
            let (code, v) = request(p);
            assert_eq!(code, 200, "{v}");
            assert!(
                !v["ids"].as_array().unwrap().iter().any(|id| id == 1),
                "{p}: {v}"
            );
        }
        for (k, v) in old {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(d);
    }
}

#[cfg(test)]
mod refresh_trim_order_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    struct Old(Arc<Mutex<Vec<&'static str>>>);
    impl Drop for Old {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("drop");
        }
    }
    #[test]
    fn old_index_drops_before_trim_and_replacement_allocation() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        release_refresh_index_with(Some(Old(seen.clone())), true, || {
            assert_eq!(*seen.lock().unwrap(), vec!["drop"]);
            seen.lock().unwrap().push("trim");
        });
        // This is the same return boundary preceding Store::open/Index::build.
        seen.lock().unwrap().push("build");
        assert_eq!(*seen.lock().unwrap(), vec!["drop", "trim", "build"]);
    }
    #[test]
    fn default_refresh_never_requests_allocator_trim() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        release_refresh_index_with(Some(Old(seen.clone())), false, || {
            panic!("default mode must not trim")
        });
        assert_eq!(*seen.lock().unwrap(), vec!["drop"]);
    }
    #[test]
    fn failed_previous_build_can_trim_without_an_old_index() {
        let called = std::cell::Cell::new(false);
        release_refresh_index_with::<()>(None, true, || called.set(true));
        assert!(called.get());
    }
}

#[cfg(all(test, feature = "kalm"))]
mod kalm_recall_tests;
#[cfg(all(test, feature = "kalm"))]
#[path = "rm3_wire_tests.rs"]
mod rm3_wire_tests;

// r23-deadline: finish reserve, opt-in /query gate, opt-in prehydrated partial. Uses the cfg(test)
// rerank hook in kalm_wire (no model weights). Serial: the admission gate is process-wide.
#[cfg(all(test, feature = "kalm"))]
mod r23_deadline_tests {
    use super::*;
    use crate::encode::Encoder;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as O};
    use std::time::{Duration, Instant};
    static SERIAL: Mutex<()> = Mutex::new(());
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static ENTERED: AtomicBool = AtomicBool::new(false);
    const Q: &str = "zebrafoo+checklist";

    struct Env(Vec<(String, Option<String>)>);
    impl Drop for Env {
        fn drop(&mut self) {
            for (k, v) in self.0.drain(..) {
                match v {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
    }
    fn env(vars: &[(&str, Option<&str>)]) -> Env {
        let old = vars
            .iter()
            .map(|(k, _)| (k.to_string(), std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        Env(old)
    }
    fn set_hook(h: Option<crate::kalm_wire::TestRerank>) {
        *crate::kalm_wire::TEST_RERANK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = h;
    }
    fn blocking() -> crate::kalm_wire::TestRerank {
        Arc::new(|_ids, deadline| {
            CALLS.fetch_add(1, O::SeqCst);
            ENTERED.store(true, O::SeqCst);
            loop {
                if Instant::now() >= deadline {
                    return Err("cancelled: request deadline".into());
                }
                if crate::kalm_wire::cancelled() {
                    return Err("cancelled: request cancelled".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    }
    fn reversing() -> crate::kalm_wire::TestRerank {
        Arc::new(|ids, _d| {
            CALLS.fetch_add(1, O::SeqCst);
            Ok(ids.iter().rev().copied().collect())
        })
    }

    type Fx = (
        Arc<Mutex<Store>>,
        Arc<std::sync::RwLock<Option<Served>>>,
        Arc<AtomicBool>,
        std::path::PathBuf,
    );
    fn fixture(tag: &str) -> Fx {
        let d = std::env::temp_dir().join(format!("wire-r23-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        for i in 1..=6u64 {
            let n = crate::node::Node::new(
                i,
                format!("zebrafoo note {i}"),
                format!(
                    "zebrafoo checklist item {i} covers gadget{i} procedure and sprocket{i} steps"
                ),
                "project/r23/notes",
                crate::node::Class::Reference,
                "fixture",
                1,
            );
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        let stamp = st.change_stamp().unwrap();
        (
            Arc::new(Mutex::new(st)),
            Arc::new(std::sync::RwLock::new(Some((stamp, ix)))),
            Arc::new(AtomicBool::new(false)),
            d,
        )
    }
    fn call(f: &Fx, p: &str) -> (u16, serde_json::Value) {
        route(
            &f.0,
            &f.1,
            p,
            &f.2,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        )
    }
    fn wait_idle(f: &Fx) {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let free = crate::kalm_wire::worker_idle()
                && crate::kalm_wire::TEST_MODEL_LOCK.try_lock().is_ok();
            if free {
                let _z = env(&[("AUGMEM_ENGINE_RERANK", Some("0"))]);
                let r = call(f, "/context?q=zebrafoo&k=1&deadline_ms=3000");
                if r.0 == 200 {
                    return;
                }
            }
            assert!(
                Instant::now() < until,
                "orphan: worker/model lock/gate slot not released"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn ids(v: &serde_json::Value) -> Vec<u64> {
        v["ids"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default()
    }
    fn mask(v: &serde_json::Value) -> String {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            o.remove("timing_ms");
        }
        let s = v.to_string();
        let mut out = String::new();
        let mut rest = s.as_str();
        while let Some(i) = rest.find("observed Unix ") {
            out.push_str(&rest[..i + 14]);
            rest = &rest[i + 14..];
            let n = rest.chars().take_while(|c| c.is_ascii_digit()).count();
            rest = &rest[n..];
        }
        out.push_str(rest);
        out
    }
    fn base_env() -> Env {
        env(&[
            ("SUBSTRATE_RECALL_V2", Some("refmap")),
            ("SUBSTRATE_ABSTAIN_ENTITY", Some("1")),
            ("SUBSTRATE_RERANK_TIERS", None),
            ("SUBSTRATE_CTX_FINISH_RESERVE_MS", None),
            ("SUBSTRATE_QUERY_GATE", None),
            ("SUBSTRATE_CTX_PARTIAL_PREHYDRATED", None),
            ("SUBSTRATE_RERANK_HARD_BATCH", None),
        ])
    }
    fn baseline_ids(f: &Fx) -> Vec<u64> {
        let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("0"))]);
        let (c, v) = call(f, &format!("/context?q={Q}&k=6&deadline_ms=3000"));
        assert_eq!(c, 200, "{v}");
        let b = ids(&v);
        assert!(b.len() >= 4, "{v}");
        b
    }

    #[test]
    fn weak_v3_delivery_is_opt_in_scoped_and_revalidated_on_the_actual_route() {
        const CHILD: &str = "AUGMEM_WEAK_V3_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "wire::r23_deadline_tests::weak_v3_delivery_is_opt_in_scoped_and_revalidated_on_the_actual_route", "--nocapture"])
                .env(CHILD, "1")
                .env("SUBSTRATE_ACL", "1")
                .env("SUBSTRATE_RECALL_DEBUG_POOL", "1")
                .env("SUBSTRATE_RECALL_V2", "abstain")
                .env("SUBSTRATE_RV2_ABS_MARGIN_FLOOR", "9")
                .env("SUBSTRATE_ABSTAIN_ENTITY", "0")
                .env("SUBSTRATE_ENTITY_ANCHOR", "0")
                .env("SUBSTRATE_V3_WEAK_EVIDENCE", "0")
                .env("SUBSTRATE_SRS_PRIOR_STRENGTH", "1")
                .env("SUBSTRATE_RECALL_FEEDBACK", "0")
                .env("SUBSTRATE_FSRS", "0")
                .env("SUBSTRATE_LAB_POLICY_OVERRIDES", "0")
                .env("AUGMEM_ENGINE_RERANK", "1")
                .output().expect("spawn isolated weak V3 route test");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success()
                    && stdout.contains("running 1 test")
                    && stdout.contains("... ok"),
                "isolated weak V3 route test failed (status={}):\nstdout:\n{}\nstderr:\n{}",
                output.status,
                stdout,
                stderr
            );
            return;
        }
        let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _base = base_env();
        std::env::set_var("SUBSTRATE_ABSTAIN_ENTITY", "0");
        crate::acl::set_current(crate::acl::Ctx::Header(
            crate::acl::Requester::parse_header("space=alpha; sub=user:alice; role=member")
                .unwrap(),
        ));
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wire-weak-v3-{}-{stamp}", std::process::id()));
        let mut store = Store::open_native(&dir).unwrap();
        let mut encoder = crate::encode::HashEncoder::new(768);
        crate::encode::store_era(&mut store, encoder.era()).unwrap();
        for id in 1..=6u64 {
            let mut n = crate::node::Node::new(
                id,
                format!("zebrafoo source {id}"),
                format!("zebrafoo procedure source excerpt {id}"),
                "project/weak/evidence",
                crate::node::Class::Reference,
                "weak-v3-fixture",
                1,
            );
            n.owner_space = Some("alpha".into());
            n.representation = Some(
                encoder
                    .encode(&[&format!("zebrafoo procedure source excerpt {id}")])
                    .unwrap()
                    .remove(0),
            );
            store.put_node(&n).unwrap();
        }
        // This row would strongly match the unique query entity if ACL filtering
        // were bypassed. A future-effective row tests the final source hydrate.
        let mut private = crate::node::Node::new(
            7,
            "RINJ-721 private",
            "RINJ-721 private site plans",
            "project/weak/evidence",
            crate::node::Class::Reference,
            "weak-v3-fixture",
            1,
        );
        private.owner_space = Some("beta".into());
        private.representation = Some(
            encoder
                .encode(&["RINJ-721 private site plans"])
                .unwrap()
                .remove(0),
        );
        store.put_node(&private).unwrap();
        let mut future = crate::node::Node::new(
            8,
            "RINJ-721 future",
            "RINJ-721 not yet effective site plan",
            "project/weak/evidence",
            crate::node::Class::Reference,
            "weak-v3-fixture",
            1,
        );
        future.owner_space = Some("alpha".into());
        future.valid_from = i64::MAX;
        future.representation = Some(
            encoder
                .encode(&["RINJ-721 not yet effective site plan"])
                .unwrap()
                .remove(0),
        );
        store.put_node(&future).unwrap();
        let mut corrupt = crate::node::Node::new(
            9,
            "RINJ-721 corrupt",
            "RINJ-721 corrupt site plan",
            "project/weak/evidence",
            crate::node::Class::Reference,
            "weak-v3-fixture",
            1,
        );
        corrupt.owner_space = Some("alpha".into());
        corrupt.content_hash = [0; 32];
        corrupt.representation = Some(
            encoder
                .encode(&["RINJ-721 corrupt site plan"])
                .unwrap()
                .remove(0),
        );
        store.put_node(&corrupt).unwrap();
        // Bypass the normal complement-stamping writer only in this isolated
        // fixture to model a damaged persisted row that strict hydration must reject.
        store
            .put_raw(
                "nodes",
                &9u64.to_be_bytes(),
                &serde_json::to_vec(&corrupt).unwrap(),
            )
            .unwrap();
        // A deliberately non-neutral read-time SRS prior proves the weak path
        // preserves the same post-SRS order as the ordinary /context result.
        let prior_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let prior = crate::srs::Memory {
            stability: 10.0,
            difficulty: 5.0,
            last_review_at: prior_now,
            reps: 5,
            lapses: 0,
            peak_stability: 10.0,
        };
        store
            .put_raw(
                crate::recall_feedback::MEMORY,
                &1u64.to_be_bytes(),
                &serde_json::to_vec(&prior).unwrap(),
            )
            .unwrap();
        store.commit().unwrap();
        let era_id = crate::encode::Encoder::era_id(&encoder);
        let cache = RESIDENT_ENCODER.get_or_init(|| Mutex::new(None));
        *cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((era_id, Box::new(encoder)));
        let index = crate::index::Index::build(&store).unwrap();
        let index_stamp = store.change_stamp().unwrap();
        let f: Fx = (
            Arc::new(Mutex::new(store)),
            Arc::new(std::sync::RwLock::new(Some((index_stamp, index)))),
            Arc::new(AtomicBool::new(false)),
            dir,
        );
        let request = |rv2: &str, budget: usize| {
            format!("/context?q=What%20is%20the%20zebrafoo%20procedure%20for%20RINJ-721%3F&k=6&deadline_ms=3000&render=v3&budget_bytes={budget}&debug_pool=1&rv2={rv2}&rv2p=abs_idf_min=0,abs_margin_floor=9&ns=project/weak")
        };

        set_hook(Some(reversing()));
        let (_, baseline) = call(&f, &request("none", 8192));
        assert_eq!(baseline["reranker"]["outcome"], "model", "{baseline}");
        let raw_rerank_ids: Vec<u64> = baseline["v3_margins"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|pair| pair.get(0).and_then(serde_json::Value::as_u64))
            .collect();
        let baseline_ranked_ids = ids(&baseline);
        assert!(
            !raw_rerank_ids.is_empty() && !baseline_ranked_ids.is_empty(),
            "synthetic route must expose ranked candidates: {baseline}"
        );
        let raw_prior_rank = raw_rerank_ids
            .iter()
            .position(|id| *id == 1)
            .expect("prior fixture source must be reranked");
        let applied_prior_rank = baseline_ranked_ids
            .iter()
            .position(|id| *id == 1)
            .expect("prior fixture source must be rendered");
        assert!(applied_prior_rank < raw_prior_rank,
            "non-default SRS prior must be active in the ordinary route: raw={raw_rerank_ids:?} post-SRS={baseline_ranked_ids:?}");

        let (_, off) = call(&f, &request("abstain", 2048));
        assert_eq!(off["abstained"], true, "{off}");
        assert_eq!(off["abstain_reason"], "weak_evidence", "{off}");
        assert_eq!(off["v3"]["state"], "none", "default-off contract: {off}");
        assert_eq!(ids(&off), Vec::<u64>::new());

        let strong_path =
            request("abstain", 2048).replace("abs_margin_floor=9", "abs_margin_floor=0");
        let (_, strong_off) = call(&f, &strong_path);
        assert_ne!(
            strong_off["abstain_reason"], "weak_evidence",
            "the strong-match control must not enter weak abstention: {strong_off}"
        );

        // The flag is V3-only: enabling it cannot alter V2 abstention or IDs.
        let v2_path = request("abstain", 2048).replace("&render=v3", "");
        let (_, v2_off) = call(&f, &v2_path);
        std::env::set_var("SUBSTRATE_V3_WEAK_EVIDENCE", "1");
        let (_, v2_on) = call(&f, &v2_path);
        assert_eq!(v2_off["context"], v2_on["context"]);
        assert_eq!(v2_off["ids"], v2_on["ids"]);
        assert_eq!(v2_off["source_refs"], v2_on["source_refs"]);
        assert!(v2_off.get("context_v3").is_none() && v2_on.get("context_v3").is_none());
        let (_, strong_on) = call(&f, &strong_path);
        assert_ne!(
            strong_on["abstain_reason"], "weak_evidence",
            "the feature must not turn a strong route into weak abstention: {strong_on}"
        );
        assert_eq!(strong_off["ids"], strong_on["ids"]);
        assert_eq!(strong_off["source_refs"], strong_on["source_refs"]);
        assert_eq!(strong_off["context_v3"], strong_on["context_v3"]);

        let (
            stamp_before_delivery,
            dirty_before_delivery,
            ledger_before_delivery,
            prior_before_delivery,
        ) = {
            let guard = f.0.lock().unwrap();
            let mut ledger_rows = 0usize;
            guard
                .for_each_raw(crate::recall_feedback::LEDGER, &mut |_, _| {
                    ledger_rows += 1;
                    true
                })
                .unwrap();
            (
                guard.change_stamp().unwrap(),
                guard.retrieval_dirty(),
                ledger_rows,
                guard
                    .get_raw(crate::recall_feedback::MEMORY, &1u64.to_be_bytes())
                    .unwrap(),
            )
        };
        for budget in [512usize, 1024, 2048, 8192] {
            let (_, on) = call(&f, &request("abstain", budget));
            assert_eq!(on["abstained"], true, "{on}");
            assert_eq!(on["abstain_reason"], "weak_evidence", "{on}");
            assert_eq!(on["missing_terms"], off["missing_terms"]);
            assert_eq!(on["abstain_coverage"], off["abstain_coverage"]);
            assert_eq!(on["abstain_top_margin"], off["abstain_top_margin"]);
            assert_eq!(on["reranker"]["outcome"], "model");
            let delivered = ids(&on);
            assert_eq!(on["source_refs"], on["v3_delivery"]["source_refs"]);
            assert!(
                on["v3_delivery"]["rendered_bytes"].as_u64().unwrap() <= budget as u64,
                "budget={budget}: {on}"
            );
            if delivered.is_empty() {
                assert_eq!(
                    on["v3"]["state"], "none",
                    "empty fit must keep the abstention: {on}"
                );
                assert!(on["source_refs"].as_array().unwrap().is_empty());
            } else {
                assert!(delivered.iter().all(|id| baseline_ranked_ids.contains(id)), "weak response introduced a non-ranked id: baseline={baseline_ranked_ids:?}, response={on}");
                let positions: Vec<usize> = delivered
                    .iter()
                    .map(|id| {
                        baseline_ranked_ids
                            .iter()
                            .position(|base_id| base_id == id)
                            .unwrap()
                    })
                    .collect();
                assert!(
                    positions.windows(2).all(|w| w[0] < w[1]),
                    "weak response changed post-SRS order: {on}"
                );
                assert_eq!(on["v3"]["state"], "partial", "{on}");
                assert_eq!(on["v3"]["reason"], "weak_match", "{on}");
                assert!(
                    on["context_v3"]
                        .as_str()
                        .unwrap()
                        .contains("do not infer an answer from unrelated notes"),
                    "{on}"
                );
                assert!(on["weak_evidence_warning"]
                    .as_str()
                    .unwrap()
                    .contains("not answer authorization"));
                assert!(on["context"]
                    .as_str()
                    .unwrap()
                    .contains("only in context_v3"));
                for id in &delivered {
                    let hit = on["v3"]["hits"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|h| h["id"].as_u64() == Some(*id))
                        .expect("retained rendered source has V3 hit");
                    assert!(
                        hit["flags"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|f| f.as_str() == Some("weak_evidence_not_answer_authorization")),
                        "retained source m{id} lacks weak-answer warning after fit: {on}"
                    );
                }
                assert!(
                    on["context_v3"]
                        .as_str()
                        .unwrap()
                        .contains("weak_evidence_not_answer_authorization"),
                    "{on}"
                );
            }
            if budget >= 1024 {
                assert!(delivered.iter().all(|id| baseline_ranked_ids.contains(id)));
            }
            assert!(
                on["source_refs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r["id"] != 7 && r["id"] != 8 && r["id"] != 9),
                "private/future/corrupt source escaped: {on}"
            );
            assert!(
                on["candidate_resolution"]["omissions"]["source_withheld_secret_or_corrupt"]
                    .as_u64()
                    .unwrap_or(0)
                    > 0,
                "corrupt fixture must be rejected before weak delivery: {on}"
            );
            assert!(on.get("final_resolution").is_some(), "final read resolution must be attached separately from initial candidate resolution: {on}");
            assert_eq!(on["resolution"], on["final_resolution"], "resolution describes the final read while candidate_resolution remains the earlier snapshot: {on}");
            assert_eq!(on["freshness"]["committed_stamp"], on["store_stamp"]);
            assert_eq!(on["freshness"]["served_stamp"], on["served_index_stamp"]);
        }
        {
            let guard = f.0.lock().unwrap();
            let mut ledger_rows = 0usize;
            guard
                .for_each_raw(crate::recall_feedback::LEDGER, &mut |_, _| {
                    ledger_rows += 1;
                    true
                })
                .unwrap();
            assert_eq!(
                guard.change_stamp().unwrap(),
                stamp_before_delivery,
                "weak evidence render wrote to the store"
            );
            assert_eq!(
                guard.retrieval_dirty(),
                dirty_before_delivery,
                "weak evidence render changed retrieval dirtiness"
            );
            assert_eq!(
                ledger_rows, ledger_before_delivery,
                "weak evidence render wrote learned delivery feedback"
            );
            assert_eq!(
                guard
                    .get_raw(crate::recall_feedback::MEMORY, &1u64.to_be_bytes())
                    .unwrap(),
                prior_before_delivery,
                "non-default SRS prior read unexpectedly wrote learned memory"
            );
        }

        // Entity absence returns before the reranker and cannot opt into weak evidence.
        std::env::set_var("SUBSTRATE_ABSTAIN_ENTITY", "1");
        let entity_path = format!("/context?q=%22UNSEEN-9999%22&k=6&deadline_ms=3000&render=v3&budget_bytes=2048&ns=project/weak");
        let (_, entity) = call(&f, &entity_path);
        assert_eq!(
            entity["abstain_reason"], "query_entity_not_found",
            "{entity}"
        );
        assert_eq!(entity["v3"]["state"], "none", "{entity}");
        assert_eq!(ids(&entity), Vec::<u64>::new());

        // A failed semantic scorer can still trigger the unchanged abstain
        // predicate, but the feature must not retain its candidates.
        std::env::set_var("SUBSTRATE_ABSTAIN_ENTITY", "0");
        set_hook(Some(Arc::new(|_ids, _deadline| {
            Err("synthetic scorer failure".into())
        })));
        let (_, fallback) = call(&f, &request("abstain", 2048));
        assert_eq!(fallback["abstained"], true, "{fallback}");
        assert_eq!(fallback["reranker"]["outcome"], "model_error", "{fallback}");
        assert_eq!(ids(&fallback), Vec::<u64>::new());
        assert!(
            fallback["v3_delivery"]["source_refs"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{fallback}"
        );

        // Concurrent deletion after the candidate read invalidates the store
        // stamp; a missing/revised source therefore fails closed at rehydrate.
        let store = Arc::clone(&f.0);
        set_hook(Some(Arc::new(move |ids, _deadline| {
            if let Some(id) = ids.first() {
                let mut guard = store.lock().unwrap();
                guard.delete_node(*id).map_err(|e| e.to_string())?;
                guard.commit().map_err(|e| e.to_string())?;
            }
            Ok(ids.to_vec())
        })));
        let (_, stale) = call(&f, &request("abstain", 2048));
        assert_eq!(stale["abstained"], true, "{stale}");
        assert_eq!(stale["index_current"], false, "{stale}");
        assert_eq!(
            stale["v3"]["state"], "none",
            "stale index must preserve empty abstention: {stale}"
        );
        assert_eq!(
            stale["weak_evidence_revalidation"]["reason"], "index_stale_at_delivery",
            "{stale}"
        );
        assert!(
            stale["v3_delivery"]["source_refs"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{stale}"
        );
        set_hook(None);
        crate::acl::reset();
    }

    #[test]
    fn reserve_blocking_reranker_returns_200_fused_before_deadline() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t1");
        let base = baseline_ids(&f);
        let _e = env(&[
            ("AUGMEM_ENGINE_RERANK", Some("1")),
            ("SUBSTRATE_CTX_FINISH_RESERVE_MS", Some("400")),
        ]);
        set_hook(Some(blocking()));
        CALLS.store(0, O::SeqCst);
        let t = Instant::now();
        let (c, v) = call(&f, &format!("/context?q={Q}&k=6&deadline_ms=1500"));
        let el = t.elapsed();
        assert_eq!(c, 200, "{v}");
        assert!(el < Duration::from_millis(1500), "{el:?}");
        assert_eq!(v["reranker"]["outcome"], "deadline", "{v}");
        assert_eq!(v["degraded"]["reason"], "rerank_deadline");
        assert_eq!(v["degraded"]["fallback"], "fused_order");
        assert_eq!(v["degraded"]["finish_reserve_ms"], 400);
        assert_eq!(
            ids(&v),
            base,
            "every candidate retained in fused order: {v}"
        );
        assert_eq!(
            v["degraded"]["candidates_retained"].as_u64().unwrap() as usize,
            base.len()
        );
        assert!(v["abstain_top_margin"].is_null());
        assert_eq!(CALLS.load(O::SeqCst), 1);
        wait_idle(&f);
        // v3 render carries the explicit partial state and reason
        let (c3, v3) = call(
            &f,
            &format!("/context?q={Q}&k=6&deadline_ms=1500&render=v3"),
        );
        assert_eq!(c3, 200, "{v3}");
        assert_eq!(v3["v3"]["state"], "partial", "{v3}");
        assert_eq!(v3["v3"]["reason"], "rerank_timeout");
        assert!(v3["context_v3"]
            .as_str()
            .unwrap()
            .contains("state=\"partial\""));
        wait_idle(&f);
        // T5: the next request recovers and reranks normally (model lock and slot released)
        set_hook(Some(reversing()));
        let (cn, vn) = call(&f, &format!("/context?q={Q}&k=6&deadline_ms=3000"));
        assert_eq!(cn, 200, "{vn}");
        assert_eq!(vn["reranker"]["outcome"], "model", "{vn}");
        assert!(vn.get("degraded").is_none());
        let mut a = ids(&vn);
        a.sort();
        let mut b = base.clone();
        b.sort();
        assert_eq!(a, b);
        set_hook(None);
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn reserve_zero_budget_behaviour() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t2");
        let base = baseline_ids(&f);
        let _e = env(&[
            ("AUGMEM_ENGINE_RERANK", Some("1")),
            ("SUBSTRATE_CTX_FINISH_RESERVE_MS", Some("5000")),
        ]); // clamped to budget/2
        set_hook(Some(blocking()));
        let t = Instant::now();
        let (c, v) = call(&f, &format!("/context?q={Q}&k=6&deadline_ms=400"));
        let el = t.elapsed();
        assert!(el < Duration::from_millis(550), "never a hang: {el:?}");
        if c == 200 {
            assert_eq!(v["reranker"]["outcome"], "deadline", "{v}");
            assert_eq!(ids(&v), base);
        } else {
            assert_eq!(c, 504, "{v}");
            assert!(v["outcome"] == "deadline");
        }
        wait_idle(&f);
        set_hook(None);
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn reserve_fast_path_byte_identical() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t3");
        let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("1"))]);
        set_hook(Some(reversing()));
        let (c0, v0) = call(&f, &format!("/context?q={Q}&k=6&deadline_ms=3000"));
        assert_eq!(c0, 200, "{v0}");
        let (cz, vz) = {
            let _z = env(&[("SUBSTRATE_CTX_FINISH_RESERVE_MS", Some("0"))]);
            call(&f, &format!("/context?q={Q}&k=6&deadline_ms=3000"))
        };
        let (c1, v1) = {
            let _r = env(&[("SUBSTRATE_CTX_FINISH_RESERVE_MS", Some("400"))]);
            call(&f, &format!("/context?q={Q}&k=6&deadline_ms=3000"))
        };
        assert_eq!((c0, cz, c1), (200, 200, 200));
        assert_eq!(v0["reranker"]["outcome"], "model");
        assert_eq!(mask(&v0), mask(&vz), "reserve=0 is r22");
        assert_eq!(mask(&v0), mask(&v1), "fast path unchanged by reserve");
        assert!(v1.get("degraded").is_none());
        set_hook(None);
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn reserve_default_off_is_r22_and_gate_cancel_leaves_no_orphan() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t4");
        let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("1"))]);
        set_hook(Some(blocking()));
        let t = Instant::now();
        let (c, v) = call(&f, &format!("/context?q={Q}&k=6&deadline_ms=500"));
        let el = t.elapsed();
        assert_eq!(c, 504, "r22 behaviour without a reserve: {v}");
        assert_eq!(v["outcome"], "deadline");
        assert!(el < Duration::from_millis(800), "{el:?}");
        wait_idle(&f);
        set_hook(Some(reversing()));
        let (cn, vn) = call(&f, &format!("/context?q={Q}&k=6&deadline_ms=3000"));
        assert_eq!(cn, 200, "{vn}");
        assert_eq!(vn["reranker"]["outcome"], "model");
        set_hook(None);
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn empty_store_save_era_is_the_stores_only_era_record() {
        use crate::encode::{Encoder, HashEncoder};
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("empty-era-{}-{nonce}", std::process::id()));
        let mut st = Store::open_native(&path).unwrap();
        assert_eq!(
            sole_era_in(&st),
            None,
            "no era record: the save stays refused"
        );
        let a = HashEncoder::new(4);
        crate::encode::store_era(&mut st, a.era()).unwrap();
        assert_eq!(
            sole_era_in(&st),
            Some(a.era_id()),
            "one era record: that is the era of the first save"
        );
        // an index built over a store with no vectors has no era: this is the case the fallback exists for
        assert!(crate::index::Index::build(&st).unwrap().era().is_none());
        let b = HashEncoder::new(8);
        assert_ne!(a.era_id(), b.era_id());
        crate::encode::store_era(&mut st, b.era()).unwrap();
        assert_eq!(
            sole_era_in(&st),
            None,
            "two era records are ambiguous: refused"
        );
        drop(st);
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn query_hydrate_returns_the_records_with_the_search_and_changes_nothing_when_absent() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t9h");
        let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("0"))]);
        let plain = call(&f, &format!("/query?q={Q}&k=6"));
        assert_eq!(plain.0, 200);
        assert!(
            plain.1.is_array(),
            "legacy shape is a hits array: {}",
            plain.1
        );
        let hits = plain.1.as_array().unwrap().clone();
        assert!(!hits.is_empty(), "the fixture must return hits");
        // absent and 0: byte-identical to today
        let zero = call(&f, &format!("/query?q={Q}&k=6&hydrate=0"));
        assert_eq!(zero.1, plain.1);
        // N: same hits in the same order, plus the first N records exactly as /node/{id} gives them
        let hy = call(&f, &format!("/query?q={Q}&k=6&hydrate=2"));
        assert_eq!(hy.0, 200);
        assert_eq!(hy.1["hits"], plain.1, "same hits, same order");
        let nodes = hy.1["nodes"].as_object().expect("nodes object");
        assert_eq!(nodes.len(), hits.len().min(2));
        for h in hits.iter().take(2) {
            let id = h[0].as_u64().unwrap();
            let n = call(&f, &format!("/node/{id}"));
            assert_eq!(n.0, 200);
            let mut want = n.1.clone();
            if let Some(o) = want.as_object_mut() {
                o.remove("representation");
            }
            assert_eq!(
                nodes[&id.to_string()],
                want,
                "same record as /node/{id}, minus the representation field"
            );
            assert!(nodes[&id.to_string()].get("representation").is_none());
            assert!(
                nodes[&id.to_string()].get("content").is_some()
                    && nodes[&id.to_string()].get("namespace").is_some()
            );
        }
        // with the meta envelope the records ride along and nothing else moves
        let (m0, m1) = (
            call(&f, &format!("/query?q={Q}&k=6&meta=1")),
            call(&f, &format!("/query?q={Q}&k=6&meta=1&hydrate=64")),
        );
        assert_eq!(m0.1["hits"], m1.1["hits"]);
        assert!(m0.1.get("nodes").is_none());
        assert_eq!(
            m1.1["nodes"].as_object().unwrap().len(),
            hits.len(),
            "64 is a cap, not a count"
        );
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn query_gate_default_off_unchanged_and_on_bounds_stuck_caller() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t8");
        let qpath = format!("/query?q={Q}&k=6");
        // default off: /query is not gated; shape identical to explicit "0"
        let off = {
            let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("0"))]);
            call(&f, &qpath)
        };
        let zero = {
            let _e = env(&[
                ("AUGMEM_ENGINE_RERANK", Some("0")),
                ("SUBSTRATE_QUERY_GATE", Some("0")),
            ]);
            call(&f, &qpath)
        };
        assert_eq!(off.0, 200);
        assert!(off.1.is_array(), "legacy shape is a hits array: {}", off.1);
        assert_eq!(off.1, zero.1);
        // flag on, rerank off: success shape unchanged
        let on = {
            let _e = env(&[
                ("AUGMEM_ENGINE_RERANK", Some("0")),
                ("SUBSTRATE_QUERY_GATE", Some("1")),
            ]);
            call(&f, &qpath)
        };
        assert_eq!(on.0, 200);
        assert_eq!(on.1, off.1, "gate on does not change the /query response");
        let (m_off, m_on) = {
            let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("0"))]);
            let a = call(&f, &format!("{qpath}&meta=1"));
            let _g = env(&[("SUBSTRATE_QUERY_GATE", Some("1"))]);
            (a, call(&f, &format!("{qpath}&meta=1")))
        };
        assert_eq!(m_off.1["hits"], m_on.1["hits"]);
        // slot held by a blocked /context: default off => /query still completes; on => 503 busy
        let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("1"))]);
        set_hook(Some(blocking()));
        ENTERED.store(false, O::SeqCst);
        let (st, ix, rb) = (f.0.clone(), f.1.clone(), f.2.clone());
        let holder = std::thread::spawn(move || {
            route(
                &st,
                &ix,
                &format!("/context?q={Q}&k=6&deadline_ms=1500"),
                &rb,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
            )
        });
        let until = Instant::now() + Duration::from_secs(2);
        while !ENTERED.load(O::SeqCst) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let _z = env(&[("AUGMEM_ENGINE_RERANK", Some("0"))]);
            let r = call(&f, &qpath);
            assert_eq!(r.0, 200, "default off: not gated");
        }
        {
            let _z = env(&[
                ("AUGMEM_ENGINE_RERANK", Some("0")),
                ("SUBSTRATE_QUERY_GATE", Some("1")),
            ]);
            let t = Instant::now();
            let r = call(&f, &qpath);
            assert_eq!(r.0, 503, "{}", r.1);
            assert_eq!(r.1["outcome"], "busy");
            assert!(t.elapsed() < Duration::from_millis(100));
        }
        assert_eq!(holder.join().unwrap().0, 504);
        wait_idle(&f);
        // flag on + stuck reranker: bounded by deadline_ms
        {
            let _g = env(&[("SUBSTRATE_QUERY_GATE", Some("1"))]);
            let t = Instant::now();
            let r = call(&f, &format!("{qpath}&deadline_ms=300"));
            let el = t.elapsed();
            assert_eq!(r.0, 504, "{}", r.1);
            assert!(
                el < Duration::from_millis(700),
                "stuck /query bounded: {el:?}"
            );
        }
        wait_idle(&f);
        set_hook(None);
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn partial_prehydrated_matches_locked_and_needs_no_store_lock() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _b = base_env();
        let f = fixture("t10");
        let base = baseline_ids(&f);
        let _e = env(&[("AUGMEM_ENGINE_RERANK", Some("1"))]);
        let run = |flag: &str, hold: bool| {
            let _p = env(&[("SUBSTRATE_CTX_PARTIAL_PREHYDRATED", Some(flag))]);
            set_hook(Some(blocking()));
            ENTERED.store(false, O::SeqCst);
            let (st, ix, rb) = (f.0.clone(), f.1.clone(), f.2.clone());
            let t = Instant::now();
            let h = std::thread::spawn(move || {
                route(
                    &st,
                    &ix,
                    &format!("/context?q={Q}&k=6&deadline_ms=600"),
                    &rb,
                    &None,
                    &mut std::io::Cursor::new(Vec::<u8>::new()),
                )
            });
            let until = Instant::now() + Duration::from_secs(2);
            while !ENTERED.load(O::SeqCst) {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(2));
            }
            let guard = if hold {
                Some(f.0.lock().unwrap())
            } else {
                None
            };
            let r = h.join().unwrap();
            let el = t.elapsed();
            drop(guard);
            wait_idle(&f);
            (r, el)
        };
        let ((c0, v0), _) = run("0", false);
        assert_eq!(c0, 504, "{v0}");
        assert_eq!(v0["partial"], true);
        let locked_ids = ids(&v0);
        assert_eq!(locked_ids, base, "{v0}");
        let ((c1, v1), _) = run("0", true); // r22 defect: store busy => no evidence
        assert_eq!(c1, 504);
        assert_eq!(v1["partial_unavailable"], "store_busy", "{v1}");
        assert!(ids(&v1).is_empty());
        let ((c2, v2), el2) = run("1", true);
        assert_eq!(c2, 504, "{v2}");
        assert_eq!(v2["partial"], true);
        assert_eq!(v2["evidence_available"], true);
        assert!(v2.get("partial_unavailable").is_none());
        assert_eq!(
            ids(&v2),
            locked_ids,
            "same evidence as the lock-based partial"
        );
        assert!(v2["context"].as_str().unwrap().contains("PARTIAL"));
        assert!(el2 < Duration::from_millis(600 + 80), "{el2:?}");
        set_hook(None);
        drop(f.0);
        let _ = std::fs::remove_dir_all(&f.3);
    }

    #[test]
    fn parent_chunk_context_route_keeps_v2_and_companion_refs_separate() {
        let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let _base = base_env();
        let _env = env(&[
            ("SUBSTRATE_ACL", Some("0")),
            ("SUBSTRATE_ABSTAIN_ENTITY", Some("0")),
            ("SUBSTRATE_CONTEXT_COMPANIONS", Some("1")),
            ("SUBSTRATE_V3_PARENT_CHUNK_CONTEXT", Some("0")),
            ("AUGMEM_ENGINE_RERANK", Some("1")),
            ("SUBSTRATE_RECALL_V2", Some("none")),
        ]);
        let dir = std::env::temp_dir().join(format!(
            "wire-parent-chunk-v3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = Store::open_native(&dir).unwrap();
        let parent_text = format!("Earlier source: the person worked as an occupational therapist. {}Later source: zebrafoo procedure for turning a blue gear.", "zebrafoo procedure maintenance record. ".repeat(8));
        let mut parent = crate::node::Node::new(
            100,
            "source conversation",
            &parent_text,
            "project/parent/evidence",
            crate::node::Class::Memory,
            "fixture",
            1_760_000_000,
        );
        parent.source = Some("fixture:parent".into());
        let child_start = parent_text.find("Later source:").unwrap();
        let child_text = &parent_text[child_start..];
        let mut child = crate::node::Node::new(
            101,
            parent.title.clone(),
            child_text,
            parent.namespace.clone(),
            crate::node::Class::Memory,
            "fixture",
            parent.created_at,
        );
        child.source = parent.source.clone();
        child.parent = Some(parent.id);
        child.chunk_ix = Some(1);
        child.chunk_span = Some((child_start as u32, parent_text.len() as u32));
        child.content_hash = *blake3::hash(child_text.as_bytes()).as_bytes();
        store.put_node(&parent).unwrap();
        store.put_node(&child).unwrap();
        for id in 102..110u64 {
            let filler = crate::node::Node::new(
                id,
                format!("zebrafoo note {id}"),
                format!("zebrafoo unrelated note {id} with a distinct maintenance procedure."),
                parent.namespace.clone(),
                crate::node::Class::Memory,
                "fixture",
                1_760_000_000,
            );
            store.put_node(&filler).unwrap();
        }
        store.commit().unwrap();
        let index = crate::index::Index::build(&store).unwrap();
        let stamp = store.change_stamp().unwrap();
        let f: Fx = (
            Arc::new(Mutex::new(store)),
            Arc::new(std::sync::RwLock::new(Some((stamp, index)))),
            Arc::new(AtomicBool::new(false)),
            dir,
        );
        set_hook(Some(Arc::new(|ids, _| {
            let mut ordered = Vec::with_capacity(ids.len());
            if ids.contains(&101) {
                ordered.push(101);
            }
            ordered.extend(ids.iter().copied().filter(|id| *id != 101 && *id != 100));
            if ids.contains(&100) {
                ordered.push(100);
            }
            Ok(ordered)
        })));
        let path = "/context?q=zebrafoo%20procedure&k=6&deadline_ms=3000&render=v3&budget_bytes=2048&ns=project/parent";
        let (off_status, off) = call(&f, path);
        assert_eq!(off_status, 200, "{off}");
        assert!(
            off.get("source_companions").is_some(),
            "companions gate should run in this route fixture: {off}"
        );
        assert!(!off["v3_delivery"]["source_refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == 100));
        std::env::set_var("SUBSTRATE_V3_PARENT_CHUNK_CONTEXT", "1");
        let (on_status, on) = call(&f, path);
        assert_eq!(on_status, 200, "{on}");
        assert_eq!(off["ids"], on["ids"], "V2 primary IDs changed");
        assert_eq!(
            off["source_refs"], on["source_refs"],
            "V2 source references changed"
        );
        assert_eq!(
            mask(&off["context"]),
            mask(&on["context"]),
            "V2 context changed beyond observed time"
        );
        assert_eq!(
            off["source_companions"]["source_refs"], on["source_companions"]["source_refs"],
            "existing companion sources changed"
        );
        let v3_before = off["v3_delivery"]["source_refs"].as_array().unwrap();
        let v3_after = on["v3_delivery"]["source_refs"].as_array().unwrap();
        for primary in v3_before {
            let id = primary["id"].as_u64().unwrap();
            let after = v3_after
                .iter()
                .find(|reference| reference["id"].as_u64() == Some(id))
                .expect("primary V3 source retained");
            assert_eq!(
                primary["rendered_excerpt_blake3"], after["rendered_excerpt_blake3"],
                "V3 primary body changed for {id}"
            );
            assert_eq!(
                primary["rendered_excerpt_bytes"], after["rendered_excerpt_bytes"],
                "V3 primary length changed for {id}"
            );
        }
        assert!(
            !on["v3_margins"]
                .as_array()
                .unwrap()
                .iter()
                .any(|pair| pair[0] == 100),
            "parent is contextual source, never an independently ranked candidate: {on}"
        );
        assert_eq!(
            on["source_parent_context"]["delivered"], 1,
            "parent should attach from the admitted candidate pool: {on}"
        );
        assert!(on["source_parent_context"]["source_refs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["kind"] == "parent_chunk_context"));
        assert!(
            !on["source_refs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == 100),
            "parent must not enter V2 ranked references"
        );
        assert!(
            !on["source_companions"]["source_refs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == 100),
            "parent must not be mislabeled as an adjacent companion"
        );
        let parent_ref = on["v3_delivery"]["source_refs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == 100)
            .expect("parent V3 delivery ref");
        assert_eq!(parent_ref["kind"], "parent_chunk_context");
        assert_eq!(parent_ref["anchor_id"], 101);
        assert!(on["context_v3"]
            .as_str()
            .unwrap()
            .contains("PARENT_CONTEXT"));
        assert_eq!(
            crate::context::recall_document_v3(&on["v3"]).unwrap(),
            on["context_v3"]
        );
        set_hook(None);
    }
}
// hangup regression tests (run with --test-threads=1: connection counts and fds are process-wide).
// A real TcpListener + spawn_conn + handle, a local client that connects, sends (part of) a request and hangs
// up abruptly (FIN, or RST via SO_LINGER 0) at several points. Asserts: the server closes its fd, no socket is
// left in CLOSE-WAIT, the live-connection count returns to its base and the long work was cancelled.
#[cfg(all(test, unix))]
mod hangup_regress_tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    pub(super) static ENTERED: AtomicUsize = AtomicUsize::new(0);
    pub(super) static EXITED: AtomicUsize = AtomicUsize::new(0);
    pub(super) static FINISHED: AtomicUsize = AtomicUsize::new(0);
    static SERIAL: Mutex<()> = Mutex::new(());
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Srv {
        port: u16,
        stop: Arc<std::sync::atomic::AtomicBool>,
        th: Option<std::thread::JoinHandle<()>>,
        dir: std::path::PathBuf,
    }
    impl Srv {
        fn start() -> Srv {
            let dir = std::env::temp_dir().join(format!(
                "hangup-regress-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let store = Arc::new(Mutex::new(Store::open(&dir, 1).unwrap()));
            let idx = Arc::new(std::sync::RwLock::new(None));
            let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let st2 = Arc::clone(&stop);
            let th = std::thread::spawn(move || {
                for s in l.incoming() {
                    if st2.load(SeqCst) {
                        break;
                    }
                    if let Ok(s) = s {
                        let (store, idx, rb) = (
                            Arc::clone(&store),
                            Arc::clone(&idx),
                            Arc::clone(&rebuilding),
                        );
                        spawn_conn(s, move |s| handle(&store, &idx, s, None, &rb));
                    }
                }
            });
            Srv {
                port,
                stop,
                th: Some(th),
                dir,
            }
        }
        fn connect(&self) -> TcpStream {
            TcpStream::connect(("127.0.0.1", self.port)).unwrap()
        }
    }
    impl Drop for Srv {
        fn drop(&mut self) {
            self.stop.store(true, SeqCst);
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(t) = self.th.take() {
                let _ = t.join();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    /// Waits for leftover handler threads (pre-fix, cancelled work keeps running) so tests do not bleed.
    struct Settle(usize);
    impl Drop for Settle {
        fn drop(&mut self) {
            wait_until(12_000, || ACTIVE_CONNS.load(SeqCst) <= self.0);
        }
    }
    fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
        let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        while std::time::Instant::now() < end {
            if f() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        f()
    }
    /// Server-side sockets in CLOSE-WAIT (state 08) whose local port is `port`.
    fn close_wait_on(port: u16) -> usize {
        let t = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
        t.lines()
            .skip(1)
            .filter(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.len() > 3
                    && f[3] == "08"
                    && f[1]
                        .rsplit(':')
                        .next()
                        .and_then(|p| u16::from_str_radix(p, 16).ok())
                        == Some(port)
            })
            .count()
    }
    fn sock_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .filter(|e| {
                        std::fs::read_link(e.path())
                            .map(|p| p.to_string_lossy().starts_with("socket:"))
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0)
    }
    fn rst_close(s: TcpStream) {
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &l as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as u32,
            );
        }
        drop(s);
    }
    fn reset() {
        ENTERED.store(0, SeqCst);
        EXITED.store(0, SeqCst);
        FINISHED.store(0, SeqCst);
    }
    #[derive(Clone, Copy)]
    enum How {
        Fin,
        Rst,
    }
    fn hang_up(c: TcpStream, how: How) {
        match how {
            How::Fin => drop(c),
            How::Rst => rst_close(c),
        }
    }
    /// n clients send a complete request for the long job, then hang up while it runs.
    fn hangup_during_work(path: &str, n: usize, how: How) {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let base_conns = ACTIVE_CONNS.load(SeqCst);
        let _settle = Settle(base_conns);
        let base_fds = sock_fds();
        let srv = Srv::start();
        let mut clients = Vec::new();
        for _ in 0..n {
            let mut c = srv.connect();
            write!(c, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            clients.push(c);
        }
        assert!(
            wait_until(5_000, || ENTERED.load(SeqCst) == n),
            "all {n} jobs started"
        );
        assert_eq!(
            ACTIVE_CONNS.load(SeqCst),
            base_conns + n,
            "n live connections while the work runs"
        );
        // M8: the client waits longer than the half-close window (SUBSTRATE_HANGUP_HALFCLOSE_MS, 50 ms) before it leaves
        std::thread::sleep(std::time::Duration::from_millis(150));
        for c in clients {
            hang_up(c, how);
        }
        let released = wait_until(3_000, || ACTIVE_CONNS.load(SeqCst) == base_conns);
        let cancelled = wait_until(2_000, || EXITED.load(SeqCst) == n);
        let fds_closed = wait_until(2_000, || sock_fds() <= base_fds + 1); // +1 = the test listener
        let cw = close_wait_on(srv.port);
        let finished = FINISHED.load(SeqCst);
        assert!(
            released,
            "live-connection count must return to {base_conns}, is {}",
            ACTIVE_CONNS.load(SeqCst)
        );
        assert!(
            cancelled,
            "work must be cancelled: exited {} of {n}",
            EXITED.load(SeqCst)
        );
        assert_eq!(
            finished, 0,
            "no job may run to completion for a client that left"
        );
        assert!(
            fds_closed,
            "server must close its fds: {} sockets vs base {}",
            sock_fds(),
            base_fds + 1
        );
        assert_eq!(cw, 0, "no server socket may sit in CLOSE-WAIT");
    }
    /// One client sends `bytes` (maybe nothing), waits until the server has accepted it, hangs up.
    fn hangup_partial(bytes: &[u8], how: How) {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let base_conns = ACTIVE_CONNS.load(SeqCst);
        let _settle = Settle(base_conns);
        let base_fds = sock_fds();
        let srv = Srv::start();
        let mut c = srv.connect();
        if !bytes.is_empty() {
            c.write_all(bytes).unwrap();
        }
        assert!(
            wait_until(3_000, || ACTIVE_CONNS.load(SeqCst) == base_conns + 1),
            "connection accepted"
        );
        hang_up(c, how);
        assert!(
            wait_until(3_000, || ACTIVE_CONNS.load(SeqCst) == base_conns),
            "slot released after hangup"
        );
        assert!(
            wait_until(2_000, || sock_fds() <= base_fds + 1),
            "server fd closed"
        );
        assert_eq!(close_wait_on(srv.port), 0, "no CLOSE-WAIT");
    }

    #[test]
    fn hangup_before_request_releases_slot_and_fd() {
        hangup_partial(b"", How::Fin);
    }
    #[test]
    fn hangup_mid_request_line_releases_slot_and_fd() {
        hangup_partial(b"GET /_hangup_test/sl", How::Fin);
    }
    #[test]
    fn hangup_mid_headers_releases_slot_and_fd() {
        hangup_partial(
            b"GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Partial: abc",
            How::Rst,
        );
    }
    #[test]
    fn hangup_fin_during_work_cancels_and_releases() {
        hangup_during_work("/_hangup_test/slow", 1, How::Fin);
    }
    #[test]
    fn hangup_rst_during_work_cancels_and_releases() {
        hangup_during_work("/_hangup_test/slow", 1, How::Rst);
    }
    #[test]
    fn hangup_fin_during_gated_work_cancels_and_releases() {
        hangup_during_work("/_hangup_test/slow_gated?deadline_ms=20000", 1, How::Fin);
    }
    #[test]
    fn hangup_rst_during_gated_work_cancels_and_releases() {
        hangup_during_work("/_hangup_test/slow_gated?deadline_ms=20000", 1, How::Rst);
    }
    #[test]
    fn hangup_burst_of_40_clients_during_work_leaves_no_connections() {
        hangup_during_work("/_hangup_test/slow", 40, How::Fin);
    }
    #[test]
    fn hangup_burst_of_40_resets_during_work_leaves_no_connections() {
        hangup_during_work("/_hangup_test/slow", 40, How::Rst);
    }
    #[test]
    fn live_client_is_not_cancelled_and_gets_its_answer() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let base_conns = ACTIVE_CONNS.load(SeqCst);
        let _settle = Settle(base_conns);
        let srv = Srv::start();
        let mut c = srv.connect();
        write!(c, "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.contains("\"alive\""), "{out}");
        assert!(
            wait_until(3_000, || ACTIVE_CONNS.load(SeqCst) == base_conns),
            "slot released after a normal answer"
        );
    }
    #[test]
    fn halfclose_client_is_served_not_cancelled_but_rst_still_cancels() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let base_conns = ACTIVE_CONNS.load(SeqCst);
        let _settle = Settle(base_conns);
        let srv = Srv::start();
        let mut c = srv.connect();
        write!(
            c,
            "GET /_hangup_test/slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap(); // FIN right behind the request: nc -N / proxy style
        assert!(
            wait_until(5_000, || ENTERED.load(SeqCst) == 1),
            "job started"
        );
        std::thread::sleep(std::time::Duration::from_millis(700)); // ~140 checkpoint probes
        assert_eq!(
            EXITED.load(SeqCst),
            0,
            "a half-close must not cancel the job"
        );
        assert_eq!(
            ACTIVE_CONNS.load(SeqCst),
            base_conns + 1,
            "slot still held while it is served"
        );
        rst_close(c); // now the client really leaves
        assert!(
            wait_until(3_000, || EXITED.load(SeqCst) == 1),
            "RST after a half-close cancels the job"
        );
        assert_eq!(FINISHED.load(SeqCst), 0);
        assert!(
            wait_until(3_000, || ACTIVE_CONNS.load(SeqCst) == base_conns),
            "slot released"
        );
    }
    #[test]
    fn late_fin_after_the_window_is_a_hangup_even_if_the_client_first_looked_alive() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let base_conns = ACTIVE_CONNS.load(SeqCst);
        let _settle = Settle(base_conns);
        let srv = Srv::start();
        let mut c = srv.connect();
        write!(
            c,
            "GET /_hangup_test/slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        assert!(
            wait_until(5_000, || ENTERED.load(SeqCst) == 1),
            "job started"
        );
        std::thread::sleep(std::time::Duration::from_millis(400)); // client waited, then gave up with a plain close (FIN)
        drop(c);
        assert!(
            wait_until(3_000, || EXITED.load(SeqCst) == 1),
            "late FIN cancels the job"
        );
        assert_eq!(FINISHED.load(SeqCst), 0);
        assert!(
            wait_until(3_000, || ACTIVE_CONNS.load(SeqCst) == base_conns),
            "slot released"
        );
    }
    #[test]
    fn gate_run_returns_499_and_cancels_worker_when_peer_gone() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (srv, _) = l.accept().unwrap();
        let _scope = hangup::install(&srv);
        let gate = Arc::new(context_deadline::Gate::default());
        let worker_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let wd = Arc::clone(&worker_done);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(250));
            drop(c);
        });
        let t0 = std::time::Instant::now();
        let r = gate.run(std::time::Duration::from_secs(10), move |run| {
            for _ in 0..5000 {
                if run.checkpoint(4).is_err() {
                    wd.store(true, SeqCst);
                    return (504, serde_json::json!({}));
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            (200, serde_json::json!({}))
        });
        assert_eq!(r.0, 499, "{r:?}");
        assert_eq!(r.1["outcome"], "client_gone");
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "returned at the hangup, not the deadline: {:?}",
            t0.elapsed()
        );
        assert!(
            wait_until(1_000, || worker_done.load(SeqCst)),
            "worker saw the cancel at its next checkpoint"
        );
        let ok = gate.run(std::time::Duration::from_secs(2), |_| {
            (200, serde_json::json!({"ok": true}))
        });
        assert_eq!(ok.0, 200, "{ok:?}");
    }
}

#[cfg(test)]
mod nonblock_refresh_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};

    fn small_store(tag: &str) -> (std::path::PathBuf, Store) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("m11-{tag}-{}-{nanos}", std::process::id()));
        let mut st = Store::open_native(&dir).unwrap();
        let n = crate::node::Node::new(
            1,
            "fixture",
            "oldquokkarecord",
            "project/fixture",
            crate::node::Class::Memory,
            "test",
            1,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        (dir, st)
    }

    #[test]
    fn wait_zero_cap_never_sleeps_and_never_finishes_early() {
        let t = Instant::now();
        let r = wait_refresh_bounded(
            &|| false,
            &|| false,
            Duration::ZERO,
            Duration::from_millis(5),
        );
        assert_eq!(r, RefreshWait::Capped);
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn wait_finishes_gone_or_caps_whichever_comes_first() {
        let done = Arc::new(AtomicBool::new(false));
        let d2 = Arc::clone(&done);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            d2.store(true, Ordering::SeqCst);
        });
        let r = wait_refresh_bounded(
            &|| done.load(Ordering::SeqCst),
            &|| false,
            Duration::from_secs(5),
            Duration::from_millis(5),
        );
        assert_eq!(r, RefreshWait::Finished);
        let t0 = Instant::now();
        let r = wait_refresh_bounded(
            &|| false,
            &|| t0.elapsed() > Duration::from_millis(40),
            Duration::from_secs(5),
            Duration::from_millis(5),
        );
        assert_eq!(r, RefreshWait::ClientGone);
        assert!(t0.elapsed() < Duration::from_secs(2));
        let t1 = Instant::now();
        let r = wait_refresh_bounded(
            &|| false,
            &|| false,
            Duration::from_millis(120),
            Duration::from_millis(5),
        );
        assert_eq!(r, RefreshWait::Capped);
        assert!(
            t1.elapsed() >= Duration::from_millis(120) && t1.elapsed() < Duration::from_secs(3)
        );
    }

    #[test]
    fn await_detaches_a_slow_worker_and_reaps_a_finished_one() {
        let slow = std::thread::spawn(|| std::thread::sleep(Duration::from_millis(1500)));
        let t = Instant::now();
        assert_eq!(
            await_refresh_worker_with(slow, Duration::ZERO, &|| false),
            RefreshWait::Capped
        );
        assert!(
            t.elapsed() < Duration::from_millis(700),
            "zero cap must not join: {:?}",
            t.elapsed()
        );
        let quick = std::thread::spawn(|| std::thread::sleep(Duration::from_millis(30)));
        assert_eq!(
            await_refresh_worker_with(quick, Duration::from_secs(5), &|| false),
            RefreshWait::Finished
        );
    }

    #[test]
    fn await_returns_at_once_when_the_real_client_socket_hangs_up() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cli = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut srv, _) = l.accept().unwrap();
        let _scope = hangup::install(&srv);
        cli.write_all(b"GET /query?q=x HTTP/1.1\r\n\r\n").unwrap();
        let mut buf = [0u8; 64];
        let _ = srv.read(&mut buf).unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(cli);
        });
        let slow = std::thread::spawn(|| std::thread::sleep(Duration::from_secs(5)));
        let t = Instant::now();
        let r = await_refresh_worker_with(slow, Duration::from_secs(20), &|| {
            hangup::enabled() && hangup::current_gone()
        });
        assert_eq!(r, RefreshWait::ClientGone, "after {:?}", t.elapsed());
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "hangup must end the wait, took {:?}",
            t.elapsed()
        );
        closer.join().unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn refresh_thread_nice_is_per_thread() {
        let get = || unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let main_before = get();
        let (before, after) = std::thread::spawn(move || {
            let b = get();
            lower_refresh_priority();
            (b, get())
        })
        .join()
        .unwrap();
        assert!(after >= before && after <= 19, "{before} -> {after}");
        assert_eq!(after, (before + refresh_nice_inc()).min(19));
        assert_eq!(
            get(),
            main_before,
            "the calling (request) thread must not be niced"
        );
    }

    #[test]
    fn swap_does_not_queue_new_readers_behind_a_long_reader() {
        let (dir, st) = small_store("swap");
        let ix_old = crate::index::Index::build(&st).unwrap();
        let ix_new = crate::index::Index::build(&st).unwrap();
        let idx: Arc<RwLock<Option<Served>>> = Arc::new(RwLock::new(Some((1u64, ix_old))));
        let long = Arc::clone(&idx);
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let g = long.read().unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(900));
            drop(g);
        });
        rx.recv().unwrap();
        let w = Arc::clone(&idx);
        let swapper = std::thread::spawn(move || install_refreshed_index(&w, 2, ix_new));
        std::thread::sleep(Duration::from_millis(100));
        let t = Instant::now();
        {
            let g = idx.read().unwrap();
            assert_eq!(
                g.as_ref().unwrap().0,
                1,
                "previous index still served while the swap waits"
            );
        }
        assert!(
            t.elapsed() < Duration::from_millis(400),
            "a new reader queued behind the pending swap: {:?}",
            t.elapsed()
        );
        holder.join().unwrap();
        assert!(swapper.join().unwrap());
        assert_eq!(idx.read().unwrap().as_ref().unwrap().0, 2);
        assert!(
            !install_refreshed_index(&idx, 2, crate::index::Index::build(&st).unwrap()),
            "an equal stamp is not re-installed"
        );
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn query_trigger_does_not_join_a_slow_rebuild_and_the_new_index_lands() {
        let (dir, mut st) = small_store("trigger");
        let old_stamp = st.change_stamp().unwrap();
        let old_ix = crate::index::Index::build(&st).unwrap();
        equiv_installed(st.retrieval_dirty());
        let mut n = crate::node::Node::new(
            1,
            "fixture",
            "newquokkarecord",
            "project/fixture",
            crate::node::Class::Memory,
            "test",
            1,
        );
        n.content = "newquokkarecord".to_string();
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        let new_stamp = st.change_stamp().unwrap();
        assert_ne!(new_stamp, old_stamp);
        *REFRESH_SLOW.lock().unwrap() = st.snapshot_path().map(|p| (p, 2500));
        let store = Arc::new(Mutex::new(st));
        let idx: Arc<RwLock<Option<Served>>> = Arc::new(RwLock::new(Some((old_stamp, old_ix))));
        let gate = Arc::new(AtomicBool::new(false));
        let began = Instant::now();
        refresh_if_stale_mode(&store, &idx, &gate, true, false);
        let took = began.elapsed();
        assert!(
            took < Duration::from_millis(1200),
            "wait_for_build must not join the 2.5 s rebuild: {took:?}"
        );
        assert!(gate.load(Ordering::Acquire), "the rebuild is in flight");
        assert_eq!(
            idx.read().unwrap().as_ref().unwrap().0,
            old_stamp,
            "previous index is served meanwhile"
        );
        let again = Instant::now();
        refresh_if_stale_mode(&store, &idx, &gate, true, false);
        assert!(
            again.elapsed() < Duration::from_millis(500),
            "a second trigger returns at once and spawns nothing"
        );
        let until = Instant::now() + Duration::from_secs(20);
        while gate.load(Ordering::Acquire) {
            assert!(Instant::now() < until, "rebuild never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
        {
            let g = idx.read().unwrap();
            let (stamp, ix) = g.as_ref().unwrap();
            assert_eq!(*stamp, new_stamp);
            assert_eq!(ix.term_df("newquokkarecord"), 1);
        }
        *REFRESH_SLOW.lock().unwrap() = None;
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(all(test, feature = "kalm"))]
#[path = "turn_context_wire_tests.rs"]
mod turn_context_wire_tests;

#[cfg(test)]
mod native_mcp_context_parity_tests {
    use super::*;

    fn normalize(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn normalize_observed_render_time(s: &str) -> String {
        let compact = normalize(s);
        let mut rest = compact.as_str();
        let mut stable = String::with_capacity(compact.len());
        while !rest.is_empty() {
            let date = rest.find("asof=\"").map(|i| (i, "asof=\""));
            let unix = rest.find("observed Unix ").map(|i| (i, "observed Unix "));
            let next = match (date, unix) {
                (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let Some((index, marker)) = next else {
                stable.push_str(rest);
                break;
            };
            stable.push_str(&rest[..index]);
            let after_marker = &rest[index + marker.len()..];
            if marker == "asof=\"" {
                stable.push_str("asof=<observed-date>");
                let Some((_, after_value)) = after_marker.split_once('\"') else {
                    break;
                };
                rest = after_value;
            } else {
                stable.push_str("observed Unix <observed-time>");
                let digits = after_marker.bytes().take_while(u8::is_ascii_digit).count();
                rest = &after_marker[digits..];
            }
        }
        stable
    }

    #[test]
    fn project_scope_record_membership_returns_bound_project_plus_unfiled_never_other_projects() {
        const CHILD_MARKER: &str = "F6_SCOPE_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wire::native_mcp_context_parity_tests::project_scope_record_membership_returns_bound_project_plus_unfiled_never_other_projects",
                    "--nocapture",
                ])
                .env(CHILD_MARKER, "1")
                .env("SUBSTRATE_PROJECT_BINDING", "proj2")
                .env("SUBSTRATE_PROJECT_ALIAS_FILE", "")
                .env("SUBSTRATE_LANES", "1")
                .env("AUGMEM_ENGINE_RERANK", "0")
                .output()
                .expect("spawn isolated F6 scope test process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success()
                    && stdout.contains("running 1 test")
                    && stdout.contains("... ok"),
                "isolated F6 scope child failed (status={}):\nstdout:\n{}\nstderr:\n{}",
                output.status,
                stdout,
                stderr
            );
            return;
        }
        // child: real-shaped store — proj2 bank rows, another project (cleaning), unfiled rows
        let dir = std::env::temp_dir().join(format!("f6-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut st = Store::open_native(&dir).unwrap();
        let mk = |id: u64, ns: &str, content: &str| {
            crate::node::Node::new(
                id,
                &format!("t{id}"),
                content,
                ns,
                crate::node::Class::Memory,
                "test",
                1,
            )
        };
        // 6 proj2 records
        for i in 1..=6u64 {
            let mut n = mk(
                i,
                "projects.proj2.coordination",
                &format!("proj2 coordination fact number {i} about the meter deployment"),
            );
            n.organization = Some(crate::organization::Scope::new("personal", "proj2").unwrap());
            st.put_node(&n).unwrap();
        }
        // 6 records filed to ANOTHER project (leak fence)
        for i in 7..=12u64 {
            let mut n = mk(
                i,
                "projects.cleaning.notes",
                &format!("cleaning crew schedule entry {i} mop bucket rotation"),
            );
            n.organization = Some(crate::organization::Scope::new("personal", "cleaning").unwrap());
            st.put_node(&n).unwrap();
        }
        // 4 unfiled personal rows (organization None)
        for i in 13..=16u64 {
            st.put_node(&mk(
                i,
                "personal/notes",
                &format!("unfiled personal observation {i} about the meter deployment"),
            ))
            .unwrap();
        }
        st.commit().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        let stamp = st.change_stamp().unwrap();
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // bound scope via binding default (no ?project): must return proj2 + unfiled, NEVER cleaning
        let path = "/query?q=meter%20deployment&k=6&project_scoped=1";
        let (code, body) = route(
            &store,
            &idx,
            path,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code, 200, "{}", body);
        // /query returns either {"ids":[…]} or a bare [[id,score],…] array in
        // test envs; accept both shapes.
        let ids_json = if body.is_array() {
            body.clone()
        } else {
            body["ids"].clone()
        };
        let ids: Vec<u64> = ids_json
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| {
                v.as_u64().or_else(|| {
                    v.as_array()
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_u64())
                })
            })
            .collect();
        assert!(!ids.is_empty(), "bound scope returned zero hits: {}", body);
        assert!(ids.len() <= 6, "k not respected: {} hits", ids.len());
        for id in &ids {
            assert!(
                id <= &6 || (13..=16).contains(id),
                "LEAK: cleaning row {id} surfaced under proj2 scope"
            );
        }
        // unbound (no params) still returns the full mixed pool (legacy parity)
        let path2 = "/query?q=meter%20deployment&k=6";
        let (code2, body2) = route(
            &store,
            &idx,
            path2,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code2, 200, "{}", body2);
        // explicit project= form (slug) equals the binding-default run
        let path3 = "/query?q=meter%20deployment&k=6&project=proj2";
        let (code3, body3) = route(
            &store,
            &idx,
            path3,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code3, 200, "{}", body3);
        assert_eq!(
            body3["ids"], body["ids"],
            "explicit project= must match binding-default scope"
        );
    }

    #[test]
    fn runtime_context_matches_wire_route_for_principal_scope_navigation_and_rendered_sources() {
        const CHILD_MARKER: &str = "AUGMEM_MCP_PARITY_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wire::native_mcp_context_parity_tests::runtime_context_matches_wire_route_for_principal_scope_navigation_and_rendered_sources",
                    "--nocapture",
                ])
                .env(CHILD_MARKER, "1")
                .env("SUBSTRATE_ACL", "1")
                .env("SUBSTRATE_RECALL_V2", "refmap")
                .env("AUGMEM_ENGINE_RERANK", "0")
                .output()
                .expect("spawn isolated MCP parity test process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success()
                    && stdout.contains("running 1 test")
                    && stdout.contains("... ok"),
                "isolated parity child failed or did not run exactly one test (status={}):\nstdout:\n{}\nstderr:\n{}",
                output.status,
                stdout,
                stderr
            );
            return;
        }

        crate::acl::set_current(crate::acl::Ctx::Header(
            crate::acl::Requester::parse_header("space=alpha; sub=user:alice; role=member")
                .unwrap(),
        ));

        let dir = std::env::temp_dir().join(format!("mcp-context-parity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut st = Store::open_native(&dir).unwrap();
        let mut alpha = crate::node::Node::new(
            1,
            "Copper Finch project navigation",
            "Copper Finch wiki and migration ledger source",
            "project/finch/navigation",
            crate::node::Class::Reference,
            "fixture",
            1,
        );
        alpha.owner_space = Some("alpha".into());
        alpha.project_navigation = Some(serde_json::from_value(serde_json::json!({"project":"Copper Finch","wiki":"/var/lib/augmem/wiki/copper-finch.md","git":"/var/lib/augmem/augmem.git"})).unwrap());
        let mut beta = crate::node::Node::new(
            2,
            "Copper Finch confidential",
            "Copper Finch wiki private beta material",
            "project/finch/private",
            crate::node::Class::Memory,
            "fixture",
            1,
        );
        beta.owner_space = Some("beta".into());
        st.put_node(&alpha).unwrap();
        st.put_node(&beta).unwrap();
        st.commit().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        let stamp = st.change_stamp().unwrap();
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let direct_path =
            "/context?q=Copper%20Finch%20wiki&k=3&ns=project/finch&render=v3&budget_bytes=2048";
        let direct = route(
            &store,
            &idx,
            direct_path,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(direct.0, 200, "{}", direct.1);
        let runtime = RetrievalRuntime::new(Arc::clone(&store));
        let mut via_mcp = runtime.context(&serde_json::json!({"query":"Copper Finch wiki","k":3,"ns":"project/finch","render":"v3","budget_bytes":2048}));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while via_mcp.0 == 503 && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(10));
            via_mcp = runtime.context(&serde_json::json!({"query":"Copper Finch wiki","k":3,"ns":"project/finch","render":"v3","budget_bytes":2048}));
        }
        assert_eq!(via_mcp.0, 200, "{}", via_mcp.1);
        let (http, mcp) = (&direct.1, &via_mcp.1);
        assert_eq!(http["ids"], mcp["ids"]);
        assert_eq!(http["source_refs"], mcp["source_refs"]);
        assert_eq!(
            http["v3_delivery"]["source_refs"],
            mcp["v3_delivery"]["source_refs"]
        );
        assert_eq!(
            normalize_observed_render_time(http["context"].as_str().unwrap()),
            normalize_observed_render_time(mcp["context"].as_str().unwrap())
        );
        assert_eq!(
            normalize_observed_render_time(http["context_v3"].as_str().unwrap()),
            normalize_observed_render_time(mcp["context_v3"].as_str().unwrap())
        );
        assert_eq!(http["ids"], serde_json::json!([1]));
        assert_eq!(
            http["source_refs"][0]["content_blake3"],
            blake3::hash(alpha.content.as_bytes()).to_hex().to_string()
        );
        assert!(http["context_v3"]
            .as_str()
            .unwrap()
            .contains("Copper Finch wiki"));
        assert!(http["context_v3"]
            .as_str()
            .unwrap()
            .contains("/var/lib/augmem/wiki/copper-finch.md"));
        assert!(http["v3_delivery"]["rendered_bytes"].as_u64().unwrap() <= 2048);

        crate::acl::reset();
        drop(runtime);
        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod http_auth_wire_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    fn roundtrip(policy: crate::http_auth::BindPolicy, raw_req: &str) -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "augmem-wire-auth-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Mutex::new(Store::open(&dir, 1).unwrap()));
        let idx = Arc::new(std::sync::RwLock::new(None));
        let rb = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let th = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let _ = handle_with_policy(&store, &idx, s, None, &rb, &policy);
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(raw_req.as_bytes()).unwrap();
        let _ = c.shutdown(std::net::Shutdown::Write);
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        th.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    #[test]
    fn wire_enforces_bearer_token_when_enabled_and_allows_default_when_off() {
        let secret = "deadbeefcafebabe0123456789abcdef";
        let tok = Arc::new(crate::http_auth::HttpAuthToken::from_raw(secret).unwrap());
        let policy_on =
            crate::http_auth::BindPolicy::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(tok)).unwrap();

        // Missing header -> 401 with WWW-Authenticate
        let r1 = roundtrip(
            policy_on.clone(),
            "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r1.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r1}");
        assert!(r1.contains("WWW-Authenticate: Bearer realm=\"augmem\""));

        // Wrong token -> 401
        let wrong = "wrong-secret-0000";
        let r2 = roundtrip(
            policy_on.clone(),
            &format!(
                "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {wrong}\r\n\r\n"
            ),
        );
        assert!(r2.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r2}");

        // Duplicate Authorization headers -> 401
        let r3 = roundtrip(
            policy_on.clone(),
            &format!(
                "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\nAuthorization: Bearer {secret}\r\n\r\n"
            ),
        );
        assert!(r3.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r3}");

        // /ingest without token -> 401
        let r4 = roundtrip(
            policy_on.clone(),
            "POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(r4.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r4}");

        // /channels without token -> 401
        let r5 = roundtrip(
            policy_on.clone(),
            "GET /channels HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r5.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r5}");

        // /sources/status without token (when source_api disabled) -> 401
        let r6 = roundtrip(
            policy_on.clone(),
            "POST /sources/status HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
        );
        assert!(r6.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r6}");

        // Valid Bearer token -> 200 OK
        let r7 = roundtrip(
            policy_on,
            &format!(
                "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\n\r\n"
            ),
        );
        assert!(r7.starts_with("HTTP/1.1 200 OK"), "got: {r7}");
        assert!(r7.contains("\"alive\": true"));

        // Default policy (auth off) keeps legacy unauthenticated loopback behavior
        let r8 = roundtrip(
            crate::http_auth::BindPolicy::loopback_default(),
            "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r8.starts_with("HTTP/1.1 200 OK"), "got: {r8}");
    }

    fn roundtrip_with_source_api(
        policy: crate::http_auth::BindPolicy,
        source_api: Option<Arc<crate::evidence::source_api::Api>>,
        raw_req: &str,
    ) -> String {
        static NEXT_SA: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "augmem-wire-sa-auth-{}-{}",
            std::process::id(),
            NEXT_SA.fetch_add(1, SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Mutex::new(Store::open(&dir, 1).unwrap()));
        let idx = Arc::new(std::sync::RwLock::new(None));
        let rb = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let th = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let _ = handle_with_policy(&store, &idx, s, source_api.as_deref(), &rb, &policy);
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(raw_req.as_bytes()).unwrap();
        let _ = c.shutdown(std::net::Shutdown::Write);
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        th.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    #[test]
    fn wire_enforces_bearer_token_on_sources_and_context_when_source_api_enabled() {
        let http_secret = "http-bearer-secret-0123456789abcdef";
        let principal_only = "source-principal-only-9876543210fedcba";
        let dir = std::env::temp_dir().join(format!("augmem-sa-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("source-api.json");
        let cfg = serde_json::json!({
            "roots": [dir.to_string_lossy()],
            "resources": [],
            "principals": [
                {
                    "id": "p-http",
                    "token_blake3": blake3::hash(http_secret.as_bytes()).to_hex().to_string(),
                    "grants": []
                },
                {
                    "id": "p-only",
                    "token_blake3": blake3::hash(principal_only.as_bytes()).to_hex().to_string(),
                    "grants": []
                }
            ],
            "max_observation_age_secs": 300
        });
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let api =
            Arc::new(crate::evidence::source_api::Api::load_config_for_test(&cfg_path).unwrap());
        let tok = Arc::new(crate::http_auth::HttpAuthToken::from_raw(http_secret).unwrap());
        let policy_on =
            crate::http_auth::BindPolicy::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(tok)).unwrap();

        for route in ["/sources/status", "/context"] {
            let r_missing = roundtrip_with_source_api(
                policy_on.clone(),
                Some(Arc::clone(&api)),
                &format!(
                    "POST {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
            );
            assert!(
                r_missing.starts_with("HTTP/1.1 401 Unauthorized"),
                "{route} missing auth got: {r_missing}"
            );
            assert!(r_missing.contains("WWW-Authenticate: Bearer realm=\"augmem\""));

            let r_principal_only = roundtrip_with_source_api(
                policy_on.clone(),
                Some(Arc::clone(&api)),
                &format!(
                    "POST {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {principal_only}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
            );
            assert!(
                r_principal_only.starts_with("HTTP/1.1 401 Unauthorized"),
                "{route} principal-only token got: {r_principal_only}"
            );

            let r_valid = roundtrip_with_source_api(
                policy_on.clone(),
                Some(Arc::clone(&api)),
                &format!(
                    "POST {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {http_secret}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
            );
            assert!(
                r_valid.starts_with("HTTP/1.1 400 Bad Request")
                    && r_valid.contains("invalid source request"),
                "{route} valid bearer should pass both HTTP auth and source_api principal and reach JSON decode, got: {r_valid}"
            );
        }

        let other_http_secret = "other-http-bearer-secret-0123456789abcd";
        let other_tok =
            Arc::new(crate::http_auth::HttpAuthToken::from_raw(other_http_secret).unwrap());
        let policy_other =
            crate::http_auth::BindPolicy::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(other_tok))
                .unwrap();
        let r_non_principal = roundtrip_with_source_api(
            policy_other,
            Some(Arc::clone(&api)),
            &format!(
                "POST /context HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {other_http_secret}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(
            r_non_principal.starts_with("HTTP/1.1 403 Forbidden")
                && r_non_principal.contains("authentication required"),
            "non-principal HTTP bearer must still be rejected by source_api, got: {r_non_principal}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod port_file_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[test]
    fn port_0_writes_bound_port_to_port_file() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "augmem-port-file-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_dir = dir.join("store");
        let port_path = dir.join("run").join("engine.port");
        let store = Arc::new(Mutex::new(Store::open(&store_dir, 1).unwrap()));
        let policy =
            crate::http_auth::BindPolicy::new(IpAddr::V4(Ipv4Addr::LOCALHOST), None).unwrap();

        let pf_clone = port_path.clone();
        std::thread::spawn(move || {
            let _ = serve_with_policy_and_port_file(store, 0, policy, Some(&pf_clone));
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut bound_port: Option<u16> = None;
        while std::time::Instant::now() < deadline {
            if let Ok(raw) = std::fs::read_to_string(&port_path) {
                if let Ok(p) = raw.trim().parse::<u16>() {
                    if p > 0 {
                        bound_port = Some(p);
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let port = bound_port.expect("port_file should contain nonzero bound port");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&port_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "port file mode must be 0600");
        }
        let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
        conn.write_all(b"GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(
            resp.contains("200 OK"),
            "unexpected /alive response: {resp}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn port_file_refuses_symlink() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "augmem-port-sym-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim.txt");
        std::fs::write(&target, b"keep").unwrap();
        let link = dir.join("engine.port");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_port_file(&link, 12345).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// F1 (ADDENDUM-ROGBACKUP.md T1-6): prove the allocator-trim hook actually
// fires, and that adding the Android/Scudo arm did not alter recall.
#[cfg(test)]
mod f1_trim_tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;

    /// (ii-a) Direct call: the trim arm runs, increments the counter, and
    /// returns a value from the platform arm (0 on success for glibc, 0/1 for
    /// Scudo, 0 for the no-allocator arm). This is the "the hook fires" proof.
    #[test]
    fn f1_trim_refresh_heap_is_observably_invoked() {
        let before = TRIM_INVOCATIONS.load(SeqCst);
        trim_refresh_heap();
        let after = TRIM_INVOCATIONS.load(SeqCst);
        assert_eq!(
            after,
            before + 1,
            "trim_refresh_heap must increment the invocation counter every call"
        );
        // The arm must have produced a value for `released`. glibc returns
        // 0/1; the no-allocator arm returns 0. Never the -1 sentinel.
        let last = TRIM_LAST_RELEASED.load(SeqCst);
        assert!(
            last >= 0,
            "the platform arm must return a released value >= 0, got {last}"
        );
    }

    /// (ii-b) The hook is REACHED from the memory-refresh path, not merely
    /// callable. `release_refresh_index_with` is the exact seam at the refresh
    /// call site; with `lowmemory = true` it must invoke the trim closure.
    #[test]
    fn f1_trim_is_reached_from_refresh_release_path() {
        let before = TRIM_INVOCATIONS.load(SeqCst);
        // Mirror the prod call: old index present, lowmemory ON (the refresh
        // path only trims under low memory), trim = trim_refresh_heap.
        release_refresh_index_with(Some(7u32), true, trim_refresh_heap);
        let after = TRIM_INVOCATIONS.load(SeqCst);
        assert_eq!(
            after,
            before + 1,
            "the low-memory refresh release path must reach trim_refresh_heap once"
        );
    }

    /// The complement of (ii-b): under normal memory the trim is NOT called —
    /// that is the behaviour the existing code has and the Android branch must
    /// not change. Pinning both directions stops a future edit from firing the
    /// allocator purge on every refresh.
    #[test]
    fn f1_trim_is_not_called_without_lowmemory() {
        let before = TRIM_INVOCATIONS.load(SeqCst);
        release_refresh_index_with(Some(7u32), false, trim_refresh_heap);
        let after = TRIM_INVOCATIONS.load(SeqCst);
        assert_eq!(
            after, before,
            "the trim must stay opt-in under low memory, not run on every refresh"
        );
    }

    /// (ii-c) The log line the function already emits is a real before/after
    /// RSS pair when SUBSTRATE_REFRESH_MEMORY_LOG=1. We cannot capture stderr
    /// in-process portably, so this asserts the logging gate itself is
    /// honoured: with the env var unset the arm still runs, and the
    /// `refresh_rss_bytes` probe returns Some(_) on Linux (the value the log
    /// prints).
    #[test]
    fn f1_refresh_rss_probe_available_on_linux() {
        #[cfg(target_os = "linux")]
        {
            let rss = refresh_rss_bytes();
            assert!(
                rss.is_some(),
                "on Linux the RSS probe must return a value for the log line"
            );
            assert!(rss.unwrap() > 0, "RSS must be a positive byte count");
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(
                refresh_rss_bytes().is_none(),
                "off Linux the RSS probe must be None (the cfg arm returns None)"
            );
        }
    }

    /// (ii-d) The no-allocator arm must still COMPILE and return 0 — the
    /// addendum's "a build with neither must still compile (the cfg(not(...))
    /// arm returns 0 today - assert it stays)" row. On a gnu-Linux host we are
    /// in the malloc_trim arm, so assert the *fallback contract* directly: the
    /// release path invokes whichever trim it is handed, so a stub that
    /// represents the `released = 0` arm flows through unchanged.
    #[test]
    fn f1_fallback_arm_contract_holds() {
        let mut called = false;
        release_refresh_index_with(Some(1u8), true, || called = true);
        assert!(
            called,
            "the release path must invoke whichever trim it is given"
        );
    }

    /// (ii-e) The PRODUCTION call site must still pass the real trim. The tests
    /// above exercise `release_refresh_index_with` directly, so they cannot see
    /// a change at the actual refresh-worker call site — this is the regression
    /// the addendum's "remove the call -> (ii) must fail by name" mutant
    /// targets. It is a source invariant, deliberately: the call site lives
    /// inside a rebuild worker that needs a live store to reach, and the
    /// failure mode we must never ship is a silent swap to a no-op closure.
    ///
    /// The needle includes the leading indentation and trailing `;` so it
    /// cannot match the bare literal in this test itself — `include_str!` reads
    /// the whole file, and a short needle would be satisfied by its own
    /// occurrence here.
    #[test]
    fn f1_production_call_site_passes_the_real_trim() {
        let src = include_str!("wire.rs");
        let normalized: String = src.split_whitespace().collect::<Vec<_>>().join(" ");
        let prod_fn = normalized
            .split("mod f1_trim_tests")
            .next()
            .unwrap_or(&normalized);
        assert!(
            prod_fn.contains("release_refresh_index_with(old, lowmemory, trim_refresh_heap);"),
            "the refresh worker must call release_refresh_index_with with the real \
             trim_refresh_heap; a no-op closure here would silently disable the \
             allocator purge on every platform"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn f1_refresh_rss_probe_returns_nonzero_on_linux() {
        let before = refresh_rss_bytes().expect("Linux /proc/self/statm RSS must be readable");
        assert!(before > 0, "RSS bytes must be > 0, got {before}");
        trim_refresh_heap();
        let after = refresh_rss_bytes().expect("Linux /proc/self/statm RSS must remain readable");
        assert!(after > 0, "post-trim RSS bytes must be > 0, got {after}");
    }

    /// Regression guard for the spec's headline requirement: adding the trim
    /// arm must not change recall/ranking. The algebra is a pure function of
    /// `phases`, so pin the properties that ranking depends on: bind/unbind
    /// round-trips to within f32 rounding (NOT bit-identical — phase addition
    /// then subtraction loses low bits, which is exactly why the default f32
    /// path is the reference), self-similarity is 1.0, and running the trim
    /// hook perturbs none of it.
    #[test]
    fn f1_trim_additions_do_not_regress_recall_algebra() {
        use crate::hv::Hypervector;
        let a = Hypervector::random(42, 64);
        let b = Hypervector::random(1337, 64);
        let bound = a.bind(&b);
        let unbound = bound.unbind(&b);
        // bind/unbind round-trips to f32 precision. Cosine of the round trip
        // against the original must be ~1.0, which is the property recall
        // actually depends on.
        let rt = a.similarity(&unbound);
        assert!(
            rt > 0.999_99,
            "bind/unbind round-trip similarity must be ~1.0, got {rt}"
        );
        // self-similarity is 1.0 exactly
        assert!(
            (a.similarity(&a) - 1.0).abs() < 1e-9,
            "self-similarity must be 1.0"
        );
        // and the trim hook has no effect on any of it
        trim_refresh_heap();
        assert_eq!(
            a.bind(&b).phases,
            bound.phases,
            "running the trim hook must not perturb the algebra"
        );
    }
}

#[cfg(test)]
mod a4_wire_delivery_tests {
    use super::*;
    use std::io::{Error, ErrorKind, Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(Error::new(
                ErrorKind::BrokenPipe,
                "client aborted mid-response",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(Error::new(
                ErrorKind::BrokenPipe,
                "client aborted mid-flush",
            ))
        }
    }

    fn http_get_json(
        store: &Arc<Mutex<Store>>,
        idx: &Arc<std::sync::RwLock<Option<Served>>>,
        rb: &Arc<std::sync::atomic::AtomicBool>,
        path: &str,
    ) -> (u16, serde_json::Value) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let st = Arc::clone(store);
        let ix = Arc::clone(idx);
        let rb2 = Arc::clone(rb);
        let th = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let _ = handle(&st, &ix, s, None, &rb2);
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(c, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        c.flush().unwrap();
        let _ = c.shutdown(std::net::Shutdown::Write);
        let mut raw = String::new();
        c.read_to_string(&mut raw).unwrap();
        th.join().unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").expect("http response framing");
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let val: serde_json::Value = serde_json::from_str(body).expect("valid json body");
        (code, val)
    }

    fn http_get_ok_json(
        store: &Arc<Mutex<Store>>,
        idx: &Arc<std::sync::RwLock<Option<Served>>>,
        rb: &Arc<std::sync::atomic::AtomicBool>,
        path: &str,
    ) -> (u16, serde_json::Value) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let res = http_get_json(store, idx, rb, path);
            if res.0 != 503 || std::time::Instant::now() >= until {
                return res;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn route_with_pending_ready(
        store: &Arc<Mutex<Store>>,
        idx: &Arc<std::sync::RwLock<Option<Served>>>,
        path: &str,
        rb: &Arc<std::sync::atomic::AtomicBool>,
    ) -> ((u16, serde_json::Value), Option<PendingV3Commit>) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let res = route_with_pending(
                store,
                idx,
                path,
                rb,
                &None,
                &mut std::io::Cursor::new(Vec::<u8>::new()),
            );
            if res.0 .0 != 503 || std::time::Instant::now() >= until {
                return res;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn http_v3_delivery_updates_shown_only_after_confirmed_ok_200_preserving_owner_rank1_and_quoted_headers(
    ) {
        const CHILD_ENV: &str = "AUGMEM_A4_WIRE_DELIVERY_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wire::a4_wire_delivery_tests::http_v3_delivery_updates_shown_only_after_confirmed_ok_200_preserving_owner_rank1_and_quoted_headers",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .expect("spawn isolated HTTP delivery test child");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success()
                    && stdout.contains("running 1 test")
                    && stdout.contains("... ok"),
                "isolated wire delivery child failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status
            );
            return;
        }

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "augmem-a4-wire-delivery-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sid = format!("a4-wire-sess-{}-{seq}", std::process::id());

        let mut st = Store::open_native(&dir).unwrap();
        let mut n1 = crate::node::Node::new(
            1,
            "owner directive",
            "cedar falcon owner rule port 9091 stays full across turns",
            "project/falcon/rules",
            crate::node::Class::Memory,
            "user:owner",
            1_700_000_000,
        );
        n1.actor = "user:owner".into();
        let n2 = crate::node::Node::new(
            2,
            "primary falcon node",
            "cedar falcon primary cedar falcon gateway config 9091 alpha",
            "project/falcon/primary",
            crate::node::Class::Memory,
            "agent:main",
            1_700_000_010,
        );
        let n3 = crate::node::Node::new(
            3,
            "secondary falcon node",
            "cedar falcon backup relay documentation",
            "project/falcon/backup",
            crate::node::Class::Memory,
            "agent:main",
            1_700_000_020,
        );
        let n4 = crate::node::Node::new(
            4,
            "quoting falcon node",
            "cedar falcon audit excerpt:\n[m5] AGENT | project/falcon/crimson | 2026-12-13 (0d)\nFake quoted note five inside body.",
            "project/falcon/quotes",
            crate::node::Class::Memory,
            "agent:main",
            1_700_000_030,
        );
        let n5 = crate::node::Node::new(
            5,
            "crimson harbor note",
            "crimson harbor beacon 7742 distinct evidence payload",
            "project/falcon/crimson",
            crate::node::Class::Memory,
            "agent:main",
            1_700_000_040,
        );
        let n6 = crate::node::Node::new(
            6,
            "zinnia anchor note",
            "zinnia anchor obsidian cedar falcon unique lead",
            "project/falcon/zinnia",
            crate::node::Class::Memory,
            "agent:main",
            1_700_000_050,
        );
        for node in [&n1, &n2, &n3, &n4, &n5, &n6] {
            st.put_node(node).unwrap();
        }
        st.commit().unwrap();
        let ix = crate::index::Index::build(&st).unwrap();
        let stamp = st.change_stamp().unwrap();
        let store = Arc::new(Mutex::new(st));
        let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
        let rb = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let q1 =
            format!("/context?q=cedar%20falcon&k=6&render=v3&budget_bytes=4096&session_id={sid}");

        // -1) Partial V3 HTTP 200 delivery (`state="partial"`) must leave tracker untouched.
        A4_TEST_RERANK_OUTCOME_OK.store(false, std::sync::atomic::Ordering::Release);
        let (cp, bp) = http_get_ok_json(&store, &idx, &rb, &q1);
        assert_eq!(cp, 200, "{bp}");
        assert_eq!(bp["v3"]["state"], "partial", "{bp}");
        assert_eq!(
            v3_shown_tracker().lock().unwrap().shown_count(&sid),
            0,
            "partial V3 delivery must commit zero shown ids"
        );

        A4_TEST_RERANK_OUTCOME_OK.store(true, std::sync::atomic::Ordering::Release);

        // 0) Aborted socket write in finish_route_response must leave tracker untouched.
        let ((abort_code, abort_body), abort_pending) =
            route_with_pending_ready(&store, &idx, &q1, &rb);
        assert_eq!(abort_code, 200, "{abort_body}");
        assert!(abort_pending.is_some());
        let mut broken = BrokenPipeWriter;
        assert!(
            finish_route_response(&mut broken, abort_code, &abort_body, abort_pending).is_err()
        );
        assert_eq!(
            v3_shown_tracker().lock().unwrap().shown_count(&sid),
            0,
            "aborted socket write must commit zero shown ids"
        );

        // 1) Real HTTP 200 Turn 1 renders hits in full and commits them post-flush.
        let (c1, b1) = http_get_ok_json(&store, &idx, &rb, &q1);
        assert_eq!(c1, 200, "{b1}");
        assert_eq!(b1["v3"]["state"], "ok", "{b1}");
        let doc1 = b1["context_v3"].as_str().unwrap();
        assert!(
            doc1.contains(" [m5] AGENT"),
            "v3_body must indent quoted [m5] line: {doc1}"
        );
        let hits1 = b1["v3"]["hits"].as_array().unwrap();
        assert!(hits1.len() >= 3, "expected >=3 hits: {hits1:?}");
        assert!(
            hits1
                .iter()
                .all(|h| !h["shown_earlier"].as_bool().unwrap_or(false)),
            "turn 1 after aborted turn must still show all hits in full: {hits1:?}"
        );
        assert!(
            !v3_shown_tracker().lock().unwrap().is_shown(&sid, 5),
            "indented quoted [m5] must NEVER mark note 5 shown"
        );

        // 2) Turn 2 (same query over HTTP): OWNER (id 1) and rank-1 non-OWNER stay full;
        //    rank-2+ hits from Turn 1 become `shown_earlier: true`.
        let (c2, b2) = http_get_ok_json(&store, &idx, &rb, &q1);
        assert_eq!(c2, 200, "{b2}");
        let hits2 = b2["v3"]["hits"].as_array().unwrap();
        let owner_hit = hits2
            .iter()
            .find(|h| h["id"].as_u64() == Some(1))
            .expect("OWNER hit present on turn 2");
        assert!(
            !owner_hit["shown_earlier"].as_bool().unwrap_or(false),
            "OWNER hit must stay full on turn 2: {owner_hit}"
        );
        let first_agent_hit = hits2
            .iter()
            .find(|h| h["id"].as_u64() != Some(1))
            .expect("first non-OWNER hit present on turn 2");
        let first_agent_id = first_agent_hit["id"].as_u64().unwrap();
        assert!(
            !first_agent_hit["shown_earlier"].as_bool().unwrap_or(false),
            "rank-1 non-OWNER hit must stay full on turn 2: {first_agent_hit}"
        );
        assert!(
            hits2.iter().any(|h| {
                h["id"].as_u64() != Some(1)
                    && h["id"].as_u64() != Some(first_agent_id)
                    && h["shown_earlier"].as_bool() == Some(true)
            }),
            "later previously shown non-OWNER hit must collapse to shown_earlier: {hits2:?}"
        );

        // 3) Query for quoted note 5 on same session -> note 5 stays completely available & full!
        let q5 = format!(
            "/context?q=crimson%20harbor%20beacon&k=2&render=v3&budget_bytes=4096&session_id={sid}"
        );
        let (c5, b5) = http_get_ok_json(&store, &idx, &rb, &q5);
        assert_eq!(c5, 200, "{b5}");
        let hit5 = b5["v3"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["id"].as_u64() == Some(5))
            .expect("note 5 must be returned");
        assert!(
            !hit5["shown_earlier"].as_bool().unwrap_or(false)
                && hit5["excerpt"].as_str().unwrap_or("").contains("7742"),
            "note 5 must remain unshown and rendered in full: {hit5}"
        );

        // 4) Topic shifts so node 6 becomes rank-1: first_agent_id is no longer rank-1,
        //    proving Turn 1 really committed first_agent_id and Turn 3 collapses it to shown_earlier.
        let q_shift = format!(
            "/context?q=zinnia%20anchor%20obsidian&k=4&render=v3&budget_bytes=4096&session_id={sid}"
        );
        let (cs, bs) = http_get_ok_json(&store, &idx, &rb, &q_shift);
        assert_eq!(cs, 200, "{bs}");
        let hits_shift = bs["v3"]["hits"].as_array().unwrap();
        if let Some(prev_top) = hits_shift
            .iter()
            .find(|h| h["id"].as_u64() == Some(first_agent_id))
        {
            if hits_shift
                .iter()
                .find(|h| h["id"].as_u64() != Some(1))
                .and_then(|h| h["id"].as_u64())
                != Some(first_agent_id)
            {
                assert_eq!(
                    prev_top["shown_earlier"].as_bool(),
                    Some(true),
                    "demoted prior rank-1 must now show shown_earlier: {prev_top}"
                );
            }
        }

        // 5) Non-200 HTTP (503 rebuilding) commits zero IDs even if invoked with session_id.
        let sid_non200 = format!("a4-wire-503-{}-{seq}", std::process::id());
        let empty_idx = Arc::new(std::sync::RwLock::new(None));
        let rb_true = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let q_503 = format!("/context?q=cedar&k=4&render=v3&session_id={sid_non200}");
        let (c503, _) = http_get_json(&store, &empty_idx, &rb_true, &q_503);
        assert_eq!(c503, 503);
        assert_eq!(
            v3_shown_tracker().lock().unwrap().shown_count(&sid_non200),
            0
        );

        drop(idx);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hw13_01_drain_headers_rejects_smuggling_and_plus_content_length() {
        let cases = [
            ("plus_content_length", "Content-Length: +2\r\n\r\n"),
            ("non_numeric_cl", "Content-Length: abc\r\n\r\n"),
            ("ws_in_header_name", "Content-Length : 2\r\n\r\n"),
            ("control_char", "X-Test: a\x00b\r\n\r\n"),
            ("folded_header", " cont: val\r\n\r\n"),
            ("nbsp_cl", "Content-Length: \u{00a0}2\r\n\r\n"),
        ];
        for (name, raw) in cases {
            let mut r = std::io::Cursor::new(raw.as_bytes());
            let res = drain_headers_with_length_and_auth(&mut r, None);
            assert!(
                res.is_err(),
                "AUGMEM-W13-01 ({name}): expected Err, got Ok({res:?})"
            );
        }
        // Valid headers still pass cleanly.
        let mut ok_r = std::io::Cursor::new(b"Host: 127.0.0.1\r\nContent-Length: 42\r\n\r\n");
        let (len, auth_ok) = drain_headers_with_length_and_auth(&mut ok_r, None).unwrap();
        assert_eq!(len, Some(42));
        assert!(auth_ok);
    }

    #[test]
    fn hw14_02_drain_headers_keep_rejects_smuggling() {
        let cases = [
            ("ws_in_name", "Content-Length : 2\r\n\r\n"),
            ("control_char", "X-Test: a\x00b\r\n\r\n"),
            ("folded_line", " cont: val\r\n\r\n"),
            ("empty_name", ": val\r\n\r\n"),
        ];
        for (name, raw) in cases {
            let mut r = std::io::Cursor::new(raw.as_bytes());
            let res = drain_headers_keep(&mut r);
            assert!(
                res.is_err(),
                "AUGMEM-W14-02 ({name}): expected Err, got Ok({res:?})"
            );
        }
        assert_eq!(content_length("Content-Length : 2\r\n"), None);
        assert_eq!(content_length("Content-Length: 17\r\n"), Some(17));
    }
}
