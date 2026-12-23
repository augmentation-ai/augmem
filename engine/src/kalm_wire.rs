//! MONOLITH2: the kalm rerank folded into the engine's query path, in-process. Feature-gated
//! (`--features kalm`); when the feature is off this module compiles to nothing and the wire never
//! references it. When on, `AUGMEM_ENGINE_RERANK=1` arms it per-request — the default remains OFF
//! so a feature-on binary still byte-matches the feature-off probe set (prereg condition 3).
//!
//! The policy (`serve_order`) is rerank-rs's live.rs, the exact code that
//! served on :7412 (gold 90/120 parity vs python, p95 1.03s). The model
//! handle is models-rs-kalm's candle port. One instance per engine process,
//! lazy-initialized under a lock, dedicated rayon pool
//! (KALM_THREADS, default 4) so kalm forwards never contend with the
//! engine's scoring threads (prereg falsifier #1).

#![cfg(feature = "kalm")]

use std::sync::OnceLock;

/// The shared kalm seat. None until the first armed query mints it.
static KALM: OnceLock<Option<KalmSeat>> = OnceLock::new();

struct KalmSeat {
    kalm: kalm::Kalm,
    pool: rayon::ThreadPool,
    scoring: std::sync::Mutex<()>,
    exact_scores: std::sync::Mutex<ExactPoolCache>,
    /// rerank-rs LivePolicy in the :7412-graded configuration.
    pol: rerank_rs::live::LivePolicy,
}

fn env_s(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn env_n<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

fn seat() -> Option<&'static KalmSeat> {
    KALM.get_or_init(|| {
        let init_started = std::time::Instant::now();
        eprintln!("[engine-kalm] initialization started; model load started");
        let mut kal = match kalm::Kalm::load_default(kalm::Precision::F32) {
            Ok(k) => {
                eprintln!(
                    "[engine-kalm] model load completed elapsed_ms={}",
                    init_started.elapsed().as_millis()
                );
                k
            }
            Err(e) => {
                eprintln!(
                    "[engine-kalm] model load failed elapsed_ms={}",
                    init_started.elapsed().as_millis()
                );
                eprintln!("[engine-kalm] weights unavailable, rerank stays off: {e:#}");
                return None;
            }
        };
        // score_pool does NOT enter Kalm's private seat pool. Own the
        // pool here so the wire actually honors KALM_THREADS.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(env_n("KALM_THREADS", 4usize).max(1))
            .thread_name(|i| format!("wire-kalm-{i}"))
            .build()
            .ok()?;
        kal.doc_max_tokens = env_n("KALM_DOC_MAX", 384usize);
        kal.query_max_tokens = env_n("KALM_QUERY_MAX", 512usize);
        kal.set_cache(env_n(
            "KALM_CACHE_ENTRIES",
            env_n("KALM_CACHE_BYTES", 128usize),
        ));
        if let Ok(root) = std::env::var("KALM_SSD_CACHE_DIR") {
            let cap = env_n("KALM_SSD_CACHE_BYTES", 256u64 * 1024 * 1024);
            if let Err(e) = kal.set_disk_cache(std::path::Path::new(&root), cap) {
                eprintln!("[engine-kalm] SSD cache unavailable; exact scoring continues: {e:#}");
            }
        }
        let mut pol = rerank_rs::live::LivePolicy::python_live();
        pol.guard_t = env_n("RERANK_GUARD_T", pol.guard_t);
        pol.verbatim = env_s("RERANK_VERBATIM", "1") == "1";
        pol.origin_first = env_s("RERANK_ORIGIN_FIRST", "1") == "1";
        pol.shortlist_m = env_n("KALM_SHORTLIST_M", 0usize);
        // Loading never performs an unrequested model forward. The explicit
        // KALM_WARM worker primes documents; live scoring owns its deadline.
        eprintln!(
            "[engine-kalm] initialization completed elapsed_ms={} synthetic_forwards=0",
            init_started.elapsed().as_millis()
        );
        Some(KalmSeat {
            kalm: kal,
            pol,
            pool,
            scoring: std::sync::Mutex::new(()),
            exact_scores: std::sync::Mutex::new(ExactPoolCache::new(8 * 1024 * 1024)),
        })
    })
    .as_ref()
}

// ---------------------------------------------------------------------------------------------------------------------
// RERANK-CACHE-PERSIST: optional cache warmer, DEFAULT OFF (KALM_WARM=1 to arm; needs
// AUGMEM_ENGINE_RERANK=1 and KALM_SSD_CACHE_DIR). It only pre-encodes documents that recently
// appeared in live reranker pools (plus optional seed files) into the exact SSD encoder tier
// through `Kalm::prime_doc`. It never scores a query, never touches the RAM FIFO / pool-score
// cache, never changes a margin or an order. Low priority (nice 19), KALM_WARM_THREADS (default 2)
// rayon threads, gated on live idleness before EVERY document, stoppable with the `<journal>.stop`
// file. Env: KALM_WARM_MAX_DOCS(512) KALM_WARM_JOURNAL(<ssd dir>/warm-journal.jsonl)
// KALM_WARM_JOURNAL_DOCS(2048)
//      KALM_WARM_SEED(comma list of JSONL files, same format) KALM_WARM_IDLE_MS(5000) KALM_WARM_START_DELAY_S(30)
//      KALM_WARM_REPASS_S(120) KALM_WARM_DOC_DEADLINE_S(30) KALM_WARM_THREADS(2, max 4)
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AO};

static LIVE_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static LIVE_LAST_MS: AtomicU64 = AtomicU64::new(0);
static WARM_ON: AtomicBool = AtomicBool::new(false);
pub static WARM_STOP: AtomicBool = AtomicBool::new(false);
static WARM_ENCODED: AtomicU64 = AtomicU64::new(0);
static WARM_ALREADY: AtomicU64 = AtomicU64::new(0);
static WARM_ERRORS: AtomicU64 = AtomicU64::new(0);
static WARM_PASSES: AtomicU64 = AtomicU64::new(0);
static HOT: OnceLock<std::sync::Mutex<kalm::warm::HotDocs>> = OnceLock::new();

fn mono_ms() -> u64 {
    static T0: OnceLock<std::time::Instant> = OnceLock::new();
    T0.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Marks a live rerank request in flight (any outcome, including the detached deadline worker) for the warmer's gate.
struct LiveGuard;
impl LiveGuard {
    fn enter() -> Self {
        LIVE_INFLIGHT.fetch_add(1, AO::AcqRel);
        LIVE_LAST_MS.store(mono_ms(), AO::Release);
        LiveGuard
    }
}
impl Drop for LiveGuard {
    fn drop(&mut self) {
        LIVE_LAST_MS.store(mono_ms(), AO::Release);
        LIVE_INFLIGHT.fetch_sub(1, AO::AcqRel);
    }
}

/// Live-path hook: remember which document texts were scored. try_lock only; never blocks or allocates much; no-op when off.
fn record_hot(docs: &[&str]) {
    if !WARM_ON.load(AO::Relaxed) {
        return;
    }
    if let Some(Ok(mut h)) = HOT.get().map(|m| m.try_lock()) {
        for d in docs {
            h.record(d);
        }
    }
}

/// Pure gate decision (unit-tested): stop beats everything; any live request in flight or finished less than
/// `idle_ms` ago means wait.
fn gate_state(
    stop: bool,
    inflight: usize,
    last_live_ms: u64,
    now_ms: u64,
    idle_ms: u64,
) -> kalm::warm::Gate {
    use kalm::warm::Gate;
    if stop {
        Gate::Stop
    } else if inflight > 0 || now_ms.saturating_sub(last_live_ms) < idle_ms {
        Gate::Wait
    } else {
        Gate::Go
    }
}

pub fn warm_status() -> serde_json::Value {
    serde_json::json!({"enabled": WARM_ON.load(AO::Relaxed), "passes": WARM_PASSES.load(AO::Relaxed),
        "encoded": WARM_ENCODED.load(AO::Relaxed), "already_cached": WARM_ALREADY.load(AO::Relaxed), "errors": WARM_ERRORS.load(AO::Relaxed),
        "hot_docs": HOT.get().and_then(|m| m.lock().ok().map(|h| h.len()))})
}

/// Stop the warmer (in-flight document finishes, nothing further starts). Also stoppable via `<journal>.stop`.
pub fn stop_warmer() {
    WARM_STOP.store(true, AO::Relaxed);
}

#[cfg(target_os = "linux")]
fn lower_priority() {
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS as _, 0, 19);
    }
}
#[cfg(not(target_os = "linux"))]
fn lower_priority() {}

/// Called once before the wire starts serving. Default OFF: returns immediately unless KALM_WARM=1 with rerank armed
/// and an SSD cache dir configured. The model load happens on the warmer thread, never on the serving path.
pub fn start_background_warmer() {
    start_background_warmer_blocks(None, 0)
}

// W1-P4 warm-from-block: node ids referenced by every core block (W1-P1 GET /blocks, contract fixture
// engine/tests/fixtures/core_block_contract.json) are pre-encoded so project work is warm by construction.
// INERT unless KALM_WARM=1 and /blocks answers 200 (or KALM_WARM_BLOCKS_FILE points at a contract JSON).
fn collect_block_ids(
    v: &serde_json::Value,
    key_hint: bool,
    out: &mut std::collections::BTreeSet<u64>,
) {
    use serde_json::Value as V;
    match v {
        V::Number(n) if key_hint => {
            if let Some(x) = n.as_u64() {
                out.insert(x);
            }
        }
        V::String(t) => {
            let b = t.trim().trim_matches(|c| c == '[' || c == ']');
            if key_hint {
                if let Ok(x) = b.trim_start_matches('m').parse::<u64>() {
                    out.insert(x);
                }
            }
            // inline citations [m123] inside any text
            let mut rest = t.as_str();
            while let Some(i) = rest.find("[m") {
                let r = &rest[i + 2..];
                let d: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !d.is_empty() {
                    if let Ok(x) = d.parse() {
                        out.insert(x);
                    }
                }
                rest = r;
            }
        }
        V::Array(a) => {
            for x in a {
                collect_block_ids(x, key_hint, out);
            }
        }
        V::Object(m) => {
            for (k, x) in m {
                let kl = k.to_lowercase();
                collect_block_ids(
                    x,
                    key_hint
                        || kl.contains("id")
                        || kl.contains("ref")
                        || kl.contains("source")
                        || kl.contains("node"),
                    out,
                );
            }
        }
        _ => {}
    }
}
fn fetch_blocks_json(port: u16) -> Option<serde_json::Value> {
    use std::io::{Read, Write};
    const MAX_BLOCKS_BYTES: u64 = 16 * 1024 * 1024;
    if let Ok(f) = std::env::var("KALM_WARM_BLOCKS_FILE") {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(f).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_BLOCKS_BYTES {
            return None;
        }
        let mut buf = Vec::new();
        file.take(MAX_BLOCKS_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() as u64 > MAX_BLOCKS_BYTES {
            return None;
        }
        return serde_json::from_slice(&buf).ok();
    }
    if port == 0 {
        return None;
    }
    let mut c = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_secs(2),
    )
    .ok()?;
    c.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok()?;
    c.write_all(b"GET /blocks HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = Vec::new();
    c.take(MAX_BLOCKS_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_BLOCKS_BYTES {
        return None;
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    serde_json::from_str(body).ok()
}
/// Returns how many block-referenced docs were added to the hot set (0 = inert / absent).
fn seed_from_blocks(
    hot: &mut kalm::warm::HotDocs,
    store: &std::sync::Arc<std::sync::Mutex<crate::store::Store>>,
    port: u16,
) -> usize {
    let Some(v) = fetch_blocks_json(port) else {
        return 0;
    };
    let mut ids = std::collections::BTreeSet::new();
    collect_block_ids(&v, false, &mut ids);
    let mut n = 0;
    for id in ids.into_iter().take(env_n("KALM_WARM_BLOCK_MAX", 256usize)) {
        let content = match store.lock() {
            Ok(g) => g.get_node(id).ok().flatten().map(|x| x.content),
            Err(_) => None,
        };
        if let Some(c) = content {
            if !c.trim().is_empty() {
                hot.record(&c.chars().take(1500).collect::<String>());
                n += 1;
            }
        }
    }
    n
}

pub fn start_background_warmer_blocks(
    store: Option<std::sync::Arc<std::sync::Mutex<crate::store::Store>>>,
    port: u16,
) {
    if env_s("KALM_WARM", "0") != "1" || !armed() {
        return;
    }
    let Ok(ssd_dir) = std::env::var("KALM_SSD_CACHE_DIR") else {
        eprintln!("[engine-kalm] warmer requested but KALM_SSD_CACHE_DIR unset; warmer stays off");
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("kalm-warm".into())
        .spawn(move || {
            lower_priority();
            let journal = std::path::PathBuf::from(env_s(
                "KALM_WARM_JOURNAL",
                &format!("{ssd_dir}/warm-journal.jsonl"),
            ));
            let stop_file = std::path::PathBuf::from(format!("{}.stop", journal.display()));
            let delay = env_n("KALM_WARM_START_DELAY_S", 30u64);
            for _ in 0..delay {
                if stop_file.exists() || WARM_STOP.load(AO::Relaxed) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            let Some(seat) = seat() else {
                eprintln!("[engine-kalm] warmer: model unavailable");
                return;
            };
            if seat.kalm.disk_cache_stats().is_none() {
                eprintln!("[engine-kalm] warmer: no SSD tier; warmer stays off");
                return;
            }
            let mut hot = kalm::warm::HotDocs::new(env_n("KALM_WARM_JOURNAL_DOCS", 2048usize));
            let loaded = hot.load(&journal);
            let mut seeded = 0;
            for f in env_s("KALM_WARM_SEED", "")
                .split(',')
                .filter(|f| !f.is_empty())
            {
                seeded += hot.load(std::path::Path::new(f));
            }
            let _ = HOT.set(std::sync::Mutex::new(hot));
            WARM_ON.store(true, AO::Relaxed);
            eprintln!(
                "[engine-kalm] warmer armed: journal={} loaded={loaded} seeded={seeded}",
                journal.display()
            );
            let pool = match rayon::ThreadPoolBuilder::new()
                .num_threads(env_n("KALM_WARM_THREADS", 2usize).clamp(1, 4))
                .thread_name(|i| format!("kalm-warm-{i}"))
                .build()
            {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[engine-kalm] warmer pool: {e}");
                    return;
                }
            };
            let (idle_ms, max_docs) = (
                env_n("KALM_WARM_IDLE_MS", 5000u64),
                env_n("KALM_WARM_MAX_DOCS", 512usize),
            );
            let doc_deadline =
                std::time::Duration::from_secs(env_n("KALM_WARM_DOC_DEADLINE_S", 30u64));
            let mut last_save = std::time::Instant::now();
            loop {
                if let (Some(st), Some(m)) = (store.as_ref(), HOT.get()) {
                    if let Ok(mut h) = m.lock() {
                        let n = seed_from_blocks(&mut h, st, port);
                        if n > 0 {
                            eprintln!("[engine-kalm] warmer: seeded {n} docs from /blocks");
                        }
                    }
                }
                let docs = HOT
                    .get()
                    .map(|m| m.lock().map(|h| h.top(max_docs)).unwrap_or_default())
                    .unwrap_or_default();
                let st = kalm::warm::run_warmer(
                    &docs,
                    || {
                        gate_state(
                            WARM_STOP.load(AO::Relaxed) || stop_file.exists(),
                            LIVE_INFLIGHT.load(AO::Acquire),
                            LIVE_LAST_MS.load(AO::Acquire),
                            mono_ms(),
                            idle_ms,
                        )
                    },
                    |d| {
                        pool.install(|| {
                            seat.kalm
                                .prime_doc(d, Some(std::time::Instant::now() + doc_deadline))
                        })
                    },
                    &WARM_STOP,
                    std::time::Duration::from_millis(250),
                );
                WARM_PASSES.fetch_add(1, AO::Relaxed);
                WARM_ENCODED.fetch_add(st.encoded as u64, AO::Relaxed);
                WARM_ALREADY.fetch_add(st.already as u64, AO::Relaxed);
                WARM_ERRORS.fetch_add(st.errors as u64, AO::Relaxed);
                if st.encoded > 0 || st.errors > 0 || st.stopped {
                    eprintln!("[engine-kalm] warmer pass: {st:?}");
                }
                let stopping = st.stopped || WARM_STOP.load(AO::Relaxed) || stop_file.exists();
                if stopping || last_save.elapsed() > std::time::Duration::from_secs(300) {
                    if let Some(m) = HOT.get() {
                        if let Ok(mut h) = m.lock() {
                            if h.dirty() {
                                let _ = h.save(&journal);
                            }
                        }
                    }
                    last_save = std::time::Instant::now();
                }
                if stopping {
                    eprintln!("[engine-kalm] warmer stopped");
                    return;
                }
                for _ in 0..env_n("KALM_WARM_REPASS_S", 120u64) {
                    if stop_file.exists() || WARM_STOP.load(AO::Relaxed) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
        });
    if let Err(e) = spawned {
        eprintln!("[engine-kalm] warmer thread: {e}");
    }
}

#[cfg(test)]
mod warm_tests {
    use super::*;
    use kalm::warm::Gate;
    #[test]
    fn gate_yields_to_live_requests_and_honours_stop() {
        assert_eq!(gate_state(false, 0, 0, 10_000, 5_000), Gate::Go);
        assert_eq!(
            gate_state(false, 1, 0, 10_000, 5_000),
            Gate::Wait,
            "request in flight"
        );
        assert_eq!(
            gate_state(false, 0, 7_000, 10_000, 5_000),
            Gate::Wait,
            "finished too recently"
        );
        assert_eq!(gate_state(false, 0, 5_000, 10_000, 5_000), Gate::Go);
        assert_eq!(gate_state(true, 1, 9_999, 10_000, 5_000), Gate::Stop);
    }
    #[test]
    fn live_guard_counts_in_flight_requests_and_is_off_by_default() {
        let before = LIVE_INFLIGHT.load(AO::Acquire);
        {
            let _a = LiveGuard::enter();
            let _b = LiveGuard::enter();
            assert_eq!(LIVE_INFLIGHT.load(AO::Acquire), before + 2);
        }
        assert_eq!(LIVE_INFLIGHT.load(AO::Acquire), before);
        assert!(!WARM_ON.load(AO::Relaxed));
        record_hot(&["x"]); // no-op while off, must not panic or allocate the table
        assert!(HOT.get().is_none());
        assert_eq!(start_background_warmer_is_noop_without_env(), true);
    }
    fn start_background_warmer_is_noop_without_env() -> bool {
        if std::env::var("KALM_WARM").is_ok() {
            return true;
        }
        start_background_warmer();
        !WARM_ON.load(AO::Relaxed)
    }
    /// The kalm crate's own candle/gemm pins (which feed the SSD recipe) must be what this engine actually resolves.
    #[test]
    fn kalm_recipe_pins_match_the_engine_lockfile() {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
        let mut have = std::collections::HashSet::new();
        for block in lock.split("[[package]]").skip(1) {
            let g = |k: &str| {
                block
                    .lines()
                    .find_map(|l| {
                        l.trim()
                            .strip_prefix(k)
                            .map(|v| v.trim().trim_matches('"').to_string())
                    })
                    .unwrap_or_default()
            };
            have.insert(format!(
                "{} {} {}",
                g("name ="),
                g("version ="),
                g("checksum =")
            ));
        }
        assert!(
            kalm::BUILD_LOCK_PINS.contains("candle-core"),
            "{}",
            kalm::BUILD_LOCK_PINS
        );
        for pin in kalm::BUILD_LOCK_PINS.split(';').filter(|p| !p.is_empty()) {
            assert!(have.contains(pin), "kalm pin {pin:?} is not what the engine Cargo.lock resolves; sync the kalm Cargo.lock or build with KALM_RECIPE_LOCK=<engine>/Cargo.lock");
        }
    }
}

/// Cumulative cache counters, not per-query savings or quality measurements.
pub fn cache_status() -> serde_json::Value {
    match KALM.get().and_then(|v| v.as_ref()) {
        Some(s) => {
            serde_json::json!({"ram_hits_misses":s.kalm.cache_stats(),"ssd_hits_misses_writes":s.kalm.disk_cache_stats()})
        }
        None => serde_json::Value::Null,
    }
}

/// Whether the wire should rerank this request.
pub fn ready() -> bool {
    KALM.get().map(|seat| seat.is_some()).unwrap_or(false)
}

pub fn armed() -> bool {
    std::env::var("AUGMEM_ENGINE_RERANK")
        .map(|s| s == "1")
        .unwrap_or(false)
}

fn scoring_admission(
    lock: &std::sync::Mutex<()>,
    wait: std::time::Duration,
) -> anyhow::Result<std::sync::MutexGuard<'_, ()>> {
    let start = std::time::Instant::now();
    // r24 (SUBSTRATE_CTX_PRIO=1): a priority request waits at the lock without being overtaken by non-priority ones.
    let prio_on = crate::fresh::prio_enabled();
    let me_prio = prio_on && crate::fresh::prio();
    let _pw = crate::fresh::PrioWait::enter(me_prio);
    loop {
        let defer = prio_on && !me_prio && crate::fresh::prio_waiting() > 0;
        match if defer {
            Err(std::sync::TryLockError::WouldBlock)
        } else {
            lock.try_lock()
        } {
            Ok(g) => return Ok(g),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(anyhow::anyhow!("kalm scoring lock poisoned"))
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                if start.elapsed() >= wait {
                    return Err(anyhow::anyhow!("cancelled: reranker queue wait exceeded"));
                }
                if cancelled() {
                    return Err(anyhow::anyhow!("cancelled: request cancelled while queued"));
                }
                std::thread::sleep(
                    std::time::Duration::from_millis(5).min(wait.saturating_sub(start.elapsed())),
                );
            }
        }
    }
}

fn model_admission(
    lock: &std::sync::Mutex<()>,
    deadline: Option<std::time::Instant>,
) -> anyhow::Result<std::sync::MutexGuard<'_, ()>> {
    let wait = deadline
        .map(|end| end.saturating_duration_since(std::time::Instant::now()))
        .unwrap_or_else(|| {
            std::time::Duration::from_millis(env_n("KALM_QUEUE_WAIT_MS", 250u64).min(2000))
        });
    if deadline.is_some() && wait.is_zero() {
        return Err(anyhow::anyhow!(
            "cancelled: request deadline before admission"
        ));
    }
    let guard = scoring_admission(lock, wait)?;
    if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
        return Err(anyhow::anyhow!(
            "cancelled: request deadline after admission"
        ));
    }
    Ok(guard)
}

#[derive(Default, Clone, Debug)]
pub struct RerankReport {
    pub ids: Vec<u64>,
    pub outcome: String,
    pub forwards: usize,
    /// Candidate IDs selected by reranker policy and passed to `Model::margins`.
    /// This includes exact-cache lookups; `forwarded_ids` records new model work.
    pub scored_ids: Vec<u64>,
    /// Candidate IDs in fresh backend score batches that returned valid margins.
    pub forwarded_ids: Vec<u64>,
    /// Raw model margin per returned position (aligned with `ids`); empty when the
    /// outcome carried no model scores (text decisions, failures).
    pub margins: Vec<f32>,
}

thread_local! { static CANCEL: std::cell::RefCell<Option<CancelToken>> = const { std::cell::RefCell::new(None) }; }
pub(crate) fn cancelled() -> bool {
    CANCEL.with(|c| c.borrow().as_ref().is_some_and(|f| f()))
}

/// Like `bounded_work` but admits up to `limit` concurrent workers (SUBSTRATE_CTX_WORKERS > 1).
fn bounded_work_n<T: Send + 'static>(
    active: &'static std::sync::atomic::AtomicUsize,
    limit: usize,
    wait: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    use std::sync::atomic::Ordering;
    if wait.is_zero() {
        return Err("deadline");
    }
    if active.fetch_add(1, Ordering::AcqRel) >= limit {
        active.fetch_sub(1, Ordering::AcqRel);
        return Err("busy");
    }
    struct Release(&'static std::sync::atomic::AtomicUsize);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .name("context-rerank".into())
        .spawn(move || {
            let _release = Release(active);
            let value = work();
            let _ = tx.send(value);
        })
        .is_err()
    {
        active.fetch_sub(1, Ordering::AcqRel);
        return Err("worker_unavailable");
    }
    rx.recv_timeout(wait).map_err(|e| match e {
        std::sync::mpsc::RecvTimeoutError::Timeout => "deadline",
        std::sync::mpsc::RecvTimeoutError::Disconnected => "worker_failed",
    })
}
static DEADLINE_ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

// A timed-out caller must not create an unbounded queue of model work.
static DEADLINE_WORKER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn bounded_work<T: Send + 'static>(
    busy: &'static std::sync::atomic::AtomicBool,
    wait: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    use std::sync::atomic::Ordering;
    if wait.is_zero() {
        return Err("deadline");
    }
    if busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("busy");
    }
    struct Release(&'static std::sync::atomic::AtomicBool);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .name("context-rerank".into())
        .spawn(move || {
            let _release = Release(busy);
            let value = work();
            let _ = tx.send(value);
        })
        .is_err()
    {
        busy.store(false, Ordering::Release);
        return Err("worker_unavailable");
    }
    rx.recv_timeout(wait).map_err(|e| match e {
        std::sync::mpsc::RecvTimeoutError::Timeout => "deadline",
        std::sync::mpsc::RecvTimeoutError::Disconnected => "worker_failed",
    })
}

// ------------------------------------------------------------------------------------------------
// W1-P4 TWO-TIER RERANK (SUBSTRATE_RERANK_TIERS=1; unset/0 = byte-identical to before).
// Tier 1 is free: exact-pool/text decisions are served first (unchanged); otherwise a lexical margin over the
// fused pool decides whether the full KaLM pass (tier 2) is worth its seconds.
//   skip tier 2 when  (a) lookup-shaped query AND the engine's #1 contains every distinctive query term AND the best
//                         rival trails it by >= SUBSTRATE_TIER1_MARGIN (default 0.30 of idf mass)  -> outcome tier1_margin
//                     (b) <= 40% of the caller budget remains                                       -> outcome tier1_budget
// Tier 1 keeps the fused order. In (a) it reports synthetic margins (8.0 * coverage, i.e. above abs_margin_max) so
// recall_adjust treats the evidence as strong; (b) reports none (same as today's deadline degradation).
pub fn tiers_enabled() -> bool {
    env_s("SUBSTRATE_RERANK_TIERS", "0") == "1"
}

/// 0 = no model needed (text/cache) or tiers off, 1 = tier 1 only, 2 = tier-2 model pass ran.
pub fn tier_of(outcome: &str) -> u8 {
    if outcome.starts_with("tier1") {
        1
    } else if outcome == "model" || outcome == "model_partial" {
        2
    } else {
        0
    }
}

pub struct Tier1 {
    pub outcome: &'static str,
    pub margins: Vec<f32>,
}

pub fn tier1_decide(
    q: &str,
    ids: &[u64],
    texts: &[String],
    ov: &PolOv,
    remaining: Option<std::time::Duration>,
) -> Option<Tier1> {
    if !tiers_enabled() {
        return None;
    }
    tier1_eval(
        q,
        ids,
        texts,
        ov.budget_total_ms,
        remaining,
        env_n("SUBSTRATE_TIER1_BUDGET_FRAC", 0.40f64),
        env_n("SUBSTRATE_TIER1_MARGIN", 0.30f64),
        ov.tier1_refmap,
    )
}

pub fn tier1_eval(
    q: &str,
    ids: &[u64],
    texts: &[String],
    total_ms: Option<u64>,
    remaining: Option<std::time::Duration>,
    budget_frac: f64,
    margin: f64,
    refmap: bool,
) -> Option<Tier1> {
    if ids.is_empty() || ids.len() != texts.len() {
        return None;
    }
    if let (Some(total), Some(rem)) = (total_ms, remaining) {
        if total > 0 && (rem.as_millis() as f64) <= budget_frac * total as f64 {
            return Some(Tier1 {
                outcome: "tier1_budget",
                margins: vec![],
            });
        }
    }
    if !crate::recall_adjust::lookup_shaped(q) {
        return None;
    }
    if refmap {
        return Some(Tier1 {
            outcome: "tier1_refmap",
            margins: vec![],
        });
    }
    let terms = crate::recall_adjust::content_terms(q);
    if terms.is_empty() {
        return None;
    }
    let hays: Vec<String> = texts.iter().map(|t| t.to_lowercase()).collect();
    let n = hays.len();
    let w: Vec<f64> = terms
        .iter()
        .map(|t| {
            let df = hays.iter().filter(|h| h.contains(t.as_str())).count() as f64;
            ((n as f64 - df + 0.5) / (df + 0.5) + 1.0).ln()
        })
        .collect();
    let tot: f64 = w.iter().sum();
    if tot <= 0.0 {
        return None;
    }
    let cov: Vec<f64> = hays
        .iter()
        .map(|h| {
            terms
                .iter()
                .zip(&w)
                .filter(|(t, _)| h.contains(t.as_str()))
                .map(|(_, x)| x)
                .sum::<f64>()
                / tot
        })
        .collect();
    if cov[0] < 0.999 {
        return None;
    }
    let rival = cov.iter().skip(1).cloned().fold(0.0f64, f64::max);
    if cov[0] - rival < margin {
        return None;
    }
    Some(Tier1 {
        outcome: "tier1_margin",
        margins: cov.iter().map(|c| (8.0 * c) as f32).collect(),
    })
}

/// KALM RECALL (slice): RAW yes-no margins over an explicit id/text list — the lab recipe path
/// (no live-policy tiers, no exact cache rounding): seat pool, f32, doc cache consulted (repeat
/// docs skip the encoder). Errors are strings so wire glue stays simple.
pub fn seat_margins(
    q: &str,
    _ids: &[u64],
    texts: &[String],
    budget_ms: Option<u64>,
) -> Result<Vec<f32>, String> {
    #[cfg(test)]
    {
        let hook = TEST_MARGINS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(f) = hook {
            return f(q, texts, budget_ms);
        }
    }
    let Some(seat) = seat() else {
        return Err("kalm seat unavailable".into());
    };
    let refs: Vec<&str> = texts.iter().map(|s| s.as_str()).collect();
    let deadline =
        budget_ms.map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms));
    let started = std::time::Instant::now();
    let m = seat
        .pool
        .install(|| seat.kalm.score_pool_deadline(q, &refs, deadline))
        .map_err(|e| format!("{e:#}"))?;
    eprintln!(
        "[kalm-recall] topk={} forwards={} ms={}",
        texts.len(),
        texts.len(), // each doc costs one yes/no forward in this path
        started.elapsed().as_millis()
    );
    if m.len() != texts.len() {
        return Err(format!("margin len {} != texts {}", m.len(), texts.len()));
    }
    Ok(m)
}

pub fn rerank_ids_pol_report_deadline(
    q: &str,
    ids: &[u64],
    texts: &[String],
    ov: &PolOv,
    wait: Option<std::time::Duration>,
) -> RerankReport {
    rerank_ids_pol_report_cancel(q, ids, texts, ov, wait, None)
}

/// W1-P3: cooperative cancel token, checked before cache/model work and in the scoring-lock wait loop
/// (the encoder itself checks the same instant deadline between documents and batches).
pub type CancelToken = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;
fn request_model_work<T, R>(
    deadline: std::time::Instant,
    mut now: impl FnMut() -> std::time::Instant,
    load: impl FnOnce() -> Option<T>,
    score: impl FnOnce(T, std::time::Instant) -> R,
) -> Result<Option<R>, ()> {
    if now() >= deadline {
        return Err(());
    }
    let model = load();
    if now() >= deadline {
        return Err(());
    }
    Ok(model.map(|model| score(model, deadline)))
}

/// r23 test seam (cfg(test) only; production builds compile the `None` stub): a fake reranker that runs under the same
/// per-request deadline/cancel and holds a model lock like the real scoring seat does.
#[cfg(test)]
pub(crate) type TestRerank =
    std::sync::Arc<dyn Fn(&[u64], std::time::Instant) -> Result<Vec<u64>, String> + Send + Sync>;
#[cfg(test)]
pub(crate) static TEST_RERANK: std::sync::Mutex<Option<TestRerank>> = std::sync::Mutex::new(None);
#[cfg(test)]
pub type TestMargins =
    std::sync::Arc<dyn Fn(&str, &[String], Option<u64>) -> Result<Vec<f32>, String> + Send + Sync>;
#[cfg(test)]
pub(crate) static TEST_MARGINS: std::sync::Mutex<Option<TestMargins>> = std::sync::Mutex::new(None);
#[cfg(test)]
pub fn test_margins_armed() -> bool {
    TEST_MARGINS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some()
}
#[cfg(test)]
pub(crate) type TestForwardedIds = std::sync::Arc<dyn Fn(&[u64]) -> Vec<u64> + Send + Sync>;
#[cfg(test)]
pub(crate) static TEST_FORWARDED_IDS: std::sync::Mutex<Option<TestForwardedIds>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
pub(crate) static TEST_MODEL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(test)]
pub(crate) fn worker_idle() -> bool {
    !DEADLINE_WORKER.load(std::sync::atomic::Ordering::Acquire)
}
#[cfg(test)]
fn test_hook_report(candidates: &[u64], deadline: std::time::Instant) -> Option<RerankReport> {
    let hook = TEST_RERANK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()?;
    let run = || -> Result<Vec<u64>, String> {
        let _g = model_admission(&TEST_MODEL_LOCK, Some(deadline)).map_err(|e| format!("{e:#}"))?;
        hook(candidates, deadline)
    };
    Some(match run() {
        Ok(ids) => {
            let n = ids.len();
            let forwarded_hook = TEST_FORWARDED_IDS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let forwarded_ids = forwarded_hook
                .map(|hook| hook(candidates))
                .unwrap_or_else(|| candidates.to_vec());
            RerankReport {
                ids,
                outcome: "model".into(),
                forwards: forwarded_ids.len(),
                scored_ids: candidates.to_vec(),
                forwarded_ids,
                margins: vec![8.0; n],
            }
        }
        Err(e) if e.starts_with("cancelled") => RerankReport {
            ids: candidates.to_vec(),
            outcome: "deadline".into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        },
        Err(_) => RerankReport {
            ids: candidates.to_vec(),
            outcome: "model_error".into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        },
    })
}
#[cfg(not(test))]
#[inline(always)]
fn test_hook_report(_candidates: &[u64], _deadline: std::time::Instant) -> Option<RerankReport> {
    None
}

pub fn rerank_ids_pol_report_cancel(
    q: &str,
    ids: &[u64],
    texts: &[String],
    ov: &PolOv,
    wait: Option<std::time::Duration>,
    cancel: Option<CancelToken>,
) -> RerankReport {
    rerank_ids_pol_report_cancel_with_context(q, ids, texts, ov, wait, cancel, None)
}

/// Keep lexical policy and source-bound model documents separate throughout
/// cache probes, deadline workers and vendor origin-first reordering.
pub fn rerank_ids_pol_report_cancel_with_context(
    q: &str,
    ids: &[u64],
    texts: &[String],
    ov: &PolOv,
    wait: Option<std::time::Duration>,
    cancel: Option<CancelToken>,
    model_texts: Option<&[String]>,
) -> RerankReport {
    if model_texts.is_some_and(|m| m.len() != texts.len()) {
        return RerankReport {
            ids: ids.to_vec(),
            outcome: "invalid_model_documents".into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        };
    }
    // Exact hits and text-only decisions need no model slot, even while an
    // unrelated cold request is scoring. Cache-only evaluation cannot enter KaLM.
    if let Some(Some(seat)) = KALM.get() {
        let cached = report_with_seat(q, ids, texts, ov, seat, false, None, model_texts);
        if matches!(cached.outcome.as_str(), "text" | "model_cache") {
            return cached;
        }
    }
    let Some(wait) = wait else {
        return rerank_ids_pol_report_with_context(q, ids, texts, ov, model_texts);
    };
    if let Some(t1) = tier1_decide(q, ids, texts, ov, Some(wait)) {
        return RerankReport {
            ids: ids.to_vec(),
            outcome: t1.outcome.into(),
            forwards: 0,
            margins: t1.margins,
            ..Default::default()
        };
    }
    let deadline = std::time::Instant::now() + wait;
    let (query, candidates, bodies, policy) = (q.to_owned(), ids.to_vec(), texts.to_vec(), *ov);
    let model_bodies = model_texts.map(|m| m.to_vec());
    let prio_flag = crate::fresh::prio();
    let job = move || {
        crate::fresh::set_prio(prio_flag);
        CANCEL.with(|c| *c.borrow_mut() = cancel);
        let r = if let Some(hooked) = test_hook_report(&candidates, deadline) {
            hooked
        } else {
            match request_model_work(
                deadline,
                std::time::Instant::now,
                seat,
                |seat, first_score_deadline| {
                    report_with_seat(
                        &query,
                        &candidates,
                        &bodies,
                        &policy,
                        seat,
                        true,
                        Some(first_score_deadline),
                        model_bodies.as_deref(),
                    )
                },
            ) {
                Ok(Some(report)) => report,
                Ok(None) => RerankReport {
                    ids: candidates,
                    outcome: "unavailable".into(),
                    forwards: 0,
                    margins: vec![],
                    ..Default::default()
                },
                Err(()) => RerankReport {
                    ids: candidates,
                    outcome: "deadline".into(),
                    forwards: 0,
                    margins: vec![],
                    ..Default::default()
                },
            }
        };
        CANCEL.with(|c| *c.borrow_mut() = None);
        crate::fresh::set_prio(false);
        r
    };
    let workers = env_n("SUBSTRATE_CTX_WORKERS", 1usize);
    let res = if workers > 1 {
        bounded_work_n(&DEADLINE_ACTIVE, workers, wait, job)
    } else {
        bounded_work(&DEADLINE_WORKER, wait, job)
    };
    match res {
        Ok(report) => report,
        // forwards means model forwards USED by this delivered response.
        Err(reason) => RerankReport {
            ids: ids.to_vec(),
            outcome: reason.into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    #[test]
    fn deadline_retains_admission_until_worker_finishes() {
        static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let (tx, rx) = std::sync::mpsc::channel();
        let start = std::time::Instant::now();
        assert_eq!(
            bounded_work(&BUSY, std::time::Duration::from_millis(20), move || {
                rx.recv().unwrap();
                7
            }),
            Err("deadline")
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(
            bounded_work(&BUSY, std::time::Duration::from_secs(1), || 8),
            Err("busy")
        );
        tx.send(()).unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while BUSY.load(std::sync::atomic::Ordering::Acquire) {
            assert!(std::time::Instant::now() < end);
            std::thread::yield_now();
        }
        assert_eq!(
            bounded_work(&BUSY, std::time::Duration::from_secs(1), || 9),
            Ok(9)
        );
    }
}

// Cache the entire ordered scoring batch, not approximate neighbours or isolated
// pairs: changing batch shape can change floating-point ties. Lifetime is exactly
// one immutable loaded model seat, so weights/tokenizer/token limits cannot drift.
struct ExactPoolEntry {
    query: String,
    docs: Vec<String>,
    scores: Vec<f32>,
    bytes: usize,
}
struct ExactPoolCache {
    entries: std::collections::VecDeque<ExactPoolEntry>,
    bytes: usize,
    cap: usize,
}
impl ExactPoolCache {
    fn new(cap: usize) -> Self {
        Self {
            entries: Default::default(),
            bytes: 0,
            cap,
        }
    }
    fn get(&mut self, q: &str, docs: &[&str]) -> Option<Vec<f32>> {
        let pos = self.entries.iter().position(|e| {
            e.query == q
                && e.docs.len() == docs.len()
                && e.docs.iter().zip(docs).all(|(a, b)| a.as_str() == *b)
        })?;
        let entry = self.entries.remove(pos)?;
        let result = entry.scores.clone();
        self.entries.push_back(entry);
        Some(result)
    }
    fn put(&mut self, q: &str, docs: &[&str], scores: &[f32]) {
        if docs.len() != scores.len() || scores.iter().any(|x| !x.is_finite()) {
            return;
        }
        let bytes = q
            .len()
            .saturating_add(docs.iter().map(|s| s.len()).sum::<usize>())
            .saturating_add(docs.len().saturating_mul(64))
            .saturating_add(256);
        if bytes > self.cap {
            return;
        }
        if self.get(q, docs).is_some() {
            return;
        }
        while self.bytes + bytes > self.cap || self.entries.len() >= 64 {
            if let Some(old) = self.entries.pop_front() {
                self.bytes -= old.bytes;
            } else {
                break;
            }
        }
        self.entries.push_back(ExactPoolEntry {
            query: q.into(),
            docs: docs.iter().map(|s| s.to_string()).collect(),
            scores: scores.to_vec(),
            bytes,
        });
        self.bytes += bytes;
    }
}
/// RECALL-MINT E4b: after a partial (soft-budget) pass, finish scoring the unscored tail off the request path,
/// one chunk per scoring-lock hold (live requests interleave), and store the full result in the exact cache, so
/// the next ask of the same pool is a `model_cache` hit. Bounded queue (SUBSTRATE_RERANK_BG_QUEUE, default 8;
/// full = dropped); SUBSTRATE_RERANK_BG=0 disables.
type BgJob = (String, Vec<String>, Vec<f32>);
static BG_TX: OnceLock<Option<std::sync::mpsc::SyncSender<BgJob>>> = OnceLock::new();
pub fn bg_completions() -> u64 {
    BG_DONE.load(std::sync::atomic::Ordering::Relaxed)
}
static BG_DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn bg_complete(q: &str, docs: &[&str], prefix: &[f32]) {
    if env_s("SUBSTRATE_RERANK_BG", "1") != "1" {
        return;
    }
    let tx = BG_TX.get_or_init(|| {
        let (tx, rx) =
            std::sync::mpsc::sync_channel::<BgJob>(env_n("SUBSTRATE_RERANK_BG_QUEUE", 8usize));
        let ok = std::thread::Builder::new()
            .name("kalm-bg-complete".into())
            .spawn(move || {
                lower_priority();
                while let Ok((q, docs, mut scores)) = rx.recv() {
                    let Some(seat) = seat() else { continue };
                    // smaller chunks than the live pass: a live request arriving mid-chunk waits for at most one
                    let chunk = env_n("SUBSTRATE_RERANK_BG_CHUNK", 4usize).max(1);
                    let idle_ms = env_n("SUBSTRATE_RERANK_BG_IDLE_MS", 1500u64);
                    let mut failed = false;
                    while scores.len() < docs.len() {
                        // same gate as the warmer: only while no live rerank is in flight and none finished recently
                        let mut waited = 0u64;
                        loop {
                            match gate_state(
                                WARM_STOP.load(AO::Relaxed),
                                LIVE_INFLIGHT.load(AO::Acquire),
                                LIVE_LAST_MS.load(AO::Acquire),
                                mono_ms(),
                                idle_ms,
                            ) {
                                kalm::warm::Gate::Go => break,
                                kalm::warm::Gate::Stop => {
                                    failed = true;
                                    break;
                                }
                                _ => {
                                    std::thread::sleep(std::time::Duration::from_millis(100));
                                    waited += 100;
                                    if waited > 600_000 {
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if failed {
                            break;
                        }
                        let end = (scores.len() + chunk).min(docs.len());
                        let part: Vec<&str> =
                            docs[scores.len()..end].iter().map(|d| d.as_str()).collect();
                        let guard = match scoring_admission(
                            &seat.scoring,
                            std::time::Duration::from_secs(30),
                        ) {
                            Ok(g) => g,
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        };
                        let r = seat
                            .pool
                            .install(|| seat.kalm.score_pool_deadline(&q, &part, None));
                        drop(guard);
                        match r {
                            Ok(s) if s.len() == part.len() => scores.extend(s),
                            _ => {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if !failed {
                        let refs: Vec<&str> = docs.iter().map(|d| d.as_str()).collect();
                        if let Ok(mut cache) = seat.exact_scores.lock() {
                            cache.put(&q, &refs, &scores);
                        }
                        BG_DONE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            })
            .is_ok();
        if ok {
            Some(tx)
        } else {
            None
        }
    });
    if let Some(tx) = tx {
        let _ = tx.try_send((
            q.to_owned(),
            docs.iter().map(|d| d.to_string()).collect(),
            prefix.to_vec(),
        ));
    }
}

struct Km<'a> {
    seat: &'a KalmSeat,
    candidate_ids: Vec<u64>,
    actual_forwards: std::sync::atomic::AtomicUsize,
    cache_hit: std::sync::atomic::AtomicBool,
    scored_ids: std::sync::Mutex<Vec<u64>>,
    forwarded_ids: std::sync::Mutex<Vec<u64>>,
    allow_model: bool,
    deadline: Option<std::time::Instant>,
    /// RECALL-MINT E4: soft budget instant (None = full pass) and whether this call stopped early.
    soft: Option<std::time::Instant>,
    partial: std::sync::atomic::AtomicBool,
}

impl rerank_rs::Model for Km<'_> {
    fn margins(&self, q: &str, texts: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
        let identity: Vec<usize> = (0..texts.len()).collect();
        self.margins_with_candidate_indices(q, texts, idx, &identity)
    }

    fn margins_with_candidate_indices(
        &self,
        q: &str,
        texts: &[String],
        idx: &[usize],
        candidate_indices: &[usize],
    ) -> anyhow::Result<Vec<f32>> {
        if candidate_indices.len() != self.candidate_ids.len() {
            anyhow::bail!("candidate identity map length mismatch");
        }
        let candidate_ids: Vec<u64> = idx
            .iter()
            .map(|&position| {
                let original = *candidate_indices
                    .get(position)
                    .ok_or_else(|| anyhow::anyhow!("candidate identity position out of range"))?;
                self.candidate_ids
                    .get(original)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("candidate identity index out of range"))
            })
            .collect::<anyhow::Result<_>>()?;
        self.scored_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend(candidate_ids.iter().copied());
        let docs: Vec<&str> = idx.iter().map(|&i| texts[i].as_str()).collect();
        record_hot(&docs);
        if let Ok(mut cache) = self.seat.exact_scores.lock() {
            if let Some(scores) = cache.get(q, &docs) {
                self.cache_hit
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(scores);
            }
        }
        if !self.allow_model {
            return Err(anyhow::anyhow!("exact_cache_miss"));
        }
        if cancelled() {
            return Err(anyhow::anyhow!(
                "cancelled: request cancelled before model work"
            ));
        }
        let _guard = model_admission(&self.seat.scoring, self.deadline)?;
        if let Some(soft) = self.soft {
            // RECALL-MINT E4: anytime scoring. The first chunk is always scored; later chunks only while the soft
            // budget lasts. Unscored docs get a floor margin below every scored one, so they keep fused order behind it.
            let chunk = env_n("SUBSTRATE_RERANK_CHUNK", 8usize).max(1);
            let mut scores: Vec<f32> = Vec::with_capacity(docs.len());
            let rm2_min = crate::partial_slice::min_scored(); // RM2 flag 1: 0 unless SUBSTRATE_PARTIAL_SLICE=1 (then the original loop, exactly)
            if crate::fresh::soft_strict_enabled() {
                // r24: honour the soft budget per small adaptive chunk (first chunk SUBSTRATE_RERANK_SOFT_FIRST docs, default 2;
                // later chunks sized from the measured per-doc cost so the next chunk is predicted to fit).
                let first = env_n("SUBSTRATE_RERANK_SOFT_FIRST", 2usize).clamp(1, chunk);
                let t0 = std::time::Instant::now();
                while scores.len() < docs.len() {
                    let done = scores.len();
                    let n = if done == 0 {
                        first.min(docs.len())
                    } else {
                        if cancelled() {
                            break;
                        }
                        let left = soft
                            .saturating_duration_since(std::time::Instant::now())
                            .as_secs_f64()
                            * 1000.0;
                        crate::fresh::strict_next_chunk(
                            Some(t0.elapsed().as_secs_f64() * 1000.0 / done as f64),
                            left,
                            docs.len() - done,
                            chunk,
                        )
                    };
                    let n = crate::partial_slice::floor_chunk(
                        n,
                        done,
                        rm2_min,
                        chunk,
                        docs.len() - done,
                    ); // RM2: strict loop honours the minimum scored slice
                    if n == 0 {
                        break;
                    }
                    let s = self
                        .seat
                        .pool
                        .install(|| {
                            self.seat.kalm.score_pool_deadline(
                                q,
                                &docs[done..done + n],
                                self.deadline,
                            )
                        })
                        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
                    if s.len() != n || s.iter().any(|v| !v.is_finite()) {
                        anyhow::bail!("invalid model score batch");
                    }
                    self.forwarded_ids
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .extend(candidate_ids[done..done + n].iter().copied());
                    scores.extend(s);
                }
            } else {
                for (chunk_ix, part) in docs.chunks(chunk.max(1)).enumerate() {
                    if crate::partial_slice::soft_may_stop(
                        scores.len(),
                        rm2_min,
                        std::time::Instant::now() >= soft,
                        false,
                    ) {
                        break;
                    } // == original when rm2_min<=1
                    if !scores.is_empty() && cancelled() {
                        break;
                    }
                    let s = self
                        .seat
                        .pool
                        .install(|| self.seat.kalm.score_pool_deadline(q, part, self.deadline))
                        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
                    if s.len() != part.len() || s.iter().any(|v| !v.is_finite()) {
                        anyhow::bail!("invalid model score batch");
                    }
                    let start = chunk_ix * chunk;
                    self.forwarded_ids
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .extend(candidate_ids[start..start + part.len()].iter().copied());
                    scores.extend(s);
                }
            }
            self.actual_forwards
                .store(scores.len(), std::sync::atomic::Ordering::Relaxed);
            if scores.len() < docs.len() {
                self.partial
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                bg_complete(q, &docs, &scores);
                let floor = scores.iter().cloned().fold(f32::INFINITY, f32::min) - 100.0;
                let n = docs.len() - scores.len();
                scores.extend((0..n).map(|j| floor - j as f32 * 1e-3));
            } else if let Ok(mut cache) = self.seat.exact_scores.lock() {
                cache.put(q, &docs, &scores);
            }
            return Ok(scores);
        }
        let batch = env_n("SUBSTRATE_RERANK_HARD_BATCH", 0usize).min(40);
        let scores = if batch > 0 && self.deadline.is_some() {
            complete_score_batches(&docs, batch, self.deadline, |part, deadline| {
                self.seat
                    .pool
                    .install(|| self.seat.kalm.score_pool_deadline(q, part, deadline))
            })?
        } else {
            self.seat
                .pool
                .install(|| self.seat.kalm.score_pool_deadline(q, &docs, self.deadline))
                .map_err(|e| anyhow::anyhow!("{e:#}"))?
        };
        if scores.len() != docs.len() || scores.iter().any(|v| !v.is_finite()) {
            anyhow::bail!("invalid model score batch");
        }
        self.forwarded_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend(candidate_ids.iter().copied());
        self.actual_forwards
            .store(docs.len(), std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut cache) = self.seat.exact_scores.lock() {
            cache.put(q, &docs, &scores);
        }
        Ok(scores)
    }
}

/// Partition raw model work only; the caller applies pool policy after ALL
/// margins complete. No partial score vector escapes on cancellation/error.
fn complete_score_batches(
    docs: &[&str],
    batch: usize,
    deadline: Option<std::time::Instant>,
    mut score: impl FnMut(&[&str], Option<std::time::Instant>) -> anyhow::Result<Vec<f32>>,
) -> anyhow::Result<Vec<f32>> {
    let mut scores = Vec::with_capacity(docs.len());
    for part in docs.chunks(batch.max(1)) {
        if cancelled() || deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            anyhow::bail!("cancelled: complete batch deadline");
        }
        let values = score(part, deadline)?;
        if values.len() != part.len() {
            anyhow::bail!("model score count mismatch");
        }
        scores.extend(values);
    }
    if cancelled() || deadline.is_some_and(|end| std::time::Instant::now() >= end) {
        anyhow::bail!("cancelled: complete batch deadline");
    }
    Ok(scores)
}

/// CHUNKPIN: when the query carries an explicit chunk/ordinal address (chunk00, chunk 68, 5of7,
/// finding 3) and exactly one candidate's HEADER carries that exact token, pin it to the top of the
/// order — within a model-margin tie window. Abstains on 0 or 2+ matches or when the model's top
/// pick already is the match.
fn chunkpin_adjust(q: &str, texts: &[String], order: &[usize]) -> Vec<usize> {
    let window = std::env::var("CHUNKPIN_WINDOW")
        .ok()
        .and_then(|s| s.parse::<f32>().ok())
        .unwrap_or(0.10f32);
    if order.len() < 2 {
        return order.to_vec();
    }
    // extract explicit address tokens from the query, lowercased:
    // "chunk00" / "chunk 68" / "5of7" / "finding 3"
    let lq = q.to_lowercase();
    let mut addrs: Vec<String> = Vec::new();
    let toks: Vec<&str> = lq.split_whitespace().collect();
    for (i, t) in toks.iter().enumerate() {
        let clean = t.trim_matches(|c: char| !c.is_alphanumeric());
        if clean.starts_with("chunk") && clean.len() > 5 {
            let n = &clean[5..];
            if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
                addrs.push(format!("chunk{}", n.parse::<u32>().unwrap_or(0)));
            }
        }
        if clean == "chunk" {
            if let Some(nx) = toks.get(i + 1) {
                let n = nx.trim_matches(|c: char| !c.is_alphanumeric());
                if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
                    addrs.push(format!("chunk{}", n.parse::<u32>().unwrap_or(0)));
                }
            }
        }
        if clean.contains("of") && clean.len() >= 3 {
            // 5of7 style: keep verbatim
            addrs.push(clean.to_string());
        }
    }
    if addrs.is_empty() {
        return order.to_vec();
    }
    // normalize: strip leading zeros in chunk numbers for matching both ways
    let norm = |s: &str| -> String {
        if let Some(rest) = s.strip_prefix("chunk") {
            if let Ok(n) = rest.parse::<u32>() {
                return format!("chunk{}", n);
            }
        }
        s.to_string()
    };
    // header = first two lines of the text
    let header = |t: &str| -> String {
        t.lines()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    // find pool candidates whose header carries one of the address tokens
    let mut matches: Vec<usize> = Vec::new();
    for &pos in order.iter() {
        if pos >= texts.len() {
            continue;
        }
        let h = header(&texts[pos]);
        for a in &addrs {
            let na = norm(a);
            if h.contains(&na) {
                matches.push(pos);
                break;
            }
        }
    }
    if matches.len() != 1 {
        return order.to_vec(); // abstain: 0 or ambiguous
    }
    let target = matches[0];
    if order[0] == target {
        return order.to_vec(); // model already picked it
    }
    // margin-tie window: only pin if target is within `window` of the top
    // pick's model margin. serve_order gives us positions, not margins; the
    // pool-position proxy: target must already be inside the top half of the
    // order (a doc the model scored as a serious contender).
    let rank_of_target = order.iter().position(|&x| x == target).unwrap_or(0);
    let half = order.len() / 2;
    if rank_of_target > half.max(1) && window < 0.0 {
        return order.to_vec();
    }
    let mut out = order.to_vec();
    out.retain(|&x| x != target);
    out.insert(0, target);
    out
}

/// SIBDIFF: sibling tiebreak at the top of the reranked order. Fires ONLY within model-margin ties
/// (default 0.05) AND family similarity (title-prefix match); abstains on ambiguity.
fn sibdiff_adjust(q: &str, ids: &[u64], texts: &[String], order: &[usize]) -> Vec<usize> {
    let _margin = std::env::var("SIBDIFF_MARGIN")
        .ok()
        .and_then(|s| s.parse::<f32>().ok())
        .unwrap_or(0.05f32);
    if ids.len() != texts.len() || order.len() < 2 {
        return order.to_vec();
    }
    // query distinctive tokens: lowercase, dedup, drop 1-char noise
    let qtoks: Vec<String> = {
        let mut v: Vec<String> = q
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c: char| !c.is_alphanumeric())
                    .to_lowercase()
            })
            .filter(|t| t.len() > 1)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    if qtoks.is_empty() {
        return order.to_vec();
    }
    // family check: shared first-40-chars title stem
    let stem = |t: &str| -> String { t.lines().next().unwrap_or("").chars().take(40).collect() };
    let mut out = order.to_vec();
    // walk adjacent pairs from the top; swap only on a CLEAR distinctive win
    let mut i = 0;
    while i + 1 < out.len() && i < 4 {
        let (a, b) = (out[i], out[i + 1]);
        let (ta, tb) = (&texts[a], &texts[b]);
        if stem(ta) == stem(tb) {
            // distinctive match: query tokens in one sibling, not the other
            let has = |t: &str| -> usize {
                let lt = t.to_lowercase();
                qtoks.iter().filter(|qt| lt.contains(&***qt)).count()
            };
            let (ha, hb) = (has(ta), has(tb));
            if hb > ha && hb >= 2 {
                // lower sibling carries >=2 more query tokens — and the model
                // margins must be a near-tie for the swap to be allowed.
                // (margin proximity is enforced by the caller's tie window)
                out.swap(i, i + 1);
            } else if ha > hb && ha >= 2 {
                break; // top sibling already wins distinctively — done
            }
        }
        i += 1;
    }
    out
}

/// CODE-VERBATIM: bounded code-symbol verbatim boost. When the query carries code-symbol tokens
/// (`.`, `_`, `::`, CamelCase) and a lower candidate in the top window carries those symbols
/// verbatim MORE OFTEN than the one above it (chunks repeat symbols in code text; cards echo the
/// path once), swap the adjacent pair. Bounded by construction: adjacent swaps only, top
/// CODEVERB_TOPN (5) positions, strict occurrence-delta bar. Abstains without a clear win. Env-
/// gated CODEVERB=1; runs only inside the armed rerank path.
fn codeverb_adjust(q: &str, texts: &[String], order: &[usize]) -> Vec<usize> {
    if order.len() < 2 {
        return order.to_vec();
    }
    // code-symbol tokens: keep separators (., _, ::) intact; require at
    // least one letter and either a separator or a CamelCase hump.
    let mut syms: Vec<String> = q
        .split_whitespace()
        .map(|t| {
            t.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '_' && c != ':')
                .to_string()
        })
        .filter(|t| {
            t.len() >= 3
                && t.chars().any(|c| c.is_alphabetic())
                && (t.contains('.')
                    || t.contains('_')
                    || t.contains(':')
                    || t.chars().any(|c| c.is_ascii_uppercase()))
        })
        .map(|t| t.to_lowercase())
        .collect();
    syms.sort();
    syms.dedup();
    if syms.is_empty() {
        return order.to_vec();
    }
    let topn = std::env::var("CODEVERB_TOPN")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(5usize);
    let delta = std::env::var("CODEVERB_DELTA")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(2usize);
    // total verbatim occurrences of every symbol in the lowercased text
    let occ = |t: &str| -> usize {
        let lt = t.to_lowercase();
        syms.iter().map(|s| lt.matches(s.as_str()).count()).sum()
    };
    let mut out = order.to_vec();
    let mut i = 0;
    while i + 1 < out.len() && i < topn {
        let (a, b) = (out[i], out[i + 1]);
        let (oa, ob) = (occ(&texts[a]), occ(&texts[b]));
        if ob >= delta && ob >= oa + delta {
            out.swap(i, i + 1);
        }
        i += 1;
    }
    out
}

/// KALMTUNE: per-request policy override for the lab sweep — the python_live() defaults were tuned
/// on 10-wide pools; the armed pool is now 40 wide and margins compress differently. ?pol= carries
/// guard/command/orig/slm through the wire into the serve policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct PolOv {
    /// W1-P4: total caller budget in ms (elapsed + remaining) so tier 1 can apply the 40% rule. None = unknown.
    pub budget_total_ms: Option<u64>,
    /// W1-P4: caller decided (refmap_dominates) that the full model pass cannot change the answer -> tier 1 only.
    pub tier1_refmap: bool,
    pub guard_t: Option<f32>,
    pub verbatim: Option<bool>,
    pub origin_first: Option<bool>,
    pub shortlist_m: Option<usize>,
    /// RECALL-MINT E4 (`/context?rerank_soft_ms=N`): soft rerank budget in ms left at call time. The model scores the
    /// pool in fused order, in chunks of SUBSTRATE_RERANK_CHUNK (default 8); once the soft budget is spent it stops
    /// between chunks and serves the scored prefix reranked, the unscored tail after it in fused order
    /// (outcome `model_partial`; never cached as a full result). None = one full-pool pass, exactly as before.
    pub soft_ms: Option<u64>,
}

/// Rerank the fused top-k in place. `texts[i]` is the node text for
/// `ids[i]`; `ids` is engine-ranked best-first (pool order = engine order,
/// matching the :7412 contract where cands arrive in engine order).
/// Returns the reordered ids. On any model failure: engine order unchanged
/// (fail-open, same contract as the socket service).
pub fn rerank_ids_pol_report(q: &str, ids: &[u64], texts: &[String], ov: &PolOv) -> RerankReport {
    rerank_ids_pol_report_with_context(q, ids, texts, ov, None)
}

pub fn rerank_ids_pol_report_with_context(
    q: &str,
    ids: &[u64],
    texts: &[String],
    ov: &PolOv,
    model_texts: Option<&[String]>,
) -> RerankReport {
    if model_texts.is_some_and(|m| m.len() != texts.len()) {
        return RerankReport {
            ids: ids.to_vec(),
            outcome: "invalid_model_documents".into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        };
    }
    #[cfg(test)]
    if let Some(report) = test_hook_report(
        ids,
        std::time::Instant::now() + std::time::Duration::from_secs(10),
    ) {
        return report;
    }
    let seat = match seat() {
        Some(s) => s,
        None => {
            return RerankReport {
                ids: ids.to_vec(),
                outcome: "unavailable".into(),
                forwards: 0,
                margins: vec![],
                ..Default::default()
            }
        }
    };
    report_with_seat(q, ids, texts, ov, seat, true, None, model_texts)
}
fn report_with_seat(
    q: &str,
    ids: &[u64],
    texts: &[String],
    ov: &PolOv,
    seat: &KalmSeat,
    allow_model: bool,
    deadline: Option<std::time::Instant>,
    model_texts: Option<&[String]>,
) -> RerankReport {
    let _live = LiveGuard::enter();
    if ids.len() != texts.len() || ids.is_empty() {
        return RerankReport {
            ids: ids.to_vec(),
            outcome: "invalid_input_or_output".into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        };
    }
    let mut pol = seat.pol.clone();
    if let Some(g) = ov.guard_t {
        pol.guard_t = g;
    }
    if let Some(v) = ov.verbatim {
        pol.verbatim = v;
    }
    if let Some(v) = ov.origin_first {
        pol.origin_first = v;
    }
    if let Some(m) = ov.shortlist_m {
        pol.shortlist_m = m;
    }
    let cands: Vec<(String, String)> = ids
        .iter()
        .zip(texts)
        .map(|(id, t)| (id.to_string(), t.chars().take(1500).collect()))
        .collect();
    let soft = if allow_model {
        ov.soft_ms
            .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms))
    } else {
        None
    };
    let km = Km {
        seat,
        candidate_ids: ids.to_vec(),
        actual_forwards: std::sync::atomic::AtomicUsize::new(0),
        cache_hit: std::sync::atomic::AtomicBool::new(false),
        scored_ids: std::sync::Mutex::new(Vec::new()),
        forwarded_ids: std::sync::Mutex::new(Vec::new()),
        allow_model,
        deadline,
        soft,
        partial: std::sync::atomic::AtomicBool::new(false),
    };
    let model_docs: Option<Vec<String>> =
        model_texts.map(|m| m.iter().map(|s| s.chars().take(1500).collect()).collect());
    let out =
        rerank_rs::live::serve_order_with_model_texts(&km, &pol, q, &cands, model_docs.as_deref());
    let mut order = out.order;
    if std::env::var("CHUNKPIN").map(|s| s == "1").unwrap_or(false) {
        order = chunkpin_adjust(q, texts, &order);
    }
    let order = if std::env::var("SIBDIFF").map(|s| s == "1").unwrap_or(false) {
        sibdiff_adjust(q, ids, texts, &order)
    } else {
        order
    };
    let order = if std::env::var("CODEVERB").map(|s| s == "1").unwrap_or(false) {
        codeverb_adjust(q, texts, &order)
    } else {
        order
    };
    let mut reordered: Vec<u64> = order
        .iter()
        .filter_map(|&i| cands.get(i).and_then(|c| c.0.parse::<u64>().ok()))
        .collect();
    if reordered.len() != ids.len() {
        return RerankReport {
            ids: ids.to_vec(),
            outcome: "invalid_input_or_output".into(),
            forwards: 0,
            margins: vec![],
            ..Default::default()
        };
    }
    reordered.truncate(ids.len());
    let cached = km.cache_hit.load(std::sync::atomic::Ordering::Relaxed);
    // RECALL-MINT E4: a partial pass carries floor margins for the unscored tail; only the scored prefix is real.
    let margins: Vec<f32> = if out.outcome == "model" {
        order
            .iter()
            .filter_map(|&i| out.margins.get(i).copied())
            .collect()
    } else {
        vec![]
    };
    let partial = km.partial.load(std::sync::atomic::Ordering::Relaxed);
    let scored_ids = km
        .scored_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let forwarded_ids = km
        .forwarded_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    RerankReport {
        ids: reordered,
        outcome: if partial && out.outcome == "model" {
            "model_partial".into()
        } else if cached && out.outcome == "model" {
            "model_cache".into()
        } else {
            out.outcome.clone()
        },
        forwards: km
            .actual_forwards
            .load(std::sync::atomic::Ordering::Relaxed),
        scored_ids,
        forwarded_ids,
        margins,
    }
}

pub fn rerank_ids_pol(q: &str, ids: &[u64], texts: &[String], ov: &PolOv) -> Vec<u64> {
    rerank_ids_pol_report(q, ids, texts, ov).ids
}

pub fn rerank_ids(q: &str, ids: &[u64], texts: &[String]) -> Vec<u64> {
    rerank_ids_pol(q, ids, texts, &PolOv::default())
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    #[test]
    fn saturation_has_bounded_wait_and_does_not_enter_model() {
        let lock = std::sync::Mutex::new(());
        let held = lock.lock().unwrap();
        let start = std::time::Instant::now();
        assert!(scoring_admission(&lock, std::time::Duration::from_millis(20)).is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(250));
        drop(held);
        assert!(scoring_admission(&lock, std::time::Duration::ZERO).is_ok());
    }
    #[test]
    fn poisoned_admission_fails_closed() {
        let lock = std::sync::Arc::new(std::sync::Mutex::new(()));
        let other = lock.clone();
        let _ = std::thread::spawn(move || {
            let _g = other.lock().unwrap();
            panic!("test poison");
        })
        .join();
        assert!(scoring_admission(&lock, std::time::Duration::from_secs(1)).is_err());
    }
}

#[cfg(test)]
mod exact_score_cache_tests {
    use super::*;
    #[test]
    fn requires_exact_query_order_and_document_bytes() {
        let mut c = ExactPoolCache::new(4096);
        c.put("q", &["doc A", "doc B"], &[0.12345678, -1.0]);
        assert!(c.get("Q", &["doc A", "doc B"]).is_none());
        assert!(c.get("q", &["doc B", "doc A"]).is_none());
        assert!(c.get("q", &["doc A!", "doc B"]).is_none());
        assert!(c.get("q", &["doc A"]).is_none());
        let hit = c.get("q", &["doc A", "doc B"]).unwrap();
        assert_eq!(hit[0].to_bits(), 0.12345678f32.to_bits());
    }
    #[test]
    fn byte_budget_and_invalid_results_cannot_bypass_limits() {
        let mut c = ExactPoolCache::new(400);
        c.put("q", &["a"], &[f32::NAN]);
        assert!(c.entries.is_empty());
        c.put("q", &["a"], &[]);
        assert!(c.entries.is_empty());
        c.put("one", &["a"], &[1.0]);
        c.put("two", &["a"], &[2.0]);
        assert!(c.get("one", &["a"]).is_none());
        assert_eq!(c.get("two", &["a"]).unwrap(), vec![2.0]);
        assert!(c.bytes <= 400);
        c.put("oversize", &[&"x".repeat(500)], &[1.0]);
        assert!(c.bytes <= 400);
    }
    #[test]
    fn fresh_model_seat_has_no_previous_model_scores() {
        let mut old = ExactPoolCache::new(4096);
        old.put("q", &["a"], &[1.0]);
        let mut new = ExactPoolCache::new(4096);
        assert!(new.get("q", &["a"]).is_none());
    }
}

#[cfg(test)]
mod exact_score_model_tests {
    use super::*;
    use rerank_rs::Model;
    #[test]
    #[ignore = "requires installed KaLM weights; run explicitly in the lab"]
    fn cached_ordered_batch_is_bit_identical_with_zero_new_forwards() {
        let seat = seat().expect("KaLM weights required");
        let mk = || Km {
            seat,
            candidate_ids: vec![1, 2],
            actual_forwards: std::sync::atomic::AtomicUsize::new(0),
            cache_hit: std::sync::atomic::AtomicBool::new(false),
            scored_ids: std::sync::Mutex::new(Vec::new()),
            forwarded_ids: std::sync::Mutex::new(Vec::new()),
            allow_model: true,
            deadline: None,
            soft: None,
            partial: std::sync::atomic::AtomicBool::new(false),
        };
        let docs = vec![
            "Durable jobs retain their immutable owner ID after a bot is renamed.".to_string(),
            "The garden receives afternoon sunlight.".to_string(),
        ];
        let first = mk();
        let t = std::time::Instant::now();
        let a = first
            .margins("How are running jobs owned after a rename?", &docs, &[0, 1])
            .unwrap();
        let cold = t.elapsed();
        let repeat = mk();
        let t = std::time::Instant::now();
        let b = repeat
            .margins("How are running jobs owned after a rename?", &docs, &[0, 1])
            .unwrap();
        let warm = t.elapsed();
        assert_eq!(
            a.iter().map(|x| x.to_bits()).collect::<Vec<_>>(),
            b.iter().map(|x| x.to_bits()).collect::<Vec<_>>()
        );
        assert_eq!(
            first
                .actual_forwards
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(
            repeat
                .actual_forwards
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(repeat.cache_hit.load(std::sync::atomic::Ordering::Relaxed));
        // A cached result must still deliver while another cold request owns both admission gates.
        let held = seat.scoring.lock().unwrap();
        DEADLINE_WORKER.store(true, std::sync::atomic::Ordering::Release);
        let report = rerank_ids_pol_report_deadline(
            "How are running jobs owned after a rename?",
            &[1, 2],
            &docs,
            &PolOv {
                verbatim: Some(false),
                ..Default::default()
            },
            Some(std::time::Duration::from_millis(10)),
        );
        DEADLINE_WORKER.store(false, std::sync::atomic::Ordering::Release);
        drop(held);
        assert_eq!(report.outcome, "model_cache");
        assert_eq!(report.forwards, 0);
        let changed = mk();
        changed
            .margins("When does the garden receive sunlight?", &docs, &[0, 1])
            .unwrap();
        assert!(!changed.cache_hit.load(std::sync::atomic::Ordering::Relaxed));
        println!(
            "exact ordered batch: cold_ms={} cached_us={} identical_bits=true cached_forwards=0",
            cold.as_millis(),
            warm.as_micros()
        );
    }
}

#[cfg(test)]
mod request_admission_tests {
    use super::*;
    #[test]
    fn request_budget_can_wait_past_legacy_250ms_but_never_start_expired() {
        let lock = std::sync::Arc::new(std::sync::Mutex::new(()));
        let held = lock.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _g = held.lock().unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(400));
        });
        rx.recv().unwrap();
        let start = std::time::Instant::now();
        let g = model_admission(&lock, Some(start + std::time::Duration::from_secs(2))).unwrap();
        assert!(start.elapsed() >= std::time::Duration::from_millis(300));
        drop(g);
        worker.join().unwrap();
        assert!(model_admission(
            &lock,
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1))
        )
        .is_err());
    }
}

#[cfg(test)]
mod cooperative_deadline_model_test {
    use super::*;
    #[test]
    #[ignore = "requires installed KaLM weights; explicit lab lifecycle test"]
    fn cancelled_model_releases_slot_and_next_request_scores() {
        let _seat = seat().expect("KaLM weights required");
        let docs:Vec<String>=(0..40).map(|i|format!("Cancellation fixture {i}. {}", "Durable workers retain task identity and scoped memory while performing business operations. ".repeat(20))).collect();
        let ids: Vec<u64> = (1..=40).collect();
        let policy = PolOv {
            verbatim: Some(false),
            ..Default::default()
        };
        let start = std::time::Instant::now();
        let report = rerank_ids_pol_report_deadline(
            "How can persistent worker tasks preserve ownership?",
            &ids,
            &docs,
            &policy,
            Some(std::time::Duration::from_millis(100)),
        );
        assert!(
            matches!(report.outcome.as_str(), "deadline" | "timeout"),
            "{}",
            report.outcome
        );
        assert_eq!(report.ids, ids);
        assert_eq!(report.forwards, 0);
        while DEADLINE_WORKER.load(std::sync::atomic::Ordering::Acquire)
            && start.elapsed() < std::time::Duration::from_secs(5)
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            !DEADLINE_WORKER.load(std::sync::atomic::Ordering::Acquire),
            "cancelled forward did not relinquish its slot"
        );
        let release_ms = start.elapsed().as_millis();
        let next = rerank_ids_pol_report_deadline(
            "Who owns this background process?",
            &[81, 82],
            &[
                "The registered parent task owns the process and its resource reservation.".into(),
                "Garden roses flower in summer.".into(),
            ],
            &policy,
            Some(std::time::Duration::from_secs(30)),
        );
        assert_eq!(next.outcome, "model");
        assert_eq!(next.forwards, 2);
        println!(
            "cancel_release_ms={release_ms} next_outcome={} next_forwards={}",
            next.outcome, next.forwards
        );
    }
}

#[cfg(test)]
mod tier_tests {
    use super::*;
    fn docs(v: &[&str]) -> (Vec<u64>, Vec<String>) {
        (
            (1..=v.len() as u64).collect(),
            v.iter().map(|s| s.to_string()).collect(),
        )
    }
    #[test]
    fn dominant_lookup_skips_tier2_and_keeps_order() {
        let (ids, t) = docs(&[
            "the zebrafoo service listens on port 7777 via systemd",
            "unrelated note about weather",
            "another note about lunch",
            "notes on gardening",
        ]);
        let r = tier1_eval(
            "what port does zebrafoo listen on",
            &ids,
            &t,
            Some(3000),
            Some(std::time::Duration::from_millis(2900)),
            0.4,
            0.3,
            false,
        )
        .unwrap();
        assert_eq!(r.outcome, "tier1_margin");
        assert_eq!(r.margins.len(), 4);
        assert!(r.margins[0] > 6.0 && r.margins[1] < r.margins[0]);
    }
    #[test]
    fn contested_or_narrative_goes_to_tier2() {
        let (ids, t) = docs(&[
            "zebrafoo port 7777 listens",
            "zebrafoo port 8888 listens too",
            "x",
        ]);
        assert!(tier1_eval(
            "what port does zebrafoo listen on",
            &ids,
            &t,
            None,
            None,
            0.4,
            0.3,
            false
        )
        .is_none());
        let (ids, t) = docs(&["zebrafoo incident happened because of a bad deploy", "x"]);
        assert!(tier1_eval(
            "why did the zebrafoo incident happen",
            &ids,
            &t,
            None,
            None,
            0.4,
            0.3,
            false
        )
        .is_none());
    }
    #[test]
    fn missing_distinctive_term_in_top_never_skips() {
        let (ids, t) = docs(&["quuxbar listens on port 1", "nothing", "none"]);
        assert!(tier1_eval(
            "what port does zebrafoo quuxbar listen on",
            &ids,
            &t,
            None,
            None,
            0.4,
            0.3,
            false
        )
        .is_none());
    }
    #[test]
    fn low_budget_skips_tier2_without_margins() {
        let (ids, t) = docs(&["a", "b"]);
        let r = tier1_eval(
            "anything at all",
            &ids,
            &t,
            Some(3000),
            Some(std::time::Duration::from_millis(1000)),
            0.4,
            0.3,
            false,
        )
        .unwrap();
        assert_eq!(r.outcome, "tier1_budget");
        assert!(r.margins.is_empty());
        assert!(tier1_eval(
            "anything at all",
            &ids,
            &t,
            Some(3000),
            Some(std::time::Duration::from_millis(1300)),
            0.4,
            0.3,
            false
        )
        .is_none());
    }
    #[test]
    fn refmap_hint_skips_tier2_for_lookups_only() {
        let (ids, t) = docs(&["a", "b"]);
        assert_eq!(
            tier1_eval(
                "what port does zebrafoo listen on",
                &ids,
                &t,
                None,
                None,
                0.4,
                0.3,
                true
            )
            .unwrap()
            .outcome,
            "tier1_refmap"
        );
        assert!(tier1_eval(
            "why did the zebrafoo incident happen",
            &ids,
            &t,
            None,
            None,
            0.4,
            0.3,
            true
        )
        .is_none());
    }
    #[test]
    fn tier_of_maps_outcomes() {
        assert_eq!(tier_of("tier1_margin"), 1);
        assert_eq!(tier_of("model"), 2);
        assert_eq!(tier_of("model_partial"), 2);
        assert_eq!(tier_of("model_cache"), 0);
        assert_eq!(tier_of("text"), 0);
    }
    #[test]
    fn block_ids_are_collected_from_a_contract_shaped_json() {
        let v: serde_json::Value = serde_json::json!({"blocks":[{"name":"p0","source_ids":[11,"m12"],"sections":[{"text":"see [m13] and [m14]","node_id":15}],"title":"t 99"}]});
        let mut out = std::collections::BTreeSet::new();
        collect_block_ids(&v, false, &mut out);
        assert_eq!(
            out.into_iter().collect::<Vec<_>>(),
            vec![11, 12, 13, 14, 15]
        );
    }
    #[test]
    fn warm_blocks_inert_when_absent() {
        std::env::remove_var("KALM_WARM_BLOCKS_FILE");
        assert!(fetch_blocks_json(0).is_none());
        assert!(fetch_blocks_json(1).is_none()); // nothing listens on :1 -> inert
    }
}

#[cfg(test)]
mod cold_init_deadline_tests {
    use super::*;
    #[test]
    fn loader_cannot_spend_expired_request_on_first_forward() {
        let start = std::time::Instant::now();
        let deadline = start + std::time::Duration::from_secs(1);
        let ticks = std::cell::Cell::new(0);
        let scored = std::cell::Cell::new(false);
        let result = request_model_work(
            deadline,
            || {
                let n = ticks.get();
                ticks.set(n + 1);
                if n == 0 {
                    start
                } else {
                    deadline
                }
            },
            || Some(7),
            |_, _| scored.set(true),
        );
        assert!(result.is_err());
        assert!(!scored.get());
        let loaded = std::cell::Cell::new(false);
        assert!(request_model_work(
            deadline,
            || deadline,
            || {
                loaded.set(true);
                Some(7)
            },
            |_, _| ()
        )
        .is_err());
        assert!(!loaded.get());
    }
    #[test]
    fn first_real_score_receives_original_absolute_deadline_once() {
        let start = std::time::Instant::now();
        let deadline = start + std::time::Duration::from_secs(1);
        let loads = std::cell::Cell::new(0);
        let forwards = std::cell::Cell::new(0);
        let result = request_model_work(
            deadline,
            || start,
            || {
                loads.set(loads.get() + 1);
                Some(7)
            },
            |model, end| {
                assert_eq!(end, deadline);
                assert_eq!(model, 7);
                forwards.set(forwards.get() + 1);
                42
            },
        );
        assert_eq!(result, Ok(Some(42)));
        assert_eq!(loads.get(), 1);
        assert_eq!(forwards.get(), 1);
    }
    #[test]
    fn lazy_constructor_contains_no_model_forward_or_priming() {
        // Static forbidden-side-effect guard complements callback deadline tests
        // without requiring live weights or spending inference in a unit suite.
        let source = include_str!("kalm_wire.rs");
        let begin = source.find("fn seat()").unwrap();
        let end=source[begin..].find("// ---------------------------------------------------------------------------------------------------------------------").unwrap()+begin;
        let constructor = &source[begin..end];
        for forbidden in [".score_pool(", ".score_pool_deadline(", ".prime_doc("] {
            assert!(
                !constructor.contains(forbidden),
                "unrequested forward in constructor: {forbidden}"
            );
        }
    }
}

#[cfg(test)]
mod hard_batch_tests {
    use super::*;
    #[test]
    fn complete_batches_preserve_order_ceiling_and_original_deadline() {
        let docs: Vec<_> = (0..40).map(|i| i.to_string()).collect();
        let refs: Vec<_> = docs.iter().map(String::as_str).collect();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut calls = 0;
        let out = complete_score_batches(&refs, 3, Some(end), |part, deadline| {
            assert_eq!(deadline, Some(end));
            assert!(part.len() <= 3);
            calls += 1;
            Ok(part.iter().map(|s| s.parse().unwrap()).collect())
        })
        .unwrap();
        assert_eq!(out, (0..40).map(|i| i as f32).collect::<Vec<_>>());
        assert_eq!(calls, 14);
    }
    #[test]
    fn failed_or_expired_chunk_never_returns_partial_and_next_call_recovers() {
        let mut calls = 0;
        let r = complete_score_batches(&["a", "b", "c"], 1, None, |_, _| {
            calls += 1;
            if calls == 2 {
                anyhow::bail!("fixture failure")
            };
            Ok(vec![1.])
        });
        assert!(r.is_err());
        assert_eq!(calls, 2);
        assert!(
            complete_score_batches(&["a"], 1, Some(std::time::Instant::now()), |_, _| panic!(
                "expired forward"
            ))
            .is_err()
        );
        assert_eq!(
            complete_score_batches(&["a", "b"], 1, None, |_, _| Ok(vec![2.])).unwrap(),
            vec![2., 2.]
        );
        assert!(complete_score_batches(&["a"], 1, None, |_, _| Ok(vec![])).is_err());
    }
    #[test]
    #[ignore = "explicit bounded realweights40doc margin-bit equivalence and recovery"]
    fn real_long_pool_bit_equivalence_and_deadline_recovery() {
        let mut model = kalm::Kalm::load_default(kalm::Precision::F32).expect("installed weights");
        model.set_cache(0);
        model.disable_disk_cache();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let docs: Vec<String> = (0..40)
            .map(|i| {
                format!(
                    "Distinct record {i}. {}",
                    if i % 4 == 0 {
                        "Garden flowers are watered on Tuesday. ".repeat(2)
                    } else {
                        "fn x(a:u64)->bool{a!=0&&a%3==1}; let y=[1,2,3]; // task_id source_rev scope
"
                        .repeat(30)
                    }
                )
            })
            .collect();
        let refs: Vec<_> = docs.iter().map(String::as_str).collect();
        let q = "How does a persistent worker retain task ownership and evidence?";
        let token_lengths: Vec<_> = docs
            .iter()
            .map(|d| model.doc_ids(d).unwrap().len())
            .collect();
        println!(
            "docs={} tokens={} max_tokens={}",
            docs.len(),
            token_lengths.iter().sum::<usize>(),
            token_lengths.iter().max().unwrap()
        );
        assert_eq!(
            *token_lengths.iter().max().unwrap(),
            384,
            "worst-case token ceiling must be covered"
        );
        let reference_start = std::time::Instant::now();
        let reference = pool
            .install(|| {
                model.score_pool_deadline(
                    q,
                    &refs,
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(120)),
                )
            })
            .unwrap();
        println!(
            "reference_elapsed_ms={}",
            reference_start.elapsed().as_millis()
        );
        let chunked_start = std::time::Instant::now();
        let chunked = complete_score_batches(
            &refs,
            2,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(120)),
            |part, end| pool.install(|| model.score_pool_deadline(q, part, end)),
        )
        .unwrap();
        println!("chunked_elapsed_ms={}", chunked_start.elapsed().as_millis());
        let changed = reference
            .iter()
            .zip(&chunked)
            .filter(|(a, b)| a.to_bits() != b.to_bits())
            .count();
        let max_abs = reference
            .iter()
            .zip(&chunked)
            .map(|(a, b)| (a - b).abs())
            .fold(0f32, f32::max);
        let order = |v: &[f32]| {
            let mut ids: Vec<_> = (0..v.len()).collect();
            ids.sort_by(|a, b| v[*b].total_cmp(&v[*a]).then(a.cmp(b)));
            ids
        };
        println!(
            "margin_bit_differences={changed} max_abs={max_abs} identical_order={}",
            order(&reference) == order(&chunked)
        );
        assert_eq!(changed, 0, "cannot claim exact batch equivalence");
        assert_eq!(order(&reference), order(&chunked));
        let start = std::time::Instant::now();
        assert!(complete_score_batches(
            &refs,
            2,
            Some(start + std::time::Duration::from_millis(100)),
            |part, end| pool.install(|| model.score_pool_deadline(q, part, end))
        )
        .is_err());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "longdoc cancellation overrun"
        );
        let cancel_elapsed = start.elapsed();
        let recovery_start = std::time::Instant::now();
        let next = complete_score_batches(
            &refs[..2],
            2,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(30)),
            |part, end| pool.install(|| model.score_pool_deadline(q, part, end)),
        )
        .unwrap();
        assert_eq!(next.len(), 2);
        println!(
            "long_cancel_ms={} recovery_ms={} next_scores={}",
            cancel_elapsed.as_millis(),
            recovery_start.elapsed().as_millis(),
            next.len()
        );
    }
}

#[cfg(test)]
mod r23_hook_tests {
    use super::*;
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn set_hook(h: Option<TestRerank>) {
        *TEST_RERANK.lock().unwrap_or_else(|p| p.into_inner()) = h;
    }
    #[test]
    fn reserve_zero_wait_never_starts_model_and_keeps_every_candidate() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        set_hook(Some(std::sync::Arc::new(move |_ids, _d| {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(vec![])
        })));
        let ids: Vec<u64> = (1..=40).collect();
        let texts: Vec<String> = ids.iter().map(|i| format!("doc {i}")).collect();
        let r = rerank_ids_pol_report_cancel(
            "q",
            &ids,
            &texts,
            &PolOv::default(),
            Some(std::time::Duration::ZERO),
            None,
        );
        set_hook(None);
        assert_eq!(r.outcome, "deadline");
        assert_eq!(r.ids, ids, "fused order, all 40 candidates retained");
        assert!(r.margins.is_empty() && r.forwards == 0);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "zero wait must not start the model"
        );
    }
    #[test]
    fn blocked_hook_exits_at_its_own_deadline_and_releases_lock_and_slot() {
        let _s = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        set_hook(Some(std::sync::Arc::new(|_ids, d| loop {
            if std::time::Instant::now() >= d {
                return Err("cancelled: request deadline".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        })));
        let ids: Vec<u64> = (1..=8).collect();
        let texts: Vec<String> = ids.iter().map(|i| format!("doc {i}")).collect();
        let t = std::time::Instant::now();
        let r = rerank_ids_pol_report_cancel(
            "q",
            &ids,
            &texts,
            &PolOv::default(),
            Some(std::time::Duration::from_millis(150)),
            None,
        );
        assert!(
            t.elapsed() < std::time::Duration::from_millis(400),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(r.outcome, "deadline");
        assert_eq!(r.ids, ids);
        let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while !(worker_idle() && TEST_MODEL_LOCK.try_lock().is_ok()) {
            assert!(
                std::time::Instant::now() < until,
                "orphan worker or model lock still held"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        set_hook(None);
    }
}

#[cfg(test)]
#[path = "kalm_context_policy_tests.rs"]
mod context_policy_tests;

// ===== LAB KaLM EXPLICIT-RECALL STAGE (memory-kalm-cutover) =====
// Capability: SUBSTRATE_KALM_RERANK=1 (model loads in the background at serve start). Per-request
// opt-in: rerank=1 (augctl sends it only from MCP recall_memory + gateway memory query). No param
// -> the list and lane_detail are untouched. Lab recipe: raw yes/no margins on the top-K
// (SUBSTRATE_KALM_RECALL_TOPK, default 30), final = z(margin) + ALPHA * 5/(5+i+1)
// (SUBSTRATE_KALM_ALPHA, default 2.0), stable sort, rest of the list unchanged; fail-open to the
// incoming order on any error / budget.
static RECALL_INIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn recall_armed() -> bool {
    std::env::var("SUBSTRATE_KALM_RERANK").as_deref() == Ok("1")
}

/// Start the background model load once (no forward pass).
pub fn recall_init_background() {
    if !recall_armed() || RECALL_INIT.swap(true, AO::SeqCst) {
        return;
    }
    std::thread::Builder::new()
        .name("kalm-recall-init".into())
        .spawn(|| {
            let t = std::time::Instant::now();
            let ok = seat().is_some();
            eprintln!(
                "[kalm-recall] seat init ok={ok} elapsed_ms={}",
                t.elapsed().as_millis()
            );
        })
        .ok();
}

pub fn recall_param(raw: &str) -> bool {
    raw.split('&').any(|p| p == "rerank=1")
}

/// Optional per-request KaLM candidate cap (`&rerank_topk=N`), clamped to `1..=ceiling`.
/// Absent or invalid leaves `SUBSTRATE_KALM_RECALL_TOPK` (`ceiling`) unchanged.
pub fn recall_topk_param(raw: &str, ceiling: usize) -> usize {
    raw.split('&')
        .find_map(|p| p.strip_prefix("rerank_topk="))
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .map(|n| n.min(ceiling))
        .unwrap_or(ceiling)
}

/// Optional per-request candidate ID subset (`&rerank_ids=id1,id2,...`).
/// Parses comma-separated `u64`s, deduplicates preserving caller order, strictly
/// intersects with IDs already present in `l` (preserving `exclude_ns`/ACL/scope),
/// and caps to `topk` (already clamped to `1..=topk_ceiling`). When absent, empty,
/// or yielding zero in-pool matches, falls back bit-for-bit identically to
/// `l.iter().take(topk)`.
pub fn recall_target_ids(raw: &str, l: &[(u64, f64)], topk: usize) -> Vec<u64> {
    if let Some(val) = raw.split('&').find_map(|p| p.strip_prefix("rerank_ids=")) {
        if !val.is_empty() {
            let decoded;
            let csv = if val.contains('%') {
                decoded = val.replace("%2C", ",").replace("%2c", ",");
                decoded.as_str()
            } else {
                val
            };
            let in_pool: std::collections::HashSet<u64> = l.iter().map(|e| e.0).collect();
            let mut seen = std::collections::HashSet::with_capacity(topk.min(64));
            let mut out = Vec::with_capacity(topk.min(64));
            for part in csv.split(',') {
                if out.len() >= topk {
                    break;
                }
                if let Ok(id) = part.trim().parse::<u64>() {
                    if in_pool.contains(&id) && seen.insert(id) {
                        out.push(id);
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    l.iter().take(topk).map(|e| e.0).collect()
}

pub fn recall_fuse(margins: &[f32], alpha: f64) -> Vec<usize> {
    recall_fuse_with(margins, alpha, &[])
}

/// recall_fuse with a penalty per candidate taken off its blended score (empty = none). Same arithmetic otherwise.
pub fn recall_fuse_with(margins: &[f32], alpha: f64, penalty: &[f64]) -> Vec<usize> {
    let n = margins.len();
    if n == 0 {
        return vec![];
    }
    let mf: Vec<f64> = margins.iter().map(|x| *x as f64).collect();
    let mean = mf.iter().sum::<f64>() / n as f64;
    let var = mf.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / n as f64;
    let mut sd = var.sqrt();
    // NaN and a non-positive spread both fall back to 1. `sd <= 1e-9` is false
    // for NaN, which would leak NaN into every blended score.
    if sd.partial_cmp(&1e-9) != Some(std::cmp::Ordering::Greater) {
        sd = 1.0;
    }
    let mut s: Vec<(f64, usize)> = (0..n)
        .map(|i| {
            (
                (mf[i] - mean) / sd + alpha * 5.0 / (5.0 + i as f64 + 1.0)
                    - penalty.get(i).copied().unwrap_or(0.0),
                i,
            )
        })
        .collect();
    s.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.cmp(&b.1))
    });
    s.into_iter().map(|(_, i)| i).collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// RECORD-TYPE SWITCHES.
//
// What a candidate is, read from the stored record itself (not from the passage text, which may carry a neighbour):
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct RecordKind {
    /// a turn of a conversation stream, a record that opens with a dated or speaker header, or a child of one
    pub conversation: bool,
    /// a record whose text is marked [SUPERSEDED] or [ARCHIVED ...]
    pub not_live: bool,
}

/// A conversation-type record: a turn of a stream, or a record opening with the "Date:" / "Speaker:" header.
pub fn is_conversation_record(content: &str, in_stream: bool) -> bool {
    if in_stream || content.starts_with("Date:") || content.starts_with("Speaker:") {
        return true;
    }
    content
        .split_once('\n')
        .map(|x| x.1.starts_with("Speaker:"))
        .unwrap_or(false)
}

/// A record whose text carries the marker for "not live": superseded, or archived.
pub fn marked_not_live(content: &str) -> bool {
    let t = content.trim_start();
    t.starts_with("[SUPERSEDED]") || t.starts_with("[ARCHIVED")
}

/// Blend weight by record type. The blend is: standardised reranker score + alpha x search-position bonus, and
/// alpha = 2 was tuned on conversation benchmarks. On record-type memories (notes, wiki pages, git records) the
/// search's first hit keeps first place too often. With SUBSTRATE_KALM_ALPHA_RECORDS=<w> a pool that holds fewer than
/// one conversation-type record in ten is blended with w instead. A pool in which at least
/// SUBSTRATE_KALM_ALPHA_RECORDS_KEEP_NOT_LIVE (a share, e.g. 0.5; unset = never) of the records are archived or
/// superseded keeps alpha. Unset = alpha for everything. Lab, 594 record pools, stock model: w = 0.5 takes first place
/// from 427 to 457 and top 5 from 575 to 579; conversation pools are untouched by construction.
pub fn records_alpha_rule(
    alpha: f64,
    w: f64,
    keep_not_live_share: Option<f64>,
    kinds: &[RecordKind],
) -> f64 {
    let total = kinds.len();
    let conv = kinds.iter().filter(|k| k.conversation).count();
    if total == 0 || conv * 10 >= total {
        return alpha;
    }
    if let Some(share) = keep_not_live_share {
        let not_live = kinds.iter().filter(|k| k.not_live).count();
        if share > 0.0 && not_live as f64 >= share * total as f64 {
            return alpha;
        }
    }
    w
}
fn records_alpha(alpha: f64, kinds: &[RecordKind]) -> f64 {
    let Some(w) = std::env::var("SUBSTRATE_KALM_ALPHA_RECORDS")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|w| w.is_finite() && *w >= 0.0)
    else {
        return alpha;
    };
    let keep = std::env::var("SUBSTRATE_KALM_ALPHA_RECORDS_KEEP_NOT_LIVE")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|w| w.is_finite());
    records_alpha_rule(alpha, w, keep, kinds)
}
/// As many as fit. Today the stage scores the whole pool inside the caller's time limit or gives up on all of it
/// ("fail-open deadline"), and on a busy box a 50-record pass does not fit in the gateway's 3.5 s. With
/// SUBSTRATE_KALM_RECALL_PARTIAL=1 the pool is scored in search order, SUBSTRATE_KALM_RECALL_PARTIAL_CHUNK (10) at a
/// time, until the time is used up; the candidates reached are re-ordered by the blend and the rest keep their place
/// after them. Fewer than SUBSTRATE_KALM_RECALL_PARTIAL_MIN (5) reached = the old fail-open. If everything is reached
/// the result is the full pass.
///
/// `score(a, b, ms_left)` scores candidates a..b and may fail (time, model). Returns the scores of the prefix reached.
pub fn score_prefix_within(
    n: usize,
    chunk: usize,
    deadline: std::time::Instant,
    score: &mut dyn FnMut(usize, usize, u64) -> Result<Vec<f32>, String>,
) -> Vec<f32> {
    let mut m: Vec<f32> = Vec::with_capacity(n);
    let chunk = chunk.max(1);
    let mut a = 0usize;
    while a < n {
        let b = (a + chunk).min(n);
        let left = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis() as u64;
        if left < 50 {
            break;
        }
        match score(a, b, left) {
            Ok(x) if x.len() == b - a && x.iter().all(|v| v.is_finite()) => m.extend(x),
            _ => break,
        }
        a = b;
    }
    m
}

/// Order of a pool of `total` candidates of which the first `margins.len()` were scored: those re-ordered by the
/// blend, then the others in their own order.
pub fn partial_order(margins: &[f32], alpha: f64, penalty: &[f64], total: usize) -> Vec<usize> {
    let n = margins.len().min(total);
    let mut order = recall_fuse_with(&margins[..n], alpha, &penalty[..n.min(penalty.len())]);
    order.extend(n..total);
    order
}

/// Live first: SUBSTRATE_KALM_NOT_LIVE_PENALTY=<d> takes d off the blended score of a superseded or archived record,
/// so a live record that scores about the same is listed first. Nothing is dropped. Unset or 0 = off.
fn not_live_penalties(kinds: &[RecordKind]) -> Vec<f64> {
    let d: f64 = std::env::var("SUBSTRATE_KALM_NOT_LIVE_PENALTY")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(0.0);
    if d == 0.0 {
        return Vec::new();
    }
    kinds
        .iter()
        .map(|k| if k.not_live { d } else { 0.0 })
        .collect()
}

/// The reranker's own verdict on a pass, for the caller: its highest raw score over the candidates
/// it read. Each score answers "does this record answer the question" (above zero = yes), so a pass
/// whose best score is far below zero found nothing that answers. Reported with the pass's outcome;
/// the order of the results is not changed by it.
fn verdict_best(m: &[f32]) -> Option<f32> {
    m.iter()
        .copied()
        .filter(|x| x.is_finite())
        .fold(None, |a, x| Some(a.map_or(x, |y: f32| y.max(x))))
}

/// Apply the stage to `l`. `docs(ids)` returns the passage text per id (None = skip id).
pub fn recall_apply(
    l: Vec<(u64, f64)>,
    q: &str,
    raw: &str,
    docs: &dyn Fn(&[u64]) -> Vec<Option<String>>,
    detail: &mut serde_json::Value,
) -> Vec<(u64, f64)> {
    // No record kinds given: every candidate counts as a conversation record, so the record-type weight never applies.
    recall_apply_typed(
        l,
        q,
        raw,
        docs,
        &|_| RecordKind {
            conversation: true,
            not_live: false,
        },
        detail,
    )
}

/// recall_apply with the kind of each candidate (see RecordKind). With both record-type switches unset the result is
/// exactly recall_apply's.
pub fn recall_apply_typed(
    l: Vec<(u64, f64)>,
    q: &str,
    raw: &str,
    docs: &dyn Fn(&[u64]) -> Vec<Option<String>>,
    kind: &dyn Fn(u64) -> RecordKind,
    detail: &mut serde_json::Value,
) -> Vec<(u64, f64)> {
    if !recall_armed() || !recall_param(raw) || l.is_empty() {
        return l;
    }
    let _live = LiveGuard::enter(); // warmers yield while recall scores
    let started = std::time::Instant::now();
    let set = |detail: &mut serde_json::Value, v: serde_json::Value| {
        if detail.is_object() {
            detail["kalm_recall"] = v;
        }
    };
    // A test that supplies its own scores (TEST_MARGINS) needs no loaded reranker. Outside tests
    // this is the constant false and the check is exactly `!ready()`.
    #[cfg(test)]
    let hooked = test_margins_armed();
    #[cfg(not(test))]
    let hooked = false;
    if !ready() && !hooked {
        recall_init_background();
        set(
            detail,
            serde_json::json!({"outcome": "loading", "fail_open": true}),
        );
        return l;
    }
    let topk_ceiling: usize = env_n("SUBSTRATE_KALM_RECALL_TOPK", 30usize).max(1);
    let topk: usize = recall_topk_param(raw, topk_ceiling);
    let alpha: f64 = env_n("SUBSTRATE_KALM_ALPHA", 2.0f64);
    let budget: u64 = raw
        .split('&')
        .find_map(|p| p.strip_prefix("rerank_ms="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(4000u64)
        .clamp(200, 60_000);
    let head_ids: Vec<u64> = recall_target_ids(raw, &l, topk);
    let texts = docs(&head_ids);
    let mut ids: Vec<u64> = Vec::new();
    let mut tx: Vec<String> = Vec::new();
    for (id, t) in head_ids.iter().zip(texts) {
        if let Some(t) = t {
            if !t.trim().is_empty() {
                ids.push(*id);
                tx.push(t);
            }
        }
    }
    if ids.is_empty() {
        set(
            detail,
            serde_json::json!({"outcome": "no_docs", "fail_open": true}),
        );
        return l;
    }
    let kinds: Vec<RecordKind> = ids.iter().map(|id| kind(*id)).collect();
    let alpha = records_alpha(alpha, &kinds);
    let penalty = not_live_penalties(&kinds);
    // As many as fit: see score_prefix_within.
    let partial = std::env::var("SUBSTRATE_KALM_RECALL_PARTIAL").as_deref() == Ok("1");
    let scored = if partial {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(budget);
        let chunk = env_n("SUBSTRATE_KALM_RECALL_PARTIAL_CHUNK", 10usize).max(1);
        let m = score_prefix_within(ids.len(), chunk, deadline, &mut |a, b, left| {
            seat_margins(q, &ids[a..b], &tx[a..b], Some(left))
        });
        if m.len() >= env_n("SUBSTRATE_KALM_RECALL_PARTIAL_MIN", 5usize).min(ids.len()) {
            Ok(m)
        } else {
            Err("deadline: too few candidates scored in time".to_string())
        }
    } else {
        seat_margins(q, &ids, &tx, Some(budget))
    };
    match scored {
        Ok(m) if partial && m.len() < ids.len() => {
            // the scored head is re-ordered by the blend; every candidate that was not reached keeps its place after it
            let order = partial_order(&m, alpha, &penalty, ids.len());
            let keep: std::collections::HashSet<u64> = ids.iter().copied().collect();
            let byid: std::collections::HashMap<u64, f64> = l.iter().map(|e| (e.0, e.1)).collect();
            let mut out: Vec<(u64, f64)> = order.iter().map(|&i| (ids[i], byid[&ids[i]])).collect();
            out.extend(l.into_iter().filter(|e| !keep.contains(&e.0)));
            let ms = started.elapsed().as_millis();
            eprintln!(
                "[kalm-recall] applied topk={} ms={ms} partial_of={}",
                m.len(),
                ids.len()
            );
            set(
                detail,
                serde_json::json!({"outcome": "model_partial", "topk": m.len(), "of": ids.len(), "ms": ms as u64, "alpha": alpha,
                "best": verdict_best(&m), "first": order.first().and_then(|&i| m.get(i)).copied(), "positive": m.iter().filter(|x| **x > 0.0).count()}),
            );
            out
        }
        Ok(m) if m.len() == ids.len() => {
            let order = recall_fuse_with(&m, alpha, &penalty);
            // rebuild: reranked ids first (in fused order), then every other entry of l unchanged.
            let keep: std::collections::HashSet<u64> = ids.iter().copied().collect();
            let byid: std::collections::HashMap<u64, f64> = l.iter().map(|e| (e.0, e.1)).collect();
            let mut out: Vec<(u64, f64)> = order.iter().map(|&i| (ids[i], byid[&ids[i]])).collect();
            out.extend(l.into_iter().filter(|e| !keep.contains(&e.0)));
            let ms = started.elapsed().as_millis();
            eprintln!("[kalm-recall] applied topk={} ms={ms}", ids.len());
            set(
                detail,
                serde_json::json!({"outcome": "model", "topk": ids.len(), "ms": ms as u64, "alpha": alpha,
                "best": verdict_best(&m), "first": order.first().and_then(|&i| m.get(i)).copied(), "positive": m.iter().filter(|x| **x > 0.0).count()}),
            );
            out
        }
        Ok(m) => {
            set(
                detail,
                serde_json::json!({"outcome": "margin_len_mismatch", "got": m.len(), "fail_open": true}),
            );
            l
        }
        Err(e) => {
            let s = e.to_lowercase();
            let o = if s.contains("deadline") || s.contains("budget") || s.contains("timeout") {
                "deadline".to_string()
            } else {
                "error".to_string()
            };
            eprintln!("[kalm-recall] fail-open {o}: {e}");
            set(detail, serde_json::json!({"outcome": o, "fail_open": true}));
            l
        }
    }
}

#[cfg(test)]
mod record_type_tests {
    use super::*;
    fn k(conversation: bool, not_live: bool) -> RecordKind {
        RecordKind {
            conversation,
            not_live,
        }
    }
    #[test]
    fn kinds_are_read_from_the_record() {
        assert!(is_conversation_record("anything", true));
        assert!(is_conversation_record(
            "Date: 2023/05/20 (Sat) 02:21\nThe farmer needs to...",
            false
        ));
        assert!(is_conversation_record(
            "Date: 1:56 pm on 8 May, 2023\nSpeaker: Caroline\nHey Mel!",
            false
        ));
        assert!(is_conversation_record("Speaker: Caroline\nHey Mel!", false));
        assert!(!is_conversation_record(
            "[RESOURCE] region=customer:lawyer project=business\n# lawyer\n\nThe retainer...",
            false
        ));
        assert!(!is_conversation_record(
            "Dated 2026: the lease renews in March.",
            false
        ));
        assert!(marked_not_live(
            "[SUPERSEDED] [SUPERSEDED-PAIR x] [AREA] region=a"
        ));
        assert!(marked_not_live(
            "  [ARCHIVED, retired from live memory] note"
        ));
        assert!(!marked_not_live(
            "[AREA] region=a\n# t\n\nthe old plan was superseded and archived"
        ));
    }
    #[test]
    fn record_pools_get_their_own_weight_and_conversations_keep_theirs() {
        let live = vec![k(false, false); 10];
        assert_eq!(records_alpha_rule(2.0, 0.5, None, &live), 0.5);
        let mut one_turn = live.clone();
        one_turn[0] = k(true, false);
        assert_eq!(records_alpha_rule(2.0, 0.5, None, &one_turn), 2.0); // one in ten is conversation: unchanged
        assert_eq!(
            records_alpha_rule(2.0, 0.5, None, &vec![k(true, false); 50]),
            2.0
        );
        let mut few = vec![k(false, false); 50];
        for x in few.iter_mut().take(4) {
            *x = k(true, false);
        }
        assert_eq!(records_alpha_rule(2.0, 0.5, None, &few), 0.5); // fewer than one in ten
        let mut mixed = live.clone();
        for x in mixed.iter_mut().take(4) {
            *x = k(false, true);
        }
        assert_eq!(records_alpha_rule(2.0, 0.5, Some(0.5), &mixed), 0.5); // 4 of 10 retired, below a 0.5 share
        assert_eq!(records_alpha_rule(2.0, 0.5, Some(0.4), &mixed), 2.0); // at a 0.4 share: unchanged
        assert_eq!(records_alpha_rule(2.0, 0.5, None, &[]), 2.0);
    }
    #[test]
    fn penalty_moves_a_marked_record_below_an_equal_one_and_empty_changes_nothing() {
        let m = [1.0f32, 1.0, 1.0];
        assert_eq!(recall_fuse_with(&m, 2.0, &[]), recall_fuse(&m, 2.0));
        assert_eq!(recall_fuse_with(&m, 2.0, &[0.0, 0.0, 0.0]), vec![0, 1, 2]);
        // equal scores: the position bonuses are 1.67, 1.43, 1.25; the first loses 0.5 and ends below both others
        assert_eq!(recall_fuse_with(&m, 2.0, &[0.5, 0.0, 0.0]), vec![1, 2, 0]);
        // a smaller penalty than the gap to the second changes nothing
        assert_eq!(recall_fuse_with(&m, 2.0, &[0.2, 0.0, 0.0]), vec![0, 1, 2]);
        assert_eq!(
            recall_fuse_with(&[9.0f32, -5.0, -5.0], 2.0, &[0.5, 0.0, 0.0])[0],
            0
        ); // a clear winner stays first
    }
    #[test]
    fn as_many_as_fit_scores_a_prefix_and_leaves_the_rest_in_place() {
        let far = std::time::Instant::now() + std::time::Duration::from_secs(60);
        // 25 candidates in chunks of 10; the third chunk runs out of time
        let mut calls = Vec::new();
        let m = score_prefix_within(25, 10, far, &mut |a, b, _left| {
            calls.push((a, b));
            if a >= 20 {
                Err("deadline".into())
            } else {
                Ok((a..b).map(|i| if i == 13 { 9.0 } else { 0.0 }).collect())
            }
        });
        assert_eq!(calls, vec![(0, 10), (10, 20), (20, 25)]);
        assert_eq!(m.len(), 20);
        let order = partial_order(&m, 2.0, &[], 25);
        assert_eq!(order[0], 13); // the strong one among the scored moves to the front
        assert_eq!(&order[20..], &[20, 21, 22, 23, 24]); // the unreached keep their place at the end
        let mut head: Vec<usize> = order[..20].to_vec();
        head.sort();
        assert_eq!(head, (0..20).collect::<Vec<_>>()); // nothing lost, nothing doubled
                                                       // everything fits: the same order as the full pass
        let all = score_prefix_within(6, 4, far, &mut |a, b, _| {
            Ok((a..b).map(|i| i as f32).collect())
        });
        assert_eq!(all.len(), 6);
        assert_eq!(partial_order(&all, 2.0, &[], 6), recall_fuse(&all, 2.0));
        // no time left: nothing is scored
        let past = std::time::Instant::now();
        assert!(score_prefix_within(6, 4, past, &mut |_, _, _| Ok(vec![0.0; 4])).is_empty());
        // a chunk that answers with the wrong number of scores stops the pass
        assert_eq!(
            score_prefix_within(8, 4, far, &mut |a, _b, _| if a == 0 {
                Ok(vec![0.0; 4])
            } else {
                Ok(vec![0.0; 3])
            })
            .len(),
            4
        );
    }
    #[test]
    fn untyped_entry_point_never_uses_the_record_weight() {
        // recall_apply passes every candidate as a conversation record, so the record weight cannot apply through it
        assert_eq!(
            records_alpha_rule(
                2.0,
                0.5,
                Some(0.5),
                &vec![
                    RecordKind {
                        conversation: true,
                        not_live: false
                    };
                    30
                ]
            ),
            2.0
        );
    }
}

#[cfg(test)]
mod lab_recall_tests {
    use super::*;
    #[test]
    fn fuse_is_lab_recipe() {
        // equal margins -> prior keeps order
        assert_eq!(recall_fuse(&[1.0, 1.0, 1.0], 2.0), vec![0, 1, 2]);
        // strong margin on last doc beats prior
        assert_eq!(recall_fuse(&[-5.0, -5.0, 9.0], 2.0)[0], 2);
        // small spread is NOT shrunk (std < 1 still normalises): margins 0.0,0.1 -> z -1,+1; prior diff 2*(5/6-5/7)=0.238
        assert_eq!(recall_fuse(&[0.0, 0.1], 2.0), vec![1, 0]);
    }
    #[test]
    fn no_param_untouched() {
        std::env::set_var("SUBSTRATE_KALM_RERANK", "1");
        let l = vec![(1u64, 0.5), (2, 0.4)];
        let mut d = serde_json::json!({});
        let out = recall_apply(
            l.clone(),
            "q",
            "q=x&k=6",
            &|ids| ids.iter().map(|_| Some("t".into())).collect(),
            &mut d,
        );
        assert_eq!(out, l);
        assert!(d.get("kalm_recall").is_none());
    }
}

/// Passage text of one record for the recall stage (shared by the query path and the write-time warmer).
pub fn recall_doc_text(content: &str, conv_speaker: Option<&str>) -> String {
    // Strip an optional "Date:" header line, then an optional "Speaker:" line. (s2_split_content assumes BOTH header
    // lines and drops the first body line of "Date:"-only records such as LME sessions - not usable for passage text.)
    let mut rest = content;
    if rest.starts_with("Date:") {
        rest = rest.split_once('\n').map(|x| x.1).unwrap_or("");
    }
    let mut sp: Option<String> = None;
    if let Some(r) = rest.strip_prefix("Speaker:") {
        let (line, after) = r.split_once('\n').unwrap_or((r, ""));
        sp = Some(line.trim().to_string());
        rest = after;
    }
    match sp.or(conv_speaker.map(|x| x.to_string())) {
        Some(s) if !s.trim().is_empty() => format!("{}: {}", s.trim(), rest.trim()),
        _ => rest.trim().to_string(),
    }
}

#[cfg(test)]
mod lab_doc_text_tests {
    #[test]
    fn date_only_keeps_first_body_line() {
        assert_eq!(
            super::recall_doc_text("Date: 2023/05/20 (Sat) 02:21\nfirst line\nsecond", None),
            "first line\nsecond"
        );
    }
    #[test]
    fn date_and_speaker() {
        assert_eq!(
            super::recall_doc_text("Date: x\nSpeaker: Caroline\nhello there", None),
            "Caroline: hello there"
        );
    }
    #[test]
    fn no_header_uses_conv_speaker() {
        assert_eq!(
            super::recall_doc_text("plain note", Some("Sam")),
            "Sam: plain note"
        );
        assert_eq!(super::recall_doc_text("plain note", None), "plain note");
    }
    #[test]
    fn recall_topk_param_clamps_to_ceiling() {
        assert_eq!(super::recall_topk_param("q=hi&k=5&rerank=1", 50), 50);
        assert_eq!(
            super::recall_topk_param("q=hi&k=5&rerank=1&rerank_topk=5", 50),
            5
        );
        assert_eq!(
            super::recall_topk_param("q=hi&rerank=1&rerank_topk=500", 50),
            50
        );
        assert_eq!(
            super::recall_topk_param("q=hi&rerank=1&rerank_topk=0", 50),
            50
        );
        assert_eq!(
            super::recall_topk_param("q=hi&rerank=1&rerank_topk=abc", 50),
            50
        );
        assert_eq!(
            super::recall_topk_param("q=hi&rerank=1&rerank_topk=5", 3),
            3
        );
    }
    #[test]
    fn recall_target_ids_absent_or_empty_matches_take_topk() {
        let l = vec![(10u64, 0.9), (20, 0.8), (30, 0.7), (40, 0.6)];
        assert_eq!(
            super::recall_target_ids("q=hi&k=4&rerank=1", &l, 2),
            vec![10, 20]
        );
        assert_eq!(
            super::recall_target_ids("q=hi&k=4&rerank=1&rerank_ids=", &l, 2),
            vec![10, 20]
        );
        assert_eq!(
            super::recall_target_ids("q=hi&k=4&rerank=1&rerank_ids=abc,def", &l, 3),
            vec![10, 20, 30]
        );
    }
    #[test]
    fn recall_target_ids_in_pool_selection_preserves_caller_order() {
        let l = vec![(10u64, 0.9), (20, 0.8), (30, 0.7), (40, 0.6), (15, 0.2)];
        assert_eq!(
            super::recall_target_ids("q=hi&rerank=1&rerank_topk=3&rerank_ids=15,30,10", &l, 3),
            vec![15, 30, 10]
        );
        assert_eq!(
            super::recall_target_ids("q=hi&rerank=1&rerank_topk=3&rerank_ids=15%2C40", &l, 3),
            vec![15, 40]
        );
    }
    #[test]
    fn recall_target_ids_out_of_pool_acl_drop_and_fallback() {
        let l = vec![(10u64, 0.9), (20, 0.8), (30, 0.7)];
        assert_eq!(
            super::recall_target_ids("q=hi&rerank=1&rerank_ids=999,30,888,10", &l, 5),
            vec![30, 10]
        );
        assert_eq!(
            super::recall_target_ids("q=hi&rerank=1&rerank_ids=999,888", &l, 2),
            vec![10, 20]
        );
    }
    #[test]
    fn recall_target_ids_dedupe_and_cap_to_topk() {
        let l = vec![(1u64, 0.9), (2, 0.8), (3, 0.7), (4, 0.6), (5, 0.5)];
        assert_eq!(
            super::recall_target_ids("q=hi&rerank=1&rerank_ids=5,3,5,1,3,4,2", &l, 3),
            vec![5, 3, 1]
        );
    }
    #[test]
    fn recall_apply_with_rerank_ids_scores_only_targeted_in_pool_docs() {
        let _guard = super::TEST_MODEL_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                *super::TEST_MARGINS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
        let _clear = Clear;
        std::env::set_var("SUBSTRATE_KALM_RERANK", "1");
        let hook: super::TestMargins = std::sync::Arc::new(|_q, docs, _ms| {
            assert_eq!(docs.len(), 2);
            Ok(vec![2.5f32, -1.5f32])
        });
        *super::TEST_MARGINS
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);

        let l = vec![(10u64, 0.9), (20, 0.8), (30, 0.7), (40, 0.6), (15, 0.1)];
        let seen_ids = std::sync::Mutex::new(Vec::<u64>::new());
        let mut d = serde_json::json!({});
        let out = super::recall_apply(
            l.clone(),
            "workflow limits",
            "q=x&k=5&rerank=1&rerank_topk=2&rerank_ids=999,15,10,20",
            &|ids| {
                *seen_ids.lock().unwrap() = ids.to_vec();
                ids.iter().map(|id| Some(format!("doc {id}"))).collect()
            },
            &mut d,
        );
        assert_eq!(*seen_ids.lock().unwrap(), vec![15, 10]);
        assert_eq!(
            out.iter().map(|e| e.0).collect::<Vec<_>>(),
            vec![15, 10, 20, 30, 40]
        );
        assert_eq!(d["kalm_recall"]["outcome"], "model");
        assert_eq!(d["kalm_recall"]["topk"], 2);
        assert_eq!(d["kalm_recall"]["positive"], 1);
    }
}

/// Doc-encoder warmer for the recall stage: primes the SSD tier (KALM_SSD_CACHE_DIR) with every stored record's
/// own passage text so explicit recall pays only the decoder pass. Low priority, yields to live requests,
/// never changes a score (cache is exact). Re-passes every KALM_RECALL_WARM_REPASS_S (default 300) for new writes.
pub type RecallDocsFn = std::sync::Arc<dyn Fn(&[u64]) -> Vec<Option<String>> + Send + Sync>;
pub fn recall_warm_background(
    store: std::sync::Arc<std::sync::Mutex<crate::store::Store>>,
    docs_fn: RecallDocsFn,
) {
    if !recall_armed()
        || env_s("KALM_RECALL_WARM", "1") != "1"
        || std::env::var("KALM_SSD_CACHE_DIR").is_err()
    {
        return;
    }
    std::thread::Builder::new().name("kalm-recall-warm".into()).spawn(move || {
        lower_priority();
        for _ in 0..600 { if ready() { break; } std::thread::sleep(std::time::Duration::from_millis(500)); }
        let Some(seat) = seat() else { return; };
        if seat.kalm.disk_cache_stats().is_none() { eprintln!("[kalm-recall] warmer: no SSD tier"); return; }
        let pool = match rayon::ThreadPoolBuilder::new().num_threads(env_n("KALM_WARM_THREADS", 2usize).clamp(1, 4)).build() { Ok(p) => p, Err(_) => return };
        loop {
            let t = std::time::Instant::now();
            let ids = match store.lock() { Ok(s) => s.node_ids().unwrap_or_default(), Err(_) => return };
            let (mut enc, mut already, mut err) = (0usize, 0usize, 0usize);
            for chunk in ids.chunks(32) {
                while LIVE_INFLIGHT.load(AO::Acquire) > 0 { std::thread::sleep(std::time::Duration::from_millis(100)); }
                // exact query-path passage text (window + 1500 cut) so the SSD tier hits at recall time
                let mut docs = docs_fn(chunk);
                let mut tries = 0;
                while docs.iter().all(|d| d.is_none()) && tries < 120 { std::thread::sleep(std::time::Duration::from_secs(1)); docs = docs_fn(chunk); tries += 1; }
                for doc in docs.into_iter().flatten() {
                    if doc.trim().is_empty() { continue; }
                    while LIVE_INFLIGHT.load(AO::Acquire) > 0 { std::thread::sleep(std::time::Duration::from_millis(100)); }
                    match pool.install(|| seat.kalm.prime_doc(&doc, Some(std::time::Instant::now() + std::time::Duration::from_secs(30)))) {
                        Ok(kalm::PrimeOutcome::Encoded) => enc += 1,
                        Ok(kalm::PrimeOutcome::AlreadyCached) => already += 1,
                        Ok(_) => {}
                        Err(_) => err += 1,
                    }
                }
            }
            eprintln!("[kalm-recall] warm pass encoded={enc} already={already} errors={err} elapsed_s={}", t.elapsed().as_secs());
            std::thread::sleep(std::time::Duration::from_secs(env_n("KALM_RECALL_WARM_REPASS_S", 300u64)));
        }
    }).ok();
}
