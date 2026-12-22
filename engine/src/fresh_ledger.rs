//! Read-your-write freshness for the served index.
//!
//! It is a CHILD of wire.rs (declared there: `#[path = "fresh_ledger.rs"] mod fresh_ledger;` and
//! `use fresh_ledger::*;`), so `use super::*` reaches wire's private items (Served, catch_up_recent_nodes, refresh_if_stale_mode,
//! wait_refresh_bounded, RefreshWait, hangup, lowmemory_refresh_enabled).
//!
//! What it adds, and nothing else (no ranking, no index.rs change):
//!  1. LEDGER   what the served index can PROVE about new rows: `visible_stamp` = every row INSERTED by a commit whose
//!              change_stamp <= visible_stamp is searchable (snapshot rows + the appended tail). The snapshot stamp (`served`)
//!              keeps its old meaning (an exact image of the store at that stamp); the tail catch-up never advanced it, so a
//!              caller could not tell "saved row is searchable" from "saved row is waiting for a rebuild".
//!  2. FRESHNESS JSON   committed_stamp / served_stamp / visible_stamp / caught_up / index_exact / rebuilding /
//!              catchup_blocked_at (+ min_stamp, min_stamp_met, stale, waited_ms, wait_outcome when a wait was requested).
//!  3. min_stamp WAIT   capped (SUBSTRATE_MIN_STAMP_WAIT_MS, default 1500, <= 30000), hangup-aware, 10 ms slices, each slice
//!              runs the bounded tail catch-up. NEVER fails the request: on cap or hangup the answer is served stale + flagged.
//!  4. PUMP     one thread (SUBSTRATE_FRESH_SUPERVISOR_MS, default 1000, 0 = off; SUBSTRATE_FRESH_PUMP_MS still wins when set)
//!              that adopts foreign commits, runs the tail catch-up, REPLAYS a refresh trigger that was dropped because a
//!              rebuild was in flight (no lost wakeup), and starts a debounced rebuild (SUBSTRATE_FRESH_REBUILD_MIN_S, default
//!              60) only when the tail is BLOCKED by a row the append path refuses (chunk, parent, linked, other era).
//!  5. GET /freshness[?min_stamp=N&wait_ms=M]

use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, RwLock, Weak};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------- ledger

/// One record per served-index lifetime; weak ownership prevents address reuse from inheriting visibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ledger {
    /// The served SNAPSHOT stamp this record describes. A different stamp is a different index: the record is void.
    pub stamp: u64,
    /// Every row inserted by a commit with change_stamp <= visible is searchable. Always >= stamp.
    pub visible: u64,
    /// First committed row id the incremental append refused. Only a rebuild can make it (and everything after it) visible.
    pub blocked_at: Option<u64>,
    /// Tail cursor: highest row id the catch-up has examined for this served index.
    pub cursor: u64,
}

struct LedgerEntry {
    owner: Weak<RwLock<Option<Served>>>,
    index_id: u64,
    ledger: Ledger,
}
fn ledger_map() -> &'static Mutex<HashMap<usize, LedgerEntry>> {
    static M: OnceLock<Mutex<HashMap<usize, LedgerEntry>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}
fn ledger_key(idx: &Arc<RwLock<Option<Served>>>) -> usize {
    Arc::as_ptr(idx) as usize
}
fn blank_ledger(stamp: u64) -> Ledger {
    Ledger {
        stamp,
        visible: stamp,
        blocked_at: None,
        cursor: 0,
    }
}
fn ledger_for_index(idx: &Arc<RwLock<Option<Served>>>, index_id: u64, stamp: u64) -> Ledger {
    let m = ledger_map().lock().unwrap_or_else(|p| p.into_inner());
    match m.get(&ledger_key(idx)) {
        Some(e)
            if e.owner.ptr_eq(&Arc::downgrade(idx))
                && e.index_id == index_id
                && e.ledger.stamp == stamp =>
        {
            e.ledger
        }
        _ => blank_ledger(stamp),
    }
}
pub(super) fn ledger_read(idx: &Arc<RwLock<Option<Served>>>, stamp: u64) -> Ledger {
    let Ok(g) = idx.try_read() else {
        return blank_ledger(stamp);
    };
    match g.as_ref() {
        Some((s, ix)) if *s == stamp => ledger_for_index(idx, ix.instance_id(), stamp),
        _ => blank_ledger(stamp),
    }
}
/// Called under the index write guard. Identity distinguishes replacements even at the same store stamp.
pub(super) fn ledger_publish(
    idx: &Arc<RwLock<Option<Served>>>,
    index_id: u64,
    stamp: u64,
    full: Option<u64>,
    blocked_at: Option<u64>,
    cursor: Option<u64>,
) {
    let mut m = ledger_map().lock().unwrap_or_else(|p| p.into_inner());
    m.retain(|_, e| e.owner.strong_count() > 0);
    let e = m.entry(ledger_key(idx)).or_insert_with(|| LedgerEntry {
        owner: Arc::downgrade(idx),
        index_id,
        ledger: blank_ledger(stamp),
    });
    if e.index_id != index_id || e.ledger.stamp != stamp {
        e.index_id = index_id;
        e.ledger = blank_ledger(stamp);
    }
    let l = &mut e.ledger;
    l.visible = l.visible.max(full.unwrap_or(0)).max(stamp);
    l.blocked_at = blocked_at;
    if let Some(c) = cursor {
        l.cursor = l.cursor.max(c);
    }
}
pub(super) fn ledger_cursor(
    idx: &Arc<RwLock<Option<Served>>>,
    index_id: u64,
    stamp: u64,
    floor: u64,
) -> u64 {
    ledger_for_index(idx, index_id, stamp).cursor.max(floor)
}

/// SUBSTRATE_FRESH_TAIL_SKIP=0 restores the pre-L20 refusal of rows Index::build itself skips (non-live rows, core-block heads).
pub(super) fn tail_skips_ineligible() -> bool {
    std::env::var("SUBSTRATE_FRESH_TAIL_SKIP").as_deref() != Ok("0")
}

// ---------------------------------------------------------------------------------------------- committed / served

static COMMITTED_SEEN: AtomicU64 = AtomicU64::new(0);

/// Highest store change_stamp this process has seen committed (fallback for a busy store; never used to claim exactness).
pub(super) fn note_committed(stamp: u64) {
    COMMITTED_SEEN.fetch_max(stamp, Ordering::AcqRel);
}

pub(super) fn committed_seen() -> Option<u64> {
    match COMMITTED_SEEN.load(Ordering::Acquire) {
        0 => None,
        c => Some(c),
    }
}

/// Served snapshot stamp, or None when no index is installed or a writer holds the lock (try_read: never queues).
pub(super) fn served_now(idx: &Arc<RwLock<Option<Served>>>) -> Option<u64> {
    idx.try_read()
        .ok()
        .and_then(|g| g.as_ref().map(|(s, _)| *s))
}

/// True when every row inserted by a commit <= `stamp` is searchable in the CURRENT served index.
pub(super) fn visible_through(idx: &Arc<RwLock<Option<Served>>>, stamp: u64) -> bool {
    let Ok(g) = idx.try_read() else {
        return false;
    };
    g.as_ref()
        .map(|(s, ix)| ledger_for_index(idx, ix.instance_id(), *s).visible >= stamp)
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------- response block

#[derive(Clone, Debug)]
pub(super) struct FreshWait {
    pub min_stamp: Option<u64>,
    pub waited_ms: u64,
    pub outcome: &'static str,
}

impl FreshWait {
    pub(super) fn none() -> Self {
        FreshWait {
            min_stamp: None,
            waited_ms: 0,
            outcome: "not_requested",
        }
    }
}

/// The `freshness` object returned by /save, /context, /query?meta=1|min_stamp=, /freshness.
/// `served` is the snapshot stamp the caller already read under its own index guard (this function never takes the index
/// lock, so it is safe to call while the request holds a read guard).
pub(super) fn freshness_json(
    idx: &Arc<RwLock<Option<Served>>>,
    committed: Option<u64>,
    served: Option<u64>,
    rebuilding: bool,
    w: &FreshWait,
) -> serde_json::Value {
    let committed = committed.or_else(committed_seen);
    let led = served.map(|s| ledger_read(idx, s));
    let visible = led.map(|l| l.visible);
    let caught_up = matches!((committed, visible), (Some(c), Some(v)) if v >= c);
    let met = w.min_stamp.map(|m| matches!(visible, Some(v) if v >= m));
    serde_json::json!({
        "committed_stamp": committed,
        "served_stamp": served,
        "visible_stamp": visible,
        "visibility_scope": "inserted_rows",
        "caught_up": caught_up,
        "index_exact": committed.is_some() && committed == served,
        "rebuilding": rebuilding,
        "catchup_blocked_at": led.and_then(|l| l.blocked_at),
        "min_stamp": w.min_stamp,
        "min_stamp_met": met,
        "stale": match met { Some(m) => !m, None => !caught_up },
        "waited_ms": w.waited_ms,
        "wait_outcome": w.outcome,
    })
}

// ---------------------------------------------------------------------------------------------- min_stamp wait

fn min_stamp_cap_ms() -> u64 {
    std::env::var("SUBSTRATE_MIN_STAMP_WAIT_MS")
        .ok()
        .and_then(|v| {
            let t = v.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .unwrap_or(1500)
        .min(30_000)
}

/// Wait until the served index can show every row committed at or before `min_stamp`, up to min(request wait, server cap,
/// a quarter of the remaining request budget). Hangup-aware (same probe as the refresh wait). Each 10 ms slice runs the
/// bounded tail catch-up (try_lock/try_write only, so it never queues behind a reader). Never errors.
pub(super) fn await_min_stamp(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    min_stamp: Option<u64>,
    req_wait_ms: Option<u64>,
    budget: Option<Duration>,
) -> FreshWait {
    await_min_stamp_with(
        store,
        idx,
        min_stamp,
        req_wait_ms,
        budget,
        &conn_guard::request_gone,
    )
}

pub(super) fn await_min_stamp_with(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    min_stamp: Option<u64>,
    req_wait_ms: Option<u64>,
    budget: Option<Duration>,
    gone: &dyn Fn() -> bool,
) -> FreshWait {
    let Some(min) = min_stamp else {
        return FreshWait::none();
    };
    let t0 = Instant::now();
    let mut cap = Duration::from_millis(req_wait_ms.unwrap_or(u64::MAX).min(min_stamp_cap_ms()));
    if let Some(b) = budget {
        cap = cap.min(b / 4);
    }
    let finished = || {
        if visible_through(idx, min) {
            return true;
        }
        catch_up_recent_nodes(store, idx);
        visible_through(idx, min)
    };
    let out = wait_refresh_bounded(&finished, gone, cap, Duration::from_millis(10));
    FreshWait {
        min_stamp: Some(min),
        waited_ms: t0.elapsed().as_millis() as u64,
        outcome: match out {
            RefreshWait::Finished => "met",
            RefreshWait::Capped => "capped",
            RefreshWait::ClientGone => "client_gone",
        },
    }
}

// ---------------------------------------------------------------------------------------------- refresh trigger memory

/// A refresh trigger that found a rebuild already in flight (and did not start one itself) is remembered here and replayed
/// by the pump when that rebuild ends. Before L20 it was dropped: the served index stayed behind until another query came.
static REFRESH_WANTED: AtomicBool = AtomicBool::new(false);
static LAST_PUMP_REBUILD: Mutex<Option<Instant>> = Mutex::new(None);
static FRESH_WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

pub(super) fn defer_refresh() {
    // Record at the exact busy gate, before returning; completion cannot erase this trigger.
    REFRESH_WANTED.store(true, Ordering::Release);
    fresh_poke();
}

pub(super) fn refresh_wanted() -> bool {
    REFRESH_WANTED.load(Ordering::Acquire)
}

pub(super) fn fresh_poke() {
    let (m, c) = &FRESH_WAKE;
    *m.lock().unwrap_or_else(|p| p.into_inner()) = true;
    c.notify_all();
}

fn fresh_sleep(d: Duration) {
    let (m, c) = &FRESH_WAKE;
    let g = m.lock().unwrap_or_else(|p| p.into_inner());
    let (mut g, _) = c
        .wait_timeout_while(g, d, |woken| !*woken)
        .unwrap_or_else(|p| p.into_inner());
    *g = false;
}

/// What `refresh_if_stale` now calls. Same behaviour as before, plus: when the call returns with a rebuild in flight that
/// this call did NOT start (the trigger was dropped by the `rebuilding` gate or lost the compare-and-swap), remember it.
pub(super) fn trigger_refresh(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    rebuilding: &Arc<AtomicBool>,
    wait_for_build: bool,
) {
    refresh_if_stale_mode(
        store,
        idx,
        rebuilding,
        wait_for_build,
        lowmemory_refresh_enabled(),
    );
}

// ---------------------------------------------------------------------------------------------- pump

/// SUBSTRATE_FRESH_PUMP_MS (r24) wins when set; else SUBSTRATE_FRESH_SUPERVISOR_MS (default 1000, 0 = off, clamp 100..60000).
pub(super) fn fresh_pump_ms() -> u64 {
    // An explicit legacy 0 disables the pump; absence uses the supervisor default.
    if std::env::var_os("SUBSTRATE_FRESH_PUMP_MS").is_some() {
        return crate::fresh::pump_ms();
    }
    std::env::var("SUBSTRATE_FRESH_SUPERVISOR_MS")
        .ok()
        .and_then(|v| {
            let t = v.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .map(|v| if v == 0 { 0 } else { v.clamp(100, 60_000) })
        .unwrap_or(1000)
}

fn rebuild_min_interval() -> Duration {
    Duration::from_secs(
        std::env::var("SUBSTRATE_FRESH_REBUILD_MIN_S")
            .ok()
            .and_then(|v| {
                let t = v.trim_matches(|c| c == ' ' || c == '\t');
                (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| t.parse::<u64>().ok())
                    .flatten()
            })
            .unwrap_or(60),
    )
}

static SUPERVISOR_DISABLED: AtomicBool = AtomicBool::new(false);

/// Disable the background freshness supervisor thread for short-lived per-RPC
/// transports (such as concurrent stdio `--mcp`) so no background loop retains
/// an `Arc<Mutex<Store>>` clone (and its exclusive `flock`) past an RPC.
pub(super) fn disable_fresh_supervisor() {
    SUPERVISOR_DISABLED.store(true, Ordering::Release);
}

/// Start the pump once (first /save, /query, /context or /freshness). Idempotent; never blocks the caller.
pub(super) fn ensure_fresh_supervisor(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    rebuilding: &Arc<AtomicBool>,
) {
    if SUPERVISOR_DISABLED.load(Ordering::Acquire) {
        return;
    }
    static STARTED: AtomicBool = AtomicBool::new(false);
    let ms = fresh_pump_ms();
    if ms == 0 {
        return;
    }
    let (store, idx, rebuilding) = (Arc::clone(store), Arc::clone(idx), Arc::clone(rebuilding));
    if STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    if let Err(e) = std::thread::Builder::new()
        .name("fresh-supervisor".into())
        .spawn(move || loop {
            fresh_sleep(Duration::from_millis(ms));
            supervisor_tick(&store, &idx, &rebuilding);
        })
    {
        STARTED.store(false, Ordering::Release);
        eprintln!("augmem: freshness supervisor spawn failed, will retry: {e}");
    }
}

/// One pump pass. Cheap when nothing changed (one try_lock, one cursor compare). Order matters:
///  1. adopt other processes' commits (try_lock only);
///  2. bounded tail catch-up: new rows become searchable without a rebuild, ledger updated;
///  3. a rebuild in flight keeps the remembered trigger queued (RebuildReset pokes this thread when the build ends);
///  4. otherwise replay the remembered trigger, or, if the tail is BLOCKED, start a rebuild at most every
///     SUBSTRATE_FRESH_REBUILD_MIN_S (the only thing that can show a chunk / parent / linked row).
pub(super) fn supervisor_tick(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    rebuilding: &Arc<AtomicBool>,
) {
    if let Ok(s) = store.try_lock() {
        let _ = s.refresh();
    }
    catch_up_recent_nodes(store, idx);
    if rebuilding.load(Ordering::Acquire) {
        return;
    }
    let blocked = served_now(idx)
        .map(|s| ledger_read(idx, s).blocked_at.is_some())
        .unwrap_or(false);
    let mut go = REFRESH_WANTED.swap(false, Ordering::AcqRel);
    if !go && blocked {
        let mut last = LAST_PUMP_REBUILD.lock().unwrap_or_else(|p| p.into_inner());
        if last
            .map(|t| t.elapsed() >= rebuild_min_interval())
            .unwrap_or(true)
        {
            *last = Some(Instant::now());
            go = true;
        }
    }
    if go {
        trigger_refresh(store, idx, rebuilding, false);
    }
}

// ---------------------------------------------------------------------------------------------- GET /freshness

/// GET /freshness[?min_stamp=N&wait_ms=M]. Read-only; the optional wait is capped and hangup-aware and never turns into an
/// error: the body says whether min_stamp was met. Under SUBSTRATE_ACL=1 an unknown route is operator-only (acl::route_gate).
pub(super) fn freshness_route(
    store: &Arc<Mutex<Store>>,
    idx: &Arc<RwLock<Option<Served>>>,
    rebuilding: &Arc<AtomicBool>,
    path: &str,
) -> (u16, serde_json::Value) {
    let raw = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let (mut min_stamp, mut wait_ms) = (None::<u64>, None::<u64>);
    for pair in raw.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or(("", ""));
        let parse_strict_u64 = |s: &str| {
            let t = s.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        };
        match k {
            "min_stamp" => min_stamp = parse_strict_u64(v),
            "wait_ms" => wait_ms = parse_strict_u64(v),
            _ => {}
        }
    }
    ensure_fresh_supervisor(store, idx, rebuilding);
    let w = await_min_stamp(store, idx, min_stamp, wait_ms, None);
    let committed = store.try_lock().ok().and_then(|s| s.change_stamp().ok());
    if let Some(c) = committed {
        note_committed(c);
    }
    (
        200,
        freshness_json(
            idx,
            committed,
            served_now(idx),
            rebuilding.load(Ordering::Acquire),
            &w,
        ),
    )
}
