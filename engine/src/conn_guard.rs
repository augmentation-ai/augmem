//! Connection guard: hangup-aware, bounded lock waits.
//!
//! It is a CHILD MODULE OF wire.rs (`#[path = "conn_guard.rs"] mod conn_guard;`,
//! the same pattern as hangup.rs and context_deadline.rs), so it reaches hangup's `pub(super)` items and wire's
//! private items. std threads only (the engine has no async runtime: Cargo.toml:17, no tokio/async in engine/src).
//!
//! Two jobs. Both are about a client that has left while its handler thread is NOT at a hangup checkpoint.
//!
//! 1. HANGUP-AWARE, BOUNDED LOCK WAITS for the two locks an ungated /query takes before it can reach a checkpoint:
//!    the freshness probe's `store.lock()` (wire.rs:1294) and `idx.read()` (wire.rs:1303, 2465, 2492). The old code
//!    parked in `Mutex::lock()` / `RwLock::read()`: while parked the thread never looked at the socket, so a client
//!    that timed out and hung up stayed in CLOSE-WAIT for as long as any writer (/save commit, ship apply, census slice,
//!    the blocking swap fallback) held the lock. Now: `try_lock` polling (yield, then 0.2 ms / 1 ms naps), the
//!    client probe every nap, a cap, poison-tolerant for the index lock. The uncontended case is one `try_lock`:
//!    same result as before. Contended: same result as before until the cap, then the freshness probe is SKIPPED (served
//!    from the current snapshot + catch-up, exactly what lowmemory mode already does at wire.rs:1293) or the read answers
//!    503 "index busy". A hangup ends the wait at once and the very next checkpoint answers 499.
//!
//! 2. A CONNECTION REGISTRY AND WATCHDOG. Every handler registers the `Peer` it already has (hangup::install). One
//!    thread ("conn-watch") asks each registered peer `gone()` every `hangup::POLL` (20 ms). The Peer applies the
//!    existing half-close policy, so this agrees with the handler's own checkpoints and also classifies a FIN
//!    inside the 50 ms half-close window correctly while the handler is parked. A peer that is gone (RST, or FIN
//!    that is not a half-close) and whose handler is STILL running after the grace (default 1.5 s) gets
//!    `shutdown(Both)` on the Peer's dup: the kernel completes the close (CLOSE-WAIT -> LAST_ACK -> CLOSED) even though the
//!    handler thread cannot be interrupted. It cancels NOTHING: the handler finishes its work (a /save commit, an
//!    /ingest slice) and releases its ConnSlot when it can. The watchdog never touches a half-closed client and
//!    never acts on a connection whose peer is alive, so a long request that is making progress is never limited.
//!    Env: SUBSTRATE_CONN_WATCH=0 turns it off; SUBSTRATE_CONN_WATCH_GRACE_MS (default 1500).
//!
//! No route result, JSON shape or rank is changed by anything here.
use super::hangup;
use crate::store::Store;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, RwLock, RwLockReadGuard, TryLockError};
use std::time::{Duration, Instant};

fn env_ms(name: &str, default: u64, max: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| {
            let t = v.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .unwrap_or(default)
        .min(max)
}

/// How long the freshness probe may wait for the store mutex / index lock before it is skipped. 0 = pure try_lock.
pub(super) fn probe_wait_ms() -> u64 {
    env_ms("SUBSTRATE_FRESH_PROBE_WAIT_MS", 5_000, 120_000)
}

/// How long a /query may wait for the index read lock before it answers 503 "index busy".
pub(super) fn index_wait_ms() -> u64 {
    env_ms("SUBSTRATE_INDEX_READ_WAIT_MS", 30_000, 600_000)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitErr {
    /// The client left while we waited.
    Gone,
    /// The cap elapsed.
    TimedOut,
    /// The std Mutex<Store> is poisoned (unwind builds only; release is panic=abort, Cargo.toml:59).
    Poisoned,
}

pub(super) enum Step<T> {
    Ready(T),
    Pending,
    Fail(WaitErr),
}

/// Poll `attempt` until it is ready, fails, the client is gone, or `cap` elapses. The first 64 rounds only yield (a
/// lock that frees within microseconds is taken without any nap, so the common contended case costs nothing); after
/// that it naps 0.2 ms (then 1 ms from round 256) and asks `gone()` once per round. A zero cap never sleeps.
pub(super) fn poll_until<T>(
    cap: Duration,
    gone: &dyn Fn() -> bool,
    mut attempt: impl FnMut() -> Step<T>,
) -> Result<T, WaitErr> {
    let t0 = Instant::now();
    let mut round: u32 = 0;
    loop {
        match attempt() {
            Step::Ready(v) => return Ok(v),
            Step::Fail(e) => return Err(e),
            Step::Pending => {}
        }
        round = round.saturating_add(1);
        if round > 64 && gone() {
            return Err(WaitErr::Gone);
        }
        let el = t0.elapsed();
        if el >= cap {
            return Err(WaitErr::TimedOut);
        }
        if round <= 64 {
            std::thread::yield_now();
        } else {
            let nap = if round < 256 {
                Duration::from_micros(200)
            } else {
                Duration::from_millis(1)
            };
            std::thread::sleep(nap.min(cap - el));
        }
    }
}

/// `store.lock()` that a hangup, or the cap, can end. Poison is reported, never unwrapped.
pub(super) fn lock_store<'a>(
    store: &'a Mutex<Store>,
    cap: Duration,
    gone: &dyn Fn() -> bool,
) -> Result<MutexGuard<'a, Store>, WaitErr> {
    poll_until(cap, gone, || match store.try_lock() {
        Ok(g) => Step::Ready(g),
        Err(TryLockError::WouldBlock) => Step::Pending,
        Err(TryLockError::Poisoned(_)) => Step::Fail(WaitErr::Poisoned),
    })
}

/// `idx.read()` that a hangup, or the cap, can end. A poisoned index lock is recovered (`into_inner`): the data is an
/// append-only snapshot swapped by one `mem::replace`, so a panic elsewhere cannot leave it half written.
pub(super) fn read_idx<'a, T>(
    idx: &'a RwLock<Option<T>>,
    cap: Duration,
    gone: &dyn Fn() -> bool,
) -> Result<RwLockReadGuard<'a, Option<T>>, WaitErr> {
    poll_until(cap, gone, || match idx.try_read() {
        Ok(g) => Step::Ready(g),
        Err(TryLockError::WouldBlock) => Step::Pending,
        Err(TryLockError::Poisoned(p)) => Step::Ready(p.into_inner()),
    })
}

/// The calling request's "client has left" probe. False on a thread that has no installed Peer (the gated pipeline
/// worker, unit tests): there the Gate polls the socket itself (context_deadline.rs, run_keyed_prio).
pub(super) fn request_gone() -> bool {
    hangup::enabled() && hangup::current_gone()
}

pub(super) static PROBE_SKIPS: AtomicUsize = AtomicUsize::new(0);

fn note_probe_skip(what: &str, why: WaitErr) {
    let n = PROBE_SKIPS.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 20 || n.is_multiple_of(100) {
        eprintln!("augmem: freshness probe skipped ({what}: {why:?}) (#{n}); serving the current snapshot");
    }
}

/// Freshness probe store lock (wire.rs refresh_if_stale_mode). None = skip the probe (client left, cap, or poison).
pub(super) fn lock_store_for_probe(store: &Mutex<Store>) -> Option<MutexGuard<'_, Store>> {
    match lock_store(store, Duration::from_millis(probe_wait_ms()), &request_gone) {
        Ok(g) => Some(g),
        Err(WaitErr::Gone) => None,
        Err(e) => {
            note_probe_skip("store lock", e);
            None
        }
    }
}

/// Freshness probe index read lock. None = skip the probe.
pub(super) fn read_idx_for_probe<T>(
    idx: &RwLock<Option<T>>,
) -> Option<RwLockReadGuard<'_, Option<T>>> {
    match read_idx(idx, Duration::from_millis(probe_wait_ms()), &request_gone) {
        Ok(g) => Some(g),
        Err(WaitErr::Gone) => None,
        Err(e) => {
            note_probe_skip("index read", e);
            None
        }
    }
}

/// /query arm index read: Err(reply) is returned from route_inner as is (499 client_gone, or 503 index busy).
pub(super) fn read_idx_or_reply<T>(
    idx: &RwLock<Option<T>>,
    phase: u8,
) -> Result<RwLockReadGuard<'_, Option<T>>, (u16, serde_json::Value)> {
    match read_idx(idx, Duration::from_millis(index_wait_ms()), &request_gone) {
        Ok(g) => Ok(g),
        Err(WaitErr::Gone) => Err(hangup::gone_reply(phase)),
        Err(_) => Err((
            503,
            serde_json::json!({"error": "index busy", "retry_after_s": 1}),
        )),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Registry + watchdog
// ---------------------------------------------------------------------------------------------------------------

struct Entry {
    peer: Arc<hangup::Peer>,
    born: Instant,
    dead_since: Mutex<Option<Instant>>,
    forced: AtomicBool,
}

static REG: Mutex<Vec<Arc<Entry>>> = Mutex::new(Vec::new());
/// Sockets the watchdog had to shut down because the handler was still running after its client left.
pub(super) static FORCED: AtomicUsize = AtomicUsize::new(0);

fn reg() -> MutexGuard<'static, Vec<Arc<Entry>>> {
    REG.lock().unwrap_or_else(|p| p.into_inner())
}

/// Handlers registered right now (for tests and diagnostics).
pub(super) fn live() -> usize {
    reg().len()
}

pub(super) fn watch_enabled() -> bool {
    std::env::var("SUBSTRATE_CONN_WATCH")
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
}

pub(super) fn grace_ms() -> u64 {
    env_ms("SUBSTRATE_CONN_WATCH_GRACE_MS", 1_500, 600_000)
}

/// Deregisters on drop (every return path of the handler, including unwind).
pub(super) struct Registration(Option<Arc<Entry>>);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(e) = self.0.take() {
            reg().retain(|x| !Arc::ptr_eq(x, &e));
        }
    }
}

/// Register the calling handler's installed Peer (call right after `hangup::install`). None when the watchdog or the
/// hangup watch is off.
pub(super) fn register_current() -> Option<Registration> {
    if !watch_enabled() {
        return None;
    }
    let peer = hangup::current()?;
    let e = Arc::new(Entry {
        peer,
        born: Instant::now(),
        dead_since: Mutex::new(None),
        forced: AtomicBool::new(false),
    });
    reg().push(Arc::clone(&e));
    ensure_watchdog();
    Some(Registration(Some(e)))
}

fn ensure_watchdog() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let spawned = std::thread::Builder::new()
            .name("conn-watch".into())
            .spawn(|| loop {
                std::thread::sleep(hangup::POLL);
                sweep(Instant::now(), Duration::from_millis(grace_ms()));
            });
        if let Err(e) = spawned {
            eprintln!("augmem: conn-watch thread spawn FAILED: {e}; watchdog off");
        }
    });
}

/// One watchdog pass. Public to the tests so they can drive it without sleeping.
pub(super) fn sweep(now: Instant, grace: Duration) {
    let snapshot: Vec<Arc<Entry>> = reg().iter().cloned().collect();
    for e in snapshot {
        if e.forced.load(Ordering::Acquire) {
            continue;
        }
        // Peer::gone() is the handler's own predicate (Alive / FIN-inside-the-half-close-window => false).
        if !e.peer.gone() {
            continue;
        }
        // A half-closed client (nc -N, a proxy) may still be reading its answer: never force-close it.
        if e.peer.half_closed() {
            continue;
        }
        let since = {
            let mut d = e.dead_since.lock().unwrap_or_else(|p| p.into_inner());
            *d.get_or_insert(now)
        };
        if now.saturating_duration_since(since) >= grace && !e.forced.swap(true, Ordering::AcqRel) {
            e.peer.shutdown_both();
            let n = FORCED.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 20 || n.is_multiple_of(100) {
                eprintln!(
                    "augmem: conn-watch: handler still running {} ms after its client left (connection age {} ms); socket shut down (#{n}); the handler finishes its work and frees its slot when it can",
                    now.saturating_duration_since(since).as_millis(),
                    now.saturating_duration_since(e.born).as_millis()
                );
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "conn_guard_tests.rs"]
mod tests;
