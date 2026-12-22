//! Bounded GET/context admission (W1-P3): N worker slots, a bounded fair FIFO in front of them,
//! and a cooperative cancel token. A timed-out request cancels its worker and frees its slot
//! (at worker exit, or after a 50 ms grace for a bounded number of abandoned workers).
//! Defaults (SUBSTRATE_CTX_WORKERS=1, SUBSTRATE_CTX_QUEUE=0) reproduce the previous single-slot behaviour.
use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    Arc, Condvar, Mutex,
};
use std::time::{Duration, Instant};
pub(super) type Reply = (u16, serde_json::Value);
/// Evidence the pipeline can still hand back when its deadline passes (unreranked fused order).
pub(super) type Partial = Box<dyn FnOnce() -> Option<serde_json::Value> + Send>; // Some(object with context/ids) or Some({partial_unavailable})
const ABANDON_GRACE: Duration = Duration::from_millis(50);

thread_local! {static ACTOR:std::cell::RefCell<String>=const{std::cell::RefCell::new(String::new())};}
/// Called by the header reader on the connection thread; consumed by the next `/context` admission.
pub(super) fn set_actor(a: &str) {
    ACTOR.with(|c| {
        let mut c = c.borrow_mut();
        c.clear();
        c.extend(a.trim().chars().take(128));
    });
}
fn take_actor() -> String {
    ACTOR.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

pub(super) struct Run {
    pub started: Instant,
    end: Instant,
    phase: AtomicU8,
    cancelled: AtomicBool,
    partial: Mutex<Option<Partial>>,
}
impl Run {
    fn new(started: Instant, end: Instant) -> Self {
        Run {
            started,
            end,
            phase: AtomicU8::new(0),
            cancelled: AtomicBool::new(false),
            partial: Mutex::new(None),
        }
    }
    pub fn remaining(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }
    /// r23: reserve to hold back from the rerank wait (see `clamp_reserve_ms`); ZERO unless SUBSTRATE_CTX_FINISH_RESERVE_MS is set.
    pub fn finish_reserve(&self) -> Duration {
        let total = self.end.saturating_duration_since(self.started).as_millis() as u64;
        Duration::from_millis(clamp_reserve_ms(reserve_env_ms(), total))
    }
    /// Cooperative cancel token: true once the caller has been released with a 504.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
    pub fn checkpoint(&self, phase: u8) -> Result<(), Reply> {
        self.phase.store(phase, Ordering::Release);
        if self.is_cancelled() || self.remaining().is_zero() {
            Err(self.failure("deadline", 504))
        } else {
            Ok(())
        }
    }
    /// Registered by the pipeline once fused candidates exist; used only if the deadline expires later.
    pub fn set_partial(&self, f: Partial) {
        if let Ok(mut p) = self.partial.lock() {
            *p = Some(f);
        }
    }
    fn failure(&self, reason: &str, code: u16) -> Reply {
        let phase = match self.phase.load(Ordering::Acquire) {
            0 => "admission",
            1 => "index_readiness",
            2 => "refresh",
            3 => "index_read",
            4 => "encoder",
            5 => "ranking",
            6 => "candidate_hydration",
            7 => "rerank",
            8 => "final_hydration",
            _ => "delivery",
        };
        (
            code,
            serde_json::json!({"error":format!("context {reason}"),"outcome":reason,"phase":phase,"context":"","ids":[],"store":"native-v2","evidence_available":false,"automatic_retry":false,"timing_ms":{"total":self.started.elapsed().as_secs_f64()*1000.0}}),
        )
    }
    /// Gate-side deadline reply: cancels the worker, then attaches partial evidence when any was registered.
    fn deadline_reply(&self) -> Reply {
        self.cancelled.store(true, Ordering::Release);
        let (code, mut body) = self.failure("deadline", 504);
        let f = self.partial.lock().ok().and_then(|mut p| p.take());
        if let Some(v) = f.and_then(|f| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                .ok()
                .flatten()
        }) {
            if let (Some(o), Some(p)) = (body.as_object_mut(), v.as_object()) {
                for (k, x) in p {
                    o.insert(k.clone(), x.clone());
                }
                if o.contains_key("ids") {
                    o.insert("partial".into(), true.into());
                    o.insert("evidence_available".into(), true.into());
                }
                o.insert("outcome".into(), "deadline".into());
            }
        }
        (code, body)
    }
}

struct Waiter {
    id: u64,
    key: String,
    prio: bool,
}
#[derive(Default)]
struct State {
    running: usize,
    running_np: usize,
    by_key: HashMap<String, usize>,
    last: HashMap<String, u64>,
    tick: u64,
    waiters: VecDeque<Waiter>,
    next: u64,
    abandoned: usize,
}
pub(super) struct Gate {
    workers: usize,
    queue: usize,
    max_wait: Duration,
    prio_extra: usize,
    st: Mutex<State>,
    cv: Condvar,
    pub admitted: AtomicUsize,
    pub busy: AtomicUsize,
    pub cancelled: AtomicUsize,
}
impl Default for Gate {
    fn default() -> Self {
        Gate::new(1, 0, Duration::from_secs(2))
    }
}
impl Gate {
    pub fn new(workers: usize, queue: usize, max_wait: Duration) -> Self {
        Gate {
            workers: workers.clamp(1, 16),
            queue: queue.min(64),
            max_wait,
            prio_extra: crate::fresh::prio_extra(),
            st: Mutex::new(State::default()),
            cv: Condvar::new(),
            admitted: AtomicUsize::new(0),
            busy: AtomicUsize::new(0),
            cancelled: AtomicUsize::new(0),
        }
    }
    pub fn from_env() -> Self {
        let n = |k: &str, d: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(d)
        };
        Gate::new(
            n("SUBSTRATE_CTX_WORKERS", 1) as usize,
            n("SUBSTRATE_CTX_QUEUE", 0) as usize,
            Duration::from_millis(n("SUBSTRATE_CTX_QUEUE_WAIT_MS", 2000).min(10000)),
        )
    }
    pub fn workers(&self) -> usize {
        self.workers
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// Which waiter may take a free slot: fewest running slots for its key, oldest first.
    fn next_turn(&self, s: &State) -> Option<u64> {
        // fewest running, then least recently served (round robin across actors), then oldest
        // r24 priority lane: priority waiters first (only ever non-empty when SUBSTRATE_CTX_PRIO=1), then as before.
        s.waiters
            .iter()
            .filter(|w| self.can_run(s, w.prio))
            .min_by_key(|w| {
                (
                    !w.prio,
                    s.by_key.get(&w.key).copied().unwrap_or(0),
                    s.last.get(&w.key).copied().unwrap_or(0),
                    w.id,
                )
            })
            .map(|w| w.id)
    }
    /// Non-priority work may use `workers` slots; priority work may additionally use `prio_extra` reserved ones (0 unless SUBSTRATE_CTX_PRIO=1).
    fn can_run(&self, s: &State, prio: bool) -> bool {
        if prio && self.prio_extra > 0 {
            s.running < self.workers + self.prio_extra
        } else {
            s.running < self.workers && s.running_np < self.workers
        }
    }
    fn admit(&self, key: &str, until: Instant, prio: bool) -> Result<(), &'static str> {
        let prio = prio && self.prio_extra > 0;
        let mut s = self.lock();
        if self.can_run(&s, prio) && (s.waiters.is_empty() || prio) {
            s.running += 1;
            if !prio {
                s.running_np += 1;
            }
            *s.by_key.entry(key.into()).or_default() += 1;
            s.tick += 1;
            let t = s.tick;
            if s.last.len() > 1024 {
                s.last.clear();
            }
            s.last.insert(key.into(), t);
            return Ok(());
        }
        if s.waiters.len() >= self.queue + if prio { 2 } else { 0 } {
            return Err("busy");
        }
        let id = s.next;
        s.next += 1;
        s.waiters.push_back(Waiter {
            id,
            key: key.into(),
            prio,
        });
        let give_up = until.min(Instant::now() + self.max_wait);
        loop {
            if self.can_run(&s, prio) && self.next_turn(&s) == Some(id) {
                s.waiters.retain(|w| w.id != id);
                s.running += 1;
                if !prio {
                    s.running_np += 1;
                }
                *s.by_key.entry(key.into()).or_default() += 1;
                s.tick += 1;
                let t = s.tick;
                if s.last.len() > 1024 {
                    s.last.clear();
                }
                s.last.insert(key.into(), t);
                drop(s);
                self.cv.notify_all();
                return Ok(());
            }
            let now = Instant::now();
            if now >= give_up {
                s.waiters.retain(|w| w.id != id);
                drop(s);
                self.cv.notify_all();
                return Err(if Instant::now() >= until {
                    "deadline"
                } else {
                    "queue_wait"
                });
            }
            s = self
                .cv
                .wait_timeout(s, give_up - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
    fn free(&self, key: &str, prio: bool) {
        let mut s = self.lock();
        s.running = s.running.saturating_sub(1);
        if !prio {
            s.running_np = s.running_np.saturating_sub(1);
        }
        if let Some(c) = s.by_key.get_mut(key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                s.by_key.remove(key);
            }
        }
        drop(s);
        self.cv.notify_all();
    }
    pub fn run(
        self: &Arc<Self>,
        budget: Duration,
        work: impl FnOnce(Arc<Run>) -> Reply + Send + 'static,
    ) -> Reply {
        let key = take_actor();
        let prio = crate::fresh::take_prio() && self.prio_extra > 0;
        self.run_keyed_prio(budget, &key, prio, work)
    }
    pub fn run_keyed(
        self: &Arc<Self>,
        budget: Duration,
        key: &str,
        work: impl FnOnce(Arc<Run>) -> Reply + Send + 'static,
    ) -> Reply {
        self.run_keyed_prio(budget, key, false, work)
    }
    pub fn run_keyed_prio(
        self: &Arc<Self>,
        budget: Duration,
        key: &str,
        prio: bool,
        work: impl FnOnce(Arc<Run>) -> Reply + Send + 'static,
    ) -> Reply {
        let started = Instant::now();
        let run = Arc::new(Run::new(started, started + budget));
        if budget.is_zero() {
            return run.failure("deadline", 504);
        }
        match self.admit(key, run.end, prio) {
            Ok(()) => {}
            Err("deadline") => {
                return run.deadline_reply();
            }
            Err("queue_wait") => {
                // waited max_wait in the FIFO without a free slot: a deadline in admission, not a busy rejection
                let (c, mut b) = run.deadline_reply();
                if let Some(o) = b.as_object_mut() {
                    o.insert("queue_wait_expired".into(), true.into());
                    o.insert(
                        "queue_wait_ms".into(),
                        (self.max_wait.as_millis() as u64).into(),
                    );
                }
                return (c, b);
            }
            Err(r) => {
                self.busy.fetch_add(1, Ordering::Relaxed);
                return run.failure(r, 503);
            }
        }
        self.admitted.fetch_add(1, Ordering::Relaxed);
        // The slot is released exactly once: by the worker at exit, or early by the gate for an abandoned worker.
        struct Permit {
            gate: Arc<Gate>,
            key: String,
            prio: bool,
            freed: AtomicBool,
            done: AtomicBool,
        }
        impl Permit {
            fn release(&self) {
                if !self.freed.swap(true, Ordering::AcqRel) {
                    self.gate.free(&self.key, self.prio);
                }
            }
        }
        let permit = Arc::new(Permit {
            gate: Arc::clone(self),
            key: key.to_owned(),
            prio,
            freed: AtomicBool::new(false),
            done: AtomicBool::new(false),
        });
        struct Guard(Arc<Permit>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.done.store(true, Ordering::Release);
                self.0.release();
            }
        }
        let task = Arc::clone(&run);
        let wp = Arc::clone(&permit);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if std::thread::Builder::new()
            .name("context-pipeline".into())
            .spawn(move || {
                let _g = Guard(wp);
                crate::fresh::set_prio(prio);
                let result = work(task);
                let _ = tx.send(result);
            })
            .is_err()
        {
            permit.release();
            return run.failure("worker_unavailable", 503);
        }
        // hangup: wait in short slices so a client that hung up is noticed within hangup::POLL instead of at the
        // deadline (or never): cancel the worker (Run::cancelled -> checkpoints + rerank CancelToken) and free the slot.
        let peer = if super::hangup::enabled() {
            super::hangup::current()
        } else {
            None
        };
        let mut gone = false;
        let received = loop {
            let rem = run.remaining();
            let slice = if peer.is_some() {
                rem.min(super::hangup::POLL)
            } else {
                rem
            };
            match rx.recv_timeout(slice) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) if !run.remaining().is_zero() => {
                    if let Some(p) = &peer {
                        if p.gone() {
                            gone = true;
                            run.cancelled.store(true, Ordering::Release);
                            break Err(std::sync::mpsc::RecvTimeoutError::Timeout);
                        }
                    }
                }
                other => break other,
            }
        };
        match received {
            Ok(result) if !run.remaining().is_zero() => result,
            Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                self.cancelled.fetch_add(1, Ordering::Relaxed);
                let reply = if gone {
                    super::hangup::note_cancel(
                        "gated",
                        &format!("{}", run.phase.load(Ordering::Acquire)),
                    );
                    run.failure("client_gone", 499)
                } else {
                    run.deadline_reply()
                };
                // Give the cancelled worker a short grace to unwind (off the caller's path: the 504 is returned now);
                // then free the slot regardless, bounded by `workers` abandoned workers so a stuck native call
                // cannot grow the thread/RAM footprint.
                let g = Arc::clone(self);
                let p = Arc::clone(&permit);
                let spawned = std::thread::Builder::new()
                    .name("ctx-abandon".into())
                    .spawn(move || {
                        let until = Instant::now() + ABANDON_GRACE;
                        while !p.done.load(Ordering::Acquire) && Instant::now() < until {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        if p.done.load(Ordering::Acquire) {
                            return;
                        }
                        {
                            let mut s = g.lock();
                            if s.abandoned >= g.workers {
                                return;
                            }
                            s.abandoned += 1;
                        }
                        p.release();
                        while !p.done.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        let mut s = g.lock();
                        s.abandoned = s.abandoned.saturating_sub(1);
                    });
                let _ = spawned;
                reply
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                run.failure("worker_failed", 503)
            }
        }
    }
}

pub(super) fn budget(path: &str) -> Duration {
    budget_with_default(path, 3000)
}
pub(super) fn budget_with_default(path: &str, default_ms: u64) -> Duration {
    let ms = path
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or("")
        .split('&')
        .find_map(|p| p.strip_prefix("deadline_ms="))
        .and_then(|v| {
            (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .then(|| v.parse::<u64>().ok())
                .flatten()
        })
        .unwrap_or(default_ms)
        .clamp(1, 60000);
    Duration::from_millis(ms)
}
/// r23: bounded finish reserve (ms) kept back from the rerank wait so the normal render can finish before the total
/// deadline. 0 <= reserve <= min(5000, budget/2). env unset/0/garbage => 0 (r22 behaviour).
pub(super) fn clamp_reserve_ms(env_ms: u64, budget_ms: u64) -> u64 {
    env_ms.min(5000).min(budget_ms / 2)
}
fn reserve_env_ms() -> u64 {
    std::env::var("SUBSTRATE_CTX_FINISH_RESERVE_MS")
        .ok()
        .and_then(|v| {
            let t = v.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .unwrap_or(0)
}
/// r23: effective caller budget (ms) used by tier-1 admission: elapsed + remaining - reserve (same allowance as the rerank wait).
pub(super) fn tier_effective_total_ms(
    elapsed: Duration,
    remaining: Duration,
    reserve: Duration,
) -> u64 {
    elapsed
        .saturating_add(remaining)
        .saturating_sub(reserve)
        .as_millis() as u64
}
/// r23 (opt-in, default off): route legacy GET /query through the same admission Gate with a hard budget.
pub(super) fn query_gate_enabled() -> bool {
    std::env::var("SUBSTRATE_QUERY_GATE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}
pub(super) fn query_default_deadline_ms() -> u64 {
    std::env::var("SUBSTRATE_QUERY_DEFAULT_DEADLINE_MS")
        .ok()
        .and_then(|v| {
            let t = v.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .unwrap_or(10000)
        .clamp(1, 60000)
}
/// r23 (opt-in, default off): build the 504 partial from the already-hydrated candidates instead of re-locking the store.
pub(super) fn partial_prehydrated_enabled() -> bool {
    std::env::var("SUBSTRATE_CTX_PARTIAL_PREHYDRATED")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn ok() -> Reply {
        (200, serde_json::json!({"context":"fresh"}))
    }
    fn running(g: &Gate) -> usize {
        g.lock().running
    }
    fn wait_idle(g: &Gate) {
        let end = Instant::now() + Duration::from_secs(2);
        while running(g) > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    #[test]
    fn context_deadline_slot_freed_within_100ms_of_504_for_stuck_encoder() {
        // Injected 20 s non-cooperative encoder: the slot must still free <=100 ms (+ scheduling) after the 504.
        let gate = Arc::new(Gate::default());
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let r = gate.run(Duration::from_millis(25), move |run| {
            run.checkpoint(4).unwrap();
            let _ = rx.recv_timeout(Duration::from_secs(20));
            ok()
        });
        let t504 = Instant::now();
        assert_eq!(r.0, 504);
        assert_eq!(r.1["phase"], "encoder");
        assert_eq!(r.1["context"], "");
        assert_eq!(r.1["ids"], serde_json::json!([]));
        let r = loop {
            let r = gate.run(Duration::from_secs(1), |_| ok());
            if r.0 == 200 || t504.elapsed() > Duration::from_millis(400) {
                break r;
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        assert_eq!(r.0, 200, "slot must be free after the 504: {r:?}");
        assert!(
            t504.elapsed() < Duration::from_millis(150),
            "slot freed {:?} after the 504",
            t504.elapsed()
        );
        drop(tx);
    }
    #[test]
    fn context_deadline_cooperative_worker_frees_slot_fast() {
        let gate = Arc::new(Gate::default());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let r = gate.run(Duration::from_millis(25), move |run| {
            // injected encoder loop that checks the cancel token between batches
            for _ in 0..20000 {
                if run.checkpoint(4).is_err() {
                    done_tx.send(Instant::now()).unwrap();
                    return (504, serde_json::json!({}));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            ok()
        });
        let t = Instant::now();
        assert_eq!(r.0, 504);
        let exit = done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(exit.saturating_duration_since(t) < Duration::from_millis(100));
        wait_idle(&gate);
        assert_eq!(running(&gate), 0);
        assert_eq!(
            gate.lock().abandoned,
            0,
            "cooperative exit must not use the abandon path"
        );
    }
    #[test]
    fn context_deadline_default_gate_still_rejects_busy_immediately() {
        let gate = Arc::new(Gate::default());
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let g2 = Arc::clone(&gate);
        let h = std::thread::spawn(move || {
            g2.run(Duration::from_secs(2), move |_| {
                rx.recv().unwrap();
                ok()
            })
        });
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        let r = gate.run(Duration::from_secs(1), |_| panic!("must not queue"));
        assert_eq!(r.1["outcome"], "busy");
        assert!(t.elapsed() < Duration::from_millis(20));
        tx.send(()).unwrap();
        assert_eq!(h.join().unwrap().0, 200);
    }
    #[test]
    fn context_deadline_queue_admits_three_concurrent_with_zero_busy() {
        let gate = Arc::new(Gate::new(1, 4, Duration::from_secs(2)));
        let hs: Vec<_> = (0..3)
            .map(|i| {
                let g = Arc::clone(&gate);
                std::thread::spawn(move || {
                    let t = Instant::now();
                    let r = g.run_keyed(Duration::from_secs(3), &format!("bot{i}"), |_| {
                        std::thread::sleep(Duration::from_millis(100));
                        ok()
                    });
                    (r, t.elapsed())
                })
            })
            .collect();
        for h in hs {
            let (r, el) = h.join().unwrap();
            assert_eq!(r.0, 200, "{r:?}");
            assert!(el < Duration::from_millis(600));
        }
        assert_eq!(gate.busy.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn context_deadline_queue_depth_and_wait_are_bounded() {
        let gate = Arc::new(Gate::new(1, 1, Duration::from_millis(150)));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let g = Arc::clone(&gate);
        let holder = std::thread::spawn(move || {
            g.run_keyed(Duration::from_secs(5), "a", move |_| {
                rx.recv().unwrap();
                ok()
            })
        });
        std::thread::sleep(Duration::from_millis(30));
        let g = Arc::clone(&gate);
        let w1 = std::thread::spawn(move || g.run_keyed(Duration::from_secs(5), "b", |_| ok()));
        std::thread::sleep(Duration::from_millis(30));
        let r = gate.run_keyed(Duration::from_secs(5), "c", |_| panic!("queue full"));
        assert_eq!(r.1["outcome"], "busy");
        let r = w1.join().unwrap();
        assert_eq!(
            r.0, 504,
            "queued waiter gives up after max wait as a deadline, not busy"
        );
        assert_eq!(r.1["queue_wait_expired"], true);
        assert_eq!(r.1["phase"], "admission");
        tx.send(()).unwrap();
        assert_eq!(holder.join().unwrap().0, 200);
    }
    #[test]
    fn context_deadline_queue_wait_counts_against_budget() {
        let gate = Arc::new(Gate::new(1, 2, Duration::from_secs(2)));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let g = Arc::clone(&gate);
        let holder = std::thread::spawn(move || {
            g.run_keyed(Duration::from_secs(5), "a", move |_| {
                rx.recv().unwrap();
                ok()
            })
        });
        std::thread::sleep(Duration::from_millis(30));
        let t = Instant::now();
        let r = gate.run_keyed(Duration::from_millis(80), "b", |_| panic!("never admitted"));
        assert_eq!(r.0, 504);
        assert_eq!(r.1["phase"], "admission");
        assert!(t.elapsed() < Duration::from_millis(200));
        tx.send(()).unwrap();
        holder.join().unwrap();
    }
    #[test]
    fn context_deadline_fairness_prefers_idle_actor() {
        let gate = Arc::new(Gate::new(1, 4, Duration::from_secs(2)));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let g = Arc::clone(&gate);
        let holder = std::thread::spawn(move || {
            g.run_keyed(Duration::from_secs(5), "a", move |_| {
                rx.recv().unwrap();
                ok()
            })
        });
        std::thread::sleep(Duration::from_millis(30));
        let mut hs = vec![];
        for (name, key) in [("a2", "a"), ("a3", "a"), ("b1", "b")] {
            let (g, o) = (Arc::clone(&gate), Arc::clone(&order));
            hs.push(std::thread::spawn(move || {
                g.run_keyed(Duration::from_secs(5), key, move |_| {
                    o.lock().unwrap().push(name);
                    std::thread::sleep(Duration::from_millis(20));
                    ok()
                })
            }));
            std::thread::sleep(Duration::from_millis(20));
        }
        tx.send(()).unwrap();
        holder.join().unwrap();
        for h in hs {
            assert_eq!(h.join().unwrap().0, 200);
        }
        let first = order.lock().unwrap().clone();
        assert_eq!(
            first[0], "b1",
            "least-recently-served actor goes first: {first:?}"
        );
    }
    #[test]
    fn context_deadline_two_workers_run_in_parallel() {
        let gate = Arc::new(Gate::new(2, 0, Duration::from_secs(2)));
        let t = Instant::now();
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let g = Arc::clone(&gate);
                std::thread::spawn(move || {
                    g.run_keyed(Duration::from_secs(2), "x", |_| {
                        std::thread::sleep(Duration::from_millis(100));
                        ok()
                    })
                })
            })
            .collect();
        for h in hs {
            assert_eq!(h.join().unwrap().0, 200);
        }
        assert!(t.elapsed() < Duration::from_millis(190));
    }
    #[test]
    fn context_deadline_partial_evidence_labelled_on_deadline() {
        let gate = Arc::new(Gate::default());
        let r = gate.run(Duration::from_millis(40), |run| {
            run.checkpoint(6).unwrap();
            run.set_partial(Box::new(|| {
                Some(serde_json::json!({"context":"fused evidence","ids":[7,3]}))
            }));
            run.checkpoint(7).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            ok()
        });
        assert_eq!(r.0, 504);
        assert_eq!(r.1["outcome"], "deadline");
        assert_eq!(r.1["partial"], true);
        assert_eq!(r.1["phase"], "rerank");
        assert_eq!(r.1["ids"], serde_json::json!([7, 3]));
        assert_eq!(r.1["context"], "fused evidence");
        assert_eq!(r.1["evidence_available"], true);
    }
    #[test]
    fn context_deadline_zero_and_phase_checks_do_not_work() {
        let gate = Arc::new(Gate::default());
        assert_eq!(
            gate.run(Duration::ZERO, |_| panic!("must not start")).0,
            504
        );
        let run = Run::new(Instant::now(), Instant::now());
        assert_eq!(run.checkpoint(2).unwrap_err().1["phase"], "refresh");
        let live = Run::new(Instant::now(), Instant::now() + Duration::from_secs(5));
        live.cancelled.store(true, Ordering::Release);
        assert!(live.checkpoint(4).is_err());
    }
    #[test]
    fn context_deadline_panic_is_empty_failure_and_releases_slot() {
        let gate = Arc::new(Gate::default());
        let r = gate.run(Duration::from_secs(1), |_| panic!("fixture failure"));
        assert_eq!(r.1["outcome"], "worker_failed");
        assert_eq!(r.1["context"], "");
        wait_idle(&gate);
        assert_eq!(running(&gate), 0);
    }
    #[test]
    fn tier1_effective_budget() {
        assert_eq!(
            tier_effective_total_ms(
                Duration::from_millis(100),
                Duration::from_millis(900),
                Duration::from_millis(400)
            ),
            600
        );
        assert_eq!(
            tier_effective_total_ms(
                Duration::from_millis(100),
                Duration::from_millis(900),
                Duration::ZERO
            ),
            1000
        );
        assert_eq!(
            tier_effective_total_ms(
                Duration::ZERO,
                Duration::from_millis(100),
                Duration::from_millis(400)
            ),
            0
        );
    }
    #[test]
    fn reserve_clamp() {
        assert_eq!(clamp_reserve_ms(0, 3000), 0);
        assert_eq!(clamp_reserve_ms(1, 3000), 1);
        assert_eq!(clamp_reserve_ms(5000, 20000), 5000);
        assert_eq!(clamp_reserve_ms(99999, 3000), 1500);
        assert_eq!(clamp_reserve_ms(400, 0), 0);
        assert_eq!(clamp_reserve_ms(400, 1), 0);
        let run = Run::new(Instant::now(), Instant::now() + Duration::from_millis(3000));
        std::env::remove_var("SUBSTRATE_CTX_FINISH_RESERVE_MS");
        assert_eq!(run.finish_reserve(), Duration::ZERO);
        std::env::set_var("SUBSTRATE_CTX_FINISH_RESERVE_MS", "99999");
        assert_eq!(run.finish_reserve(), Duration::from_millis(1500));
        std::env::set_var("SUBSTRATE_CTX_FINISH_RESERVE_MS", "junk");
        assert_eq!(run.finish_reserve(), Duration::ZERO);
        std::env::remove_var("SUBSTRATE_CTX_FINISH_RESERVE_MS");
    }
    #[test]
    fn query_default_budget_only_applies_with_explicit_default() {
        assert_eq!(
            budget_with_default("/query?q=x", 10000),
            Duration::from_millis(10000)
        );
        assert_eq!(
            budget_with_default("/query?q=x&deadline_ms=300", 10000),
            Duration::from_millis(300)
        );
        assert_eq!(budget("/query?q=x"), Duration::from_millis(3000));
    }
    #[test]
    fn context_deadline_budget_compatibility() {
        assert_eq!(budget("/context?q=x"), Duration::from_millis(3000));
        assert_eq!(budget("/context?deadline_ms=0"), Duration::from_millis(1));
        assert_eq!(
            budget("/context?deadline_ms=90000"),
            Duration::from_secs(60)
        );
    }
}
