//! W3-P4 RECALL FEEDBACK -> FSRS ARM (flags `SUBSTRATE_RECALL_FEEDBACK`,
//! `SUBSTRATE_FSRS`; both default OFF = nothing in this file runs).
//!
//! The SRS (`srs.rs`) has always had a memory model and no live evidence:
//! `Node::record_retrieval` was only called by the lab, so `memory` is `None`
//! on every live row and `demote_low_signal` (which refuses a row with no
//! evidence) can never fire. This module is the missing wire.
//!
//!   1. DELIVERED LEDGER, PER RENDER. When `/context` renders evidence, the
//!      ids that were actually DELIVERED (in the rendered text, in rank order)
//!      are noted in an in-process queue. Only delivered ids count: a candidate
//!      that was ranked but cut by the byte budget was not retrieved by the
//!      reader, and stamping it would be the `recall_fallback.sh` defect
//!      (`node.rs::record_retrieval` doc) all over again. Noting is a `Vec`
//!      push; the request path never writes the store.
//!   2. FOLD. A background thread (and `fold_pending` for tests) drains the
//!      queue under the store lock: one `recall_delivered` ledger row per
//!      render, and -- only with `SUBSTRATE_FSRS=1` -- the FSRS review of every
//!      delivered id into the `srs_memory` side table.
//!   3. EVIDENCE IS A SIDE TABLE, NOT THE NODE ROW. Writing `memory` into
//!      `nodes` would move the change stamp / retrieval-dirty counter on every
//!      recall and churn the served index. The `nodes` table is never written
//!      here. The sleep demote stage overlays `srs_memory` onto the row it
//!      evaluates (see `sleep::demote_pass`).
//!
//! EXEMPT (no evidence recorded, never demoted): core-block heads/candidates
//! (`block`), curated verbatim human wording (`verbatim`), and locked nodes
//! (node lock row or locked namespace). Demotion is additionally refused by
//! every guard already in `Node::demote_low_signal` (no evidence, slow store,
//! chunk, non-ambient, immune core, Phi motif).
//!
//! Grades: delivered rank 1 = Easy, top half = Good, bottom half = Hard
//! (`srs::Grade::from_outcome`). A live render has no ground truth, so no
//! Forgot is ever manufactured here: a node can only lose accessibility by
//! the passage of time since its last delivery, which is read-time decay.

use crate::node::Node;
use crate::srs::{Memory, Params};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock};

pub const FEEDBACK_ENV: &str = "SUBSTRATE_RECALL_FEEDBACK";
pub const FSRS_ENV: &str = "SUBSTRATE_FSRS";
pub const FOLD_SECS_ENV: &str = "SUBSTRATE_RECALL_FEEDBACK_FOLD_SECS";
/// One row per render: key = at (be u64) ++ seq (be u64).
pub const LEDGER: &str = "recall_delivered";
/// One row per node with evidence: key = node id (be u64), value = `srs::Memory` JSON.
pub const MEMORY: &str = "srs_memory";
/// Bound on renders held in memory between folds. Oldest dropped (and counted).
pub const MAX_PENDING: usize = 20_000;
/// Bound on ids taken from one render (a render is <= 32 ids today).
pub const MAX_IDS_PER_RENDER: usize = 64;
/// Delta bound for the fold commit (same as block/supersede/wire saves).
pub const FOLD_MAX_DELTA: usize = 50_000;

fn flag(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}
/// Off on a W3-P6 replica: the replica's single writer is `/ship/apply`, and
/// the primary's evidence rows arrive shipped like any other commit.
pub fn feedback_enabled() -> bool {
    flag(FEEDBACK_ENV) && !crate::ship::is_replica()
}
pub fn fsrs_enabled() -> bool {
    flag(FSRS_ENV)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Delivery {
    pub at: i64,
    /// Delivered ids in render order (rank 1 first).
    pub ids: Vec<u64>,
    /// RECALL-META: session the render was delivered in (session trail rebuild).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

#[derive(Default)]
struct Queue {
    pending: Vec<Delivery>,
    dropped: u64,
    noted: u64,
    folded_renders: u64,
    reviewed: u64,
    exempt: u64,
    seq: u64,
    last_fold_at: i64,
    last_render_at: i64,
    last_error: Option<String>,
}

fn queue() -> &'static Mutex<Queue> {
    static Q: OnceLock<Mutex<Queue>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(Queue::default()))
}

/// Called by `/context` after render. Flag off: returns immediately.
pub fn note_render(ids: &[u64], at: i64) {
    note_render_session(ids, at, None)
}

/// `note_render` with the delivering session (RECALL-META session trail).
pub fn note_render_session(ids: &[u64], at: i64, session: Option<&str>) {
    if !feedback_enabled() || ids.is_empty() {
        return;
    }
    let mut q = queue().lock().unwrap_or_else(|p| p.into_inner());
    if q.pending.len() >= MAX_PENDING {
        q.pending.remove(0);
        q.dropped += 1;
    }
    q.noted += 1;
    q.last_render_at = at;
    q.pending.push(Delivery {
        at,
        ids: ids.iter().copied().take(MAX_IDS_PER_RENDER).collect(),
        session: session.map(str::to_string),
    });
}

/// Locked / curated / core-block: no FSRS evidence, never demoted.
pub fn exempt(store: &Store, n: &Node) -> bool {
    n.block.is_some() || n.verbatim || crate::supersede::is_locked(store, n.id)
}

pub fn memory_of(store: &Store, id: u64) -> Option<Memory> {
    store
        .get_raw(MEMORY, &id.to_be_bytes())
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct FoldReport {
    pub renders: u64,
    pub ledger_rows: u64,
    pub reviewed: u64,
    pub exempt: u64,
    pub missing: u64,
}

/// Apply deliveries: ledger rows always (the caller only gets here with the
/// feedback flag on), FSRS reviews into `srs_memory` iff `fsrs`. STAGED, not
/// committed: the caller commits. Never writes the `nodes` table.
pub fn apply(
    store: &mut Store,
    deliveries: &[Delivery],
    fsrs: bool,
    p: &Params,
) -> crate::store::Result<FoldReport> {
    let mut r = FoldReport::default();
    if deliveries.is_empty() {
        return Ok(r);
    }
    store.ensure_table(LEDGER)?;
    if fsrs {
        store.ensure_table(MEMORY)?;
    }
    let mut seq = {
        let mut q = queue().lock().unwrap_or_else(|e| e.into_inner());
        let s = q.seq;
        q.seq += deliveries.len() as u64;
        s
    };
    for d in deliveries {
        r.renders += 1;
        let mut key = Vec::with_capacity(16);
        key.extend_from_slice(&(d.at.max(0) as u64).to_be_bytes());
        key.extend_from_slice(&seq.to_be_bytes());
        seq += 1;
        store.put_raw(LEDGER, &key, &serde_json::to_vec(d).unwrap_or_default())?;
        r.ledger_rows += 1;
        if !fsrs {
            continue;
        }
        let width = d.ids.len();
        for (i, id) in d.ids.iter().enumerate() {
            let Some(n) = store.get_node(*id)? else {
                r.missing += 1;
                continue;
            };
            if exempt(store, &n) {
                r.exempt += 1;
                continue;
            }
            let g = crate::srs::Grade::from_outcome(Some(i + 1), width);
            let next = match memory_of(store, *id).or(n.memory) {
                None => Memory::first(g, d.at, p),
                Some(m) => m.review(g, d.at, p),
            };
            store.put_raw(
                MEMORY,
                &id.to_be_bytes(),
                &serde_json::to_vec(&next).unwrap_or_default(),
            )?;
            r.reviewed += 1;
        }
    }
    Ok(r)
}

/// Drain the in-process queue into the store and commit. Flag off: no-op.
pub fn fold_pending(store: &Arc<Mutex<Store>>) -> Result<FoldReport, String> {
    if !feedback_enabled() {
        return Ok(FoldReport::default());
    }
    let batch: Vec<Delivery> = {
        let mut q = queue().lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut q.pending)
    };
    if batch.is_empty() {
        return Ok(FoldReport::default());
    }
    let res = {
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        // STORE-GROWTH: a full commit() re-appends the WHOLE live
        // directory (61 MiB on the 1.56M-key canon once paths/edges landed) for
        // a handful of ledger/srs rows -- that was ~40-60 MiB/min of dead pages
        // on live. A delta commit appends only the cumulative changed entries
        // (same ack point; falls back to a full commit past FOLD_MAX_DELTA).
        apply(&mut s, &batch, fsrs_enabled(), &Params::default()).and_then(|r| {
            let c = s.commit_delta(FOLD_MAX_DELTA);
            if c.is_err() {
                let _ = s.discard_staged();
            }
            c.map(|_| r)
        })
    };
    let mut q = queue().lock().unwrap_or_else(|e| e.into_inner());
    q.last_fold_at = crate::supersede::now_secs();
    match res {
        Ok(r) => {
            q.folded_renders += r.renders;
            q.reviewed += r.reviewed;
            q.exempt += r.exempt;
            q.last_error = None;
            Ok(r)
        }
        Err(e) => {
            // Evidence is not worth a retry storm: the batch is dropped and counted.
            q.dropped += batch.len() as u64;
            q.last_error = Some(e.to_string());
            Err(e.to_string())
        }
    }
}

/// Start the folder thread once (flag off: never). Called lazily from `/context`.
pub fn ensure_folder(store: &Arc<Mutex<Store>>) {
    if !feedback_enabled() {
        return;
    }
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    let st = Arc::clone(store);
    let secs: u64 = std::env::var(FOLD_SECS_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
        .clamp(5, 3600);
    let _ = std::thread::Builder::new()
        .name("recall-feedback-fold".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            if let Err(e) = fold_pending(&st) {
                eprintln!("augmem: recall feedback fold failed (batch dropped): {e}");
            }
        });
}

/// `GET /feedback/status[?id=N]`.
pub fn status(store: &Arc<Mutex<Store>>, path: &str) -> (u16, serde_json::Value) {
    let q = queue().lock().unwrap_or_else(|e| e.into_inner());
    let mut v = serde_json::json!({
        "recall_feedback": feedback_enabled(), "fsrs": fsrs_enabled(),
        "pending": q.pending.len(), "noted": q.noted, "dropped": q.dropped,
        "folded_renders": q.folded_renders, "reviewed": q.reviewed, "exempt": q.exempt,
        "last_fold_at": q.last_fold_at, "last_render_at": q.last_render_at, "last_error": q.last_error,
    });
    drop(q);
    let id = path
        .split('?')
        .nth(1)
        .and_then(|qs| qs.split('&').find_map(|p| p.strip_prefix("id=")))
        .and_then(|v| v.parse::<u64>().ok());
    if let Some(id) = id {
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        v["id"] = serde_json::json!(id);
        v["memory"] = serde_json::to_value(memory_of(&s, id)).unwrap_or_default();
    }
    (200, v)
}

pub const SLEEP_ROUTE_ENV: &str = "SUBSTRATE_SLEEP_ROUTE";
pub fn sleep_route_enabled() -> bool {
    flag(SLEEP_ROUTE_ENV)
}

/// `POST /sleep/run?dry_run=0|1&budget_ms=N` (route exists only with
/// `SUBSTRATE_SLEEP_ROUTE=1`). What `substrate-sleep.timer` calls: ONE
/// `standby-safe` cycle in-process under the engine's own store lock (the
/// single writer), after folding pending feedback. `dry_run` defaults to 1;
/// a write run needs `dry_run=0` and is refused (403) on a W3-P6 replica,
/// whose nodes only ever change by shipped primary commits. The `full`
/// profile is never reachable over HTTP.
pub fn sleep_route(store: &Arc<Mutex<Store>>, path: &str) -> (u16, serde_json::Value) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    let qs = path.split('?').nth(1).unwrap_or("");
    let get = |k: &str| {
        qs.split('&')
            .find_map(|p| p.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
    };
    if get("profile").is_some_and(|p| p != "standby-safe") {
        return (
            400,
            serde_json::json!({"error": "only profile=standby-safe is served over HTTP"}),
        );
    }
    let dry_run = get("dry_run") != Some("0");
    if !dry_run && crate::ship::is_replica() {
        return (
            403,
            serde_json::json!({"error": "a replica never runs a writing sleep; its nodes change only by shipped primary commits (use dry_run=1)"}),
        );
    }
    let budget: u64 = get("budget_ms")
        .and_then(|v| v.parse().ok())
        .unwrap_or(crate::sleep::DEFAULT_BUDGET_MS)
        .clamp(1_000, 600_000);
    if RUNNING.swap(true, Ordering::AcqRel) {
        return (
            409,
            serde_json::json!({"error": "a sleep cycle is already running (skip-if-running)"}),
        );
    }
    let fold = if dry_run {
        None
    } else {
        Some(fold_pending(store))
    };
    let res = {
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        let _ = s.refresh();
        let mut sched = crate::sleep::SleepScheduler::with_profile(
            budget,
            crate::sleep::SleepProfile::StandbySafe,
            dry_run,
        );
        sched.run_cycle(&mut s, crate::supersede::now_secs())
    };
    RUNNING.store(false, Ordering::Release);
    match res {
        Ok(r) => (
            200,
            serde_json::json!({"report": r, "fsrs": fsrs_enabled(), "fold": fold.map(|f| f.map(|x| serde_json::to_value(x).unwrap_or_default()))}),
        ),
        Err(e) => (500, serde_json::json!({"error": e.to_string()})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Class, MemType, Reach};

    const T0: i64 = 1_800_000_000;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("recall-feedback-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }
    fn ep(id: u64, ns: &str) -> Node {
        let mut n = Node::new(
            id,
            format!("ep {id}"),
            format!("episode body {id}"),
            ns,
            Class::Memory,
            "agent:test",
            T0 - 86_400,
        );
        n.mem_type = MemType::Episodic;
        n
    }

    #[test]
    fn delivered_nodes_get_fsrs_memory_and_nodes_table_is_untouched() {
        let dir = scratch("populate");
        let mut st = Store::open(&dir, 1).unwrap();
        for id in 1..=4 {
            st.put_node(&ep(id, "project/t")).unwrap();
        }
        st.commit().unwrap();
        let before: Vec<Vec<u8>> = (1..=4)
            .map(|i| {
                st.get_raw("nodes", &(i as u64).to_be_bytes())
                    .unwrap()
                    .unwrap()
            })
            .collect();
        let dirty = st.retrieval_dirty();
        let d = vec![Delivery {
            at: T0,
            ids: vec![3, 1, 2],
            session: None,
        }];
        let r = apply(&mut st, &d, true, &Params::default()).unwrap();
        st.commit().unwrap();
        assert_eq!((r.renders, r.ledger_rows, r.reviewed), (1, 1, 3));
        let m3 = memory_of(&st, 3).expect("rank 1 has memory");
        assert_eq!(m3.reps, 1);
        assert_eq!(m3.last_review_at, T0);
        assert!(memory_of(&st, 1).is_some() && memory_of(&st, 2).is_some());
        assert!(
            memory_of(&st, 4).is_none(),
            "an undelivered node gets no evidence"
        );
        // rank 1 = Easy has the highest initial stability.
        assert!(m3.stability > memory_of(&st, 2).unwrap().stability);
        let after: Vec<Vec<u8>> = (1..=4)
            .map(|i| {
                st.get_raw("nodes", &(i as u64).to_be_bytes())
                    .unwrap()
                    .unwrap()
            })
            .collect();
        assert_eq!(before, after, "feedback never writes the nodes table");
        // The commit moves the change stamp (every commit does); what must not move is the
        // retrieval-dirty counter that forces a served-index rebuild under SUBSTRATE_INDEX_EQUIV=1.
        assert_eq!(st.retrieval_dirty(), dirty);
        // A second delivery is a review, not a reset.
        apply(
            &mut st,
            &[Delivery {
                at: T0 + 86_400,
                ids: vec![3],
                session: None,
            }],
            true,
            &Params::default(),
        )
        .unwrap();
        st.commit().unwrap();
        assert_eq!(memory_of(&st, 3).unwrap().reps, 2);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fold_commit_is_a_delta_not_a_full_directory() {
        // Exercise the production queue/commit path, not a mirrored delta call.
        struct Restore {
            env: Vec<(String, Option<String>)>,
            queue: Option<Queue>,
        }
        impl Drop for Restore {
            fn drop(&mut self) {
                for (k, v) in &self.env {
                    match v {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    };
                }
                *queue().lock().unwrap() = self.queue.take().unwrap();
            }
        }
        let saved = std::mem::take(&mut *queue().lock().unwrap());
        let _restore = Restore {
            env: [FEEDBACK_ENV, FSRS_ENV, crate::ship::ROLE_ENV]
                .iter()
                .map(|k| (k.to_string(), std::env::var(k).ok()))
                .collect(),
            queue: Some(saved),
        };
        std::env::set_var(FEEDBACK_ENV, "1");
        std::env::set_var(FSRS_ENV, "1");
        std::env::remove_var(crate::ship::ROLE_ENV);
        // A store with many keys: a full commit re-appends every directory
        // entry; the fold must append only what it changed.
        let dir = scratch("fold-delta");
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = Store::open_native(&dir).unwrap();
        for id in 1..=3u64 {
            st.put_node(&ep(id, "project/t")).unwrap();
        }
        // Many tiny keys = a large directory, like the paths tables on live.
        st.ensure_table("filler").unwrap();
        for i in 0..60_000u64 {
            st.put_raw("filler", &i.to_be_bytes(), b"f").unwrap();
        }
        st.commit().unwrap();
        let file = dir.join("store.mdbx");
        let sz = |f: &std::path::Path| std::fs::metadata(f).unwrap().len();
        let before = sz(&file);
        st.put_raw(LEDGER, b"probe", b"x").unwrap();
        st.commit().unwrap();
        let full_cost = sz(&file) - before;
        let store = Arc::new(Mutex::new(st));
        let mut grown = 0u64;
        for k in 0..5i64 {
            let b = sz(&file);
            queue().lock().unwrap().pending.push(Delivery {
                at: T0 + k,
                ids: vec![1, 2, 3],
                session: None,
            });
            let report = fold_pending(&store).unwrap();
            assert_eq!(report.renders, 1);
            assert_eq!(report.reviewed, 3);
            grown += sz(&file) - b;
        }
        assert!(
            grown < full_cost,
            "5 delta folds ({grown} B) must cost less than ONE full commit ({full_cost} B)"
        );
        let st = store.lock().unwrap();
        assert_eq!(memory_of(&st, 1).unwrap().reps, 5);
        drop(st);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fsrs_off_writes_ledger_only() {
        let dir = scratch("ledger-only");
        let mut st = Store::open(&dir, 1).unwrap();
        st.put_node(&ep(1, "project/t")).unwrap();
        st.commit().unwrap();
        let r = apply(
            &mut st,
            &[Delivery {
                at: T0,
                ids: vec![1],
                session: None,
            }],
            false,
            &Params::default(),
        )
        .unwrap();
        st.commit().unwrap();
        assert_eq!((r.ledger_rows, r.reviewed), (1, 0));
        assert!(memory_of(&st, 1).is_none());
        let mut rows = 0;
        st.for_each_raw(LEDGER, &mut |_, _| {
            rows += 1;
            true
        })
        .unwrap();
        assert_eq!(rows, 1);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn locked_curated_and_core_block_nodes_get_no_evidence() {
        let dir = scratch("exempt");
        let mut st = Store::open(&dir, 1).unwrap();
        let mut blk = ep(1, "project/t");
        blk.block = Some(crate::node::BlockMeta {
            label: "core".into(),
            limit_chars: 2000,
            read_only: false,
            owner_scope: "project/t".into(),
        });
        let mut cur = ep(2, "project/t");
        cur.verbatim = true;
        let locked = ep(3, "project/t");
        let plain = ep(4, "project/t");
        for n in [&blk, &cur, &locked, &plain] {
            st.put_node(n).unwrap();
        }
        st.ensure_table(crate::supersede::LOCKS).unwrap();
        st.put_raw(crate::supersede::LOCKS, &3u64.to_be_bytes(), b"{}")
            .unwrap();
        st.commit().unwrap();
        let r = apply(
            &mut st,
            &[Delivery {
                at: T0,
                ids: vec![1, 2, 3, 4],
                session: None,
            }],
            true,
            &Params::default(),
        )
        .unwrap();
        st.commit().unwrap();
        assert_eq!((r.reviewed, r.exempt), (1, 3));
        for id in 1..=3 {
            assert!(
                memory_of(&st, id).is_none(),
                "exempt node {id} got evidence"
            );
        }
        assert!(memory_of(&st, 4).is_some());
        assert_eq!(st.get_node(4).unwrap().unwrap().reach, Reach::Ambient);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn note_render_is_a_noop_with_the_flag_off() {
        // The env flag is process-global; this test only asserts the off path.
        if feedback_enabled() {
            return;
        }
        let before = queue().lock().unwrap().noted;
        note_render(&[1, 2, 3], T0);
        assert_eq!(queue().lock().unwrap().noted, before);
    }
}
