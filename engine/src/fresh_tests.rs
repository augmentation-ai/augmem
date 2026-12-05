//! Freshness-ledger tests. wire.rs declares this module:
//!     #[cfg(test)] #[path = "fresh_tests.rs"] mod fresh_tests;
//! so `use super::*` sees wire's private items, and `use super::fresh_ledger::*` the freshness ledger.
//!
//! Plain #[test], temp-dir fixtures (the same Store::open_native / Index::build / Arc<RwLock<Option<Served>>> pattern the
//! existing wire.rs tests use), no encoder, no sockets except the one hangup case. Serialised among themselves by SERIAL.
//! Other wire.rs tests flip SUBSTRATE_INDEX_EQUIV without a lock; these tests are written to hold in both modes, but
//! `cargo test -- --test-threads=1` is the safe way to run them.
//!
//! Requirement map
//!   write during rebuild -> visible after rebuild, no further writes ..... write_during_rebuild_is_visible_once_the_swap_lands
//!                                                                           dropped_trigger_is_remembered_and_replayed_after_the_rebuild_ends
//!   single write visible within bounded time ............................. single_write_is_visible_within_bounded_time_without_a_rebuild
//!                                                                           holes_and_ineligible_rows_do_not_pin_the_tail
//!                                                                           refused_row_blocks_the_tail_is_reported_and_a_rebuild_clears_it
//!   min_stamp wait: fresh result or stale flag ........................... min_stamp_wait_returns_fresh_or_flags_stale
//!                                                                           min_stamp_wait_ends_at_client_hangup
//!   stamps monotonic across restart ...................................... stamps_are_monotonic_across_restart
//!   ledger bookkeeping ................................................... ledger_is_voided_by_a_new_snapshot

use super::fresh_ledger::*;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

struct Fx {
    dir: std::path::PathBuf,
    store: Arc<Mutex<Store>>,
    idx: Arc<RwLock<Option<Served>>>,
    /// snapshot stamp of the initial served index
    s0: u64,
}

impl Drop for Fx {
    fn drop(&mut self) {
        *self.idx.write().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn node(id: u64, title: &str, content: &str) -> crate::node::Node {
    crate::node::Node::new(
        id,
        title,
        content,
        "project/l20",
        crate::node::Class::Memory,
        "test",
        2,
    )
}

/// A one-node native store, indexed, installed as the served index at the store's current stamp.
fn fixture(tag: &str) -> Fx {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("l20-{tag}-{}-{nanos}", std::process::id()));
    let mut st = Store::open_native(&dir).unwrap();
    st.put_node(&node(1, "seed", "seedrecordalpha")).unwrap();
    st.commit().unwrap();
    let s0 = st.change_stamp().unwrap();
    let ix = crate::index::Index::build(&st).unwrap();
    equiv_installed(st.retrieval_dirty());
    let store = Arc::new(Mutex::new(st));
    let idx = Arc::new(RwLock::new(Some((s0, ix))));
    Fx {
        dir,
        store,
        idx,
        s0,
    }
}

/// A commit that adds no rows (what a recall-feedback fold, a ledger write or a foreign tag does): the store stamp moves,
/// so /save's exact `served_stamp == pre_stamp` fast path can no longer fire.
fn maintenance_commit(fx: &Fx) {
    let mut s = fx.store.lock().unwrap();
    s.put_raw("meta", b"l20-maintenance", b"x").unwrap();
    s.commit().unwrap();
}

/// The store half of /save (alloc, put_node, commit_delta) without the encoder. Returns (id, commit stamp): the stamp the
/// /save response now reports as `commit_stamp`.
fn save(fx: &Fx, content: &str) -> (u64, u64) {
    let mut s = fx.store.lock().unwrap();
    let _ = s.refresh();
    let id = s.alloc_ids(1);
    s.put_node(&node(id, "saved", content)).unwrap();
    s.commit_delta(MAX_DELTA_ENTRIES).unwrap();
    (id, s.change_stamp().unwrap())
}

fn df(fx: &Fx, term: &str) -> usize {
    fx.idx
        .read()
        .unwrap()
        .as_ref()
        .map(|(_, ix)| ix.term_df(term))
        .unwrap_or(0)
}

fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
    let until = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < until {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    f()
}

// ------------------------------------------------------------------------------------------ write during rebuild

/// The window the pre-L20 code left open: a rebuild indexes a snapshot, a /save commits while it runs, the swap installs the
/// OLDER snapshot. Before L20 the row stayed invisible until a /query happened to run the tail catch-up (best effort) or
/// another rebuild finished. Now the worker runs the same catch-up right after the install; the test performs exactly that
/// sequence (install, then catch_up_recent_nodes) and asserts no further write and no query is needed.
#[test]
fn write_during_rebuild_is_visible_once_the_swap_lands() {
    let _g = serial();
    let fx = fixture("during");
    maintenance_commit(&fx);
    let (stamp_a, ix_a) = {
        let g = fx.store.lock().unwrap();
        (
            g.change_stamp().unwrap(),
            crate::index::Index::build(&g).unwrap(),
        ) // the snapshot the "rebuild" indexed
    };
    assert!(stamp_a > fx.s0);
    let (_id, s2) = save(&fx, "duringrebuildtoken"); // committed while that build was running
    assert!(s2 > stamp_a);
    assert!(
        install_refreshed_index(&fx.idx, stamp_a, ix_a),
        "the swap lands: an older snapshot than the store"
    );
    assert_eq!(
        df(&fx, "duringrebuildtoken"),
        0,
        "the swapped-in snapshot predates the row"
    );
    assert!(!visible_through(&fx.idx, s2));
    catch_up_recent_nodes(&fx.store, &fx.idx); // what the refresh worker now runs right after a successful install
    assert_eq!(
        df(&fx, "duringrebuildtoken"),
        1,
        "visible with no further write and no query"
    );
    assert!(visible_through(&fx.idx, s2));
    assert_eq!(
        served_now(&fx.idx),
        Some(stamp_a),
        "the snapshot stamp keeps meaning 'exact image': it did not move"
    );
}

/// The lost wakeup: a refresh trigger that arrives while a rebuild is in flight used to be dropped (rebuilding.load early
/// return, or a lost compare-and-swap) and nothing ever re-checked after the build ended. Now it is remembered and the pump
/// replays it when the gate opens.
#[test]
fn dropped_trigger_is_remembered_and_replayed_after_the_rebuild_ends() {
    // The supervisor is process-global and a prior route test can leave its
    // background pump alive. Exercise this single-runtime invariant in a fresh
    // process, where another fixture cannot consume its remembered trigger.
    if std::env::var("AUGMEM_FRESH_REPLAY_CHILD").as_deref() != Ok("1") {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "wire::fresh_tests::dropped_trigger_is_remembered_and_replayed_after_the_rebuild_ends", "--nocapture"])
            .env("AUGMEM_FRESH_REPLAY_CHILD", "1")
            .output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let _g = serial();
    let fx = fixture("replay");
    let (_id, s1) = save(&fx, "replaytokenomega");
    assert_ne!(s1, fx.s0);
    let gate = Arc::new(AtomicBool::new(true)); // a rebuild is "in flight"
    trigger_refresh(&fx.store, &fx.idx, &gate, false); // dropped by the gate before L20
    assert!(
        refresh_wanted(),
        "the dropped trigger is remembered, not lost"
    );
    assert_eq!(
        served_now(&fx.idx),
        Some(fx.s0),
        "nothing was rebuilt while the gate was closed"
    );
    // a tick while the build is still running must leave the memory queued
    supervisor_tick(&fx.store, &fx.idx, &gate);
    assert!(
        refresh_wanted(),
        "a tick during the build does not consume the remembered trigger"
    );
    gate.store(false, Ordering::Release); // the build ends (RebuildReset does this, then fresh_poke())
    supervisor_tick(&fx.store, &fx.idx, &gate); // the pump replays the trigger
    assert!(
        wait_until(30_000, || !gate.load(Ordering::Acquire)
            && index_current_now(Some(s1), served_now(&fx.idx))),
        "served index reached the store stamp {s1} without another write"
    );
    assert_eq!(df(&fx, "replaytokenomega"), 1);
}

// ------------------------------------------------------------------------------------------ single write, bounded time

/// The 20803/20807 shape: the served snapshot is behind the store before the save (maintenance commit), so the exact-stamp
/// fast path cannot fire. The tail catch-up (what /save now runs after releasing the store lock, and what the pump runs
/// every tick) makes the row searchable at once, and the ledger says so.
#[test]
fn single_write_is_visible_within_bounded_time_without_a_rebuild() {
    let _g = serial();
    let fx = fixture("single");
    maintenance_commit(&fx);
    let (_id, s1) = save(&fx, "singletokenbeta");
    assert!(
        !visible_through(&fx.idx, s1),
        "committed but not yet searchable"
    );
    let t0 = Instant::now();
    catch_up_recent_nodes(&fx.store, &fx.idx);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "bounded: {:?}",
        t0.elapsed()
    );
    assert!(visible_through(&fx.idx, s1));
    assert_eq!(df(&fx, "singletokenbeta"), 1);
    assert_eq!(
        served_now(&fx.idx),
        Some(fx.s0),
        "snapshot stamp unchanged: visibility is not exactness"
    );
    let j = freshness_json(
        &fx.idx,
        Some(s1),
        served_now(&fx.idx),
        false,
        &FreshWait::none(),
    );
    assert_eq!(j["caught_up"], true, "{j}");
    assert_eq!(j["index_exact"], false, "{j}");
    assert_eq!(j["visible_stamp"], s1, "{j}");
    assert_eq!(j["stale"], false, "{j}");
}

/// Pre-L20 the non-EQUIV tail scanned max_unit_id+1..+256 on every call and never moved past an id that was not appended:
/// 256 holes (or deleted rows, or rows Index::build skips) made every later row unreachable until a full rebuild. The
/// cursor advances over them, 256 ids per call, and skips non-live rows exactly as Index::build does.
#[test]
fn holes_and_ineligible_rows_do_not_pin_the_tail() {
    let _g = serial();
    let fx = fixture("holes");
    {
        let mut s = fx.store.lock().unwrap();
        let first = s.alloc_ids(300); // ids 2..=301 reserved and never written: more than the old 256 window
        assert_eq!(first, 2);
        let mut dead = node(302, "dead", "deadrecordgamma");
        dead.valid_to = Some(1); // not live: index_eligible is false, Index::build skips it
        s.put_node(&dead).unwrap();
        s.put_node(&node(303, "live", "holetokendelta")).unwrap();
        s.commit_delta(MAX_DELTA_ENTRIES).unwrap();
    }
    let s1 = fx.store.lock().unwrap().change_stamp().unwrap();
    let mut calls = 0;
    while !visible_through(&fx.idx, s1) {
        catch_up_recent_nodes(&fx.store, &fx.idx);
        calls += 1;
        assert!(
            calls <= 4,
            "the tail is pinned behind the holes after {calls} calls"
        );
    }
    assert_eq!(df(&fx, "holetokendelta"), 1);
    assert_eq!(
        df(&fx, "deadrecordgamma"),
        0,
        "non-live row skipped exactly as a full build skips it"
    );
}

/// A live chunk row is something the append path REFUSES (a rebuild indexes it with a different unit layout). The tail must
/// stop there (append == rebuild is preserved), say so (catchup_blocked_at), keep every later row invisible and flagged
/// stale, and the pump must start a rebuild (debounced) that clears it. Without the pump this state lasted until a query.
#[test]
fn refused_row_blocks_the_tail_is_reported_and_a_rebuild_clears_it() {
    let _g = serial();
    std::env::set_var("SUBSTRATE_FRESH_REBUILD_MIN_S", "0");
    let fx = fixture("blocked");
    {
        let mut s = fx.store.lock().unwrap();
        let mut chunk = node(2, "chunk", "chunkrecordepsilon");
        chunk.parent = Some(1);
        s.put_node(&chunk).unwrap();
        s.put_node(&node(3, "after", "behindthechunktoken"))
            .unwrap();
        s.commit_delta(MAX_DELTA_ENTRIES).unwrap();
    }
    let s1 = fx.store.lock().unwrap().change_stamp().unwrap();
    catch_up_recent_nodes(&fx.store, &fx.idx);
    assert!(!visible_through(&fx.idx, s1));
    assert_eq!(ledger_read(&fx.idx, fx.s0).blocked_at, Some(2));
    assert_eq!(df(&fx, "behindthechunktoken"), 0);
    let w = FreshWait {
        min_stamp: Some(s1),
        waited_ms: 0,
        outcome: "capped",
    };
    let j = freshness_json(&fx.idx, Some(s1), Some(fx.s0), false, &w);
    assert_eq!(j["stale"], true, "{j}");
    assert_eq!(j["min_stamp_met"], false, "{j}");
    assert_eq!(j["catchup_blocked_at"], 2, "{j}");
    let gate = Arc::new(AtomicBool::new(false));
    supervisor_tick(&fx.store, &fx.idx, &gate); // blocked tail -> debounced rebuild, no query involved
    assert!(
        wait_until(30_000, || !gate.load(Ordering::Acquire)
            && visible_through(&fx.idx, s1)),
        "the rebuild installed and made the blocked rows visible"
    );
    assert_eq!(df(&fx, "behindthechunktoken"), 1);
    let now_served = served_now(&fx.idx).expect("an index is installed");
    assert!(ledger_read(&fx.idx, now_served).blocked_at.is_none());
}

// ------------------------------------------------------------------------------------------ min_stamp wait

#[test]
fn min_stamp_wait_returns_fresh_or_flags_stale() {
    let _g = serial();
    let fx = fixture("minstamp");
    maintenance_commit(&fx);
    let (_id, s1) = save(&fx, "minstamptokenzeta");
    // reachable: the wait runs the tail catch-up and ends as soon as the row is searchable
    let w = await_min_stamp(&fx.store, &fx.idx, Some(s1), Some(1000), None);
    assert_eq!(w.outcome, "met");
    assert!(w.waited_ms < 1000, "{}", w.waited_ms);
    let j = freshness_json(&fx.idx, Some(s1), served_now(&fx.idx), false, &w);
    assert_eq!(j["min_stamp_met"], true, "{j}");
    assert_eq!(j["stale"], false, "{j}");
    assert_eq!(df(&fx, "minstamptokenzeta"), 1);
    // unreachable: capped, flagged stale, returns (never an error)
    let t = Instant::now();
    let w2 = await_min_stamp(&fx.store, &fx.idx, Some(s1 + 1_000_000), Some(150), None);
    assert_eq!(w2.outcome, "capped");
    assert!(
        t.elapsed() >= Duration::from_millis(140) && t.elapsed() < Duration::from_secs(3),
        "{:?}",
        t.elapsed()
    );
    let j2 = freshness_json(&fx.idx, Some(s1), served_now(&fx.idx), false, &w2);
    assert_eq!(j2["min_stamp_met"], false, "{j2}");
    assert_eq!(j2["stale"], true, "{j2}");
    // no min_stamp: no wait at all
    let t = Instant::now();
    let w3 = await_min_stamp(&fx.store, &fx.idx, None, None, None);
    assert_eq!(w3.outcome, "not_requested");
    assert!(t.elapsed() < Duration::from_millis(50));
    // the request budget bounds the wait (a quarter of what is left)
    let w4 = await_min_stamp(
        &fx.store,
        &fx.idx,
        Some(s1 + 1_000_000),
        Some(10_000),
        Some(Duration::from_millis(40)),
    );
    assert!(w4.waited_ms < 500, "{}", w4.waited_ms);
    assert_eq!(w4.outcome, "capped");
}

/// Same real-socket pattern as await_returns_at_once_when_the_real_client_socket_hangs_up in wire.rs.
#[test]
fn min_stamp_wait_ends_at_client_hangup() {
    use std::io::{Read, Write};
    let _g = serial();
    let fx = fixture("hangup");
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cli = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut srv, _) = l.accept().unwrap();
    let _scope = hangup::install(&srv);
    cli.write_all(b"GET /query?q=x HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = [0u8; 64];
    let _ = srv.read(&mut buf).unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(cli);
    });
    let t = Instant::now();
    let w = await_min_stamp(&fx.store, &fx.idx, Some(u64::MAX / 2), Some(20_000), None);
    assert_eq!(w.outcome, "client_gone", "after {:?}", t.elapsed());
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "hangup must end the wait, took {:?}",
        t.elapsed()
    );
    closer.join().unwrap();
}

// ------------------------------------------------------------------------------------------ stamps across restart

/// The /save response's commit_stamp, and every min_stamp a caller keeps, assume change_stamp never goes backwards over a
/// process restart. Reopen the same directory three times, committing through both commit() and commit_delta().
#[test]
fn stamps_are_monotonic_across_restart() {
    let _g = serial();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("l20-restart-{}-{nanos}", std::process::id()));
    let mut last = 0u64;
    for round in 0..3u64 {
        let mut st = Store::open_native(&dir).unwrap();
        let opened = st.change_stamp().unwrap();
        assert!(
            opened >= last,
            "round {round}: reopened at stamp {opened}, previous process ended at {last}"
        );
        let id = st.alloc_ids(1);
        st.put_node(&node(id, "restart", &format!("restarttoken{round}")))
            .unwrap();
        if round % 2 == 0 {
            st.commit().unwrap();
        } else {
            st.commit_delta(MAX_DELTA_ENTRIES).unwrap();
        }
        let after = st.change_stamp().unwrap();
        assert!(
            after > opened,
            "round {round}: a commit must move the stamp ({opened} -> {after})"
        );
        last = after;
        drop(st);
    }
    let st = Store::open_native(&dir).unwrap();
    assert!(st.change_stamp().unwrap() >= last);
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------------------------------ ledger bookkeeping

#[test]
fn ledger_is_voided_by_a_new_snapshot() {
    let _g = serial();
    let fx = fixture("void");
    maintenance_commit(&fx);
    let (_id, s1) = save(&fx, "voidtokeneta");
    catch_up_recent_nodes(&fx.store, &fx.idx);
    assert!(visible_through(&fx.idx, s1));
    assert!(ledger_read(&fx.idx, fx.s0).visible >= s1);
    let ix = {
        let g = fx.store.lock().unwrap();
        crate::index::Index::build(&g).unwrap()
    };
    assert!(install_refreshed_index(&fx.idx, s1, ix));
    assert_eq!(served_now(&fx.idx), Some(s1));
    let l = ledger_read(&fx.idx, s1);
    assert_eq!(
        (l.visible, l.blocked_at),
        (s1, None),
        "a record for the old snapshot is never reused for the new one"
    );
    let j = freshness_json(&fx.idx, Some(s1), Some(s1), false, &FreshWait::none());
    assert_eq!(j["index_exact"], true, "{j}");
    assert_eq!(j["caught_up"], true, "{j}");
}

#[test]
fn ledger_never_transfers_visibility_to_another_index_lifetime() {
    let _g = serial();
    let fx = fixture("lifetime");
    for round in 0..128 {
        let ix = crate::index::Index::build(&fx.store.lock().unwrap()).unwrap();
        let instance = ix.instance_id();
        let idx = Arc::new(RwLock::new(Some((fx.s0, ix))));
        assert_eq!(
            ledger_read(&idx, fx.s0).visible,
            fx.s0,
            "round {round} inherited another index ledger"
        );
        ledger_publish(&idx, instance, fx.s0, Some(10_000), None, Some(100));
        assert_eq!(ledger_read(&idx, fx.s0).visible, 10_000);
    }
}

#[test]
fn explicit_zero_disables_supervisor_despite_default() {
    let _g = serial();
    let old = std::env::var_os("SUBSTRATE_FRESH_PUMP_MS");
    std::env::set_var("SUBSTRATE_FRESH_PUMP_MS", "0");
    assert_eq!(fresh_pump_ms(), 0);
    match old {
        Some(v) => std::env::set_var("SUBSTRATE_FRESH_PUMP_MS", v),
        None => std::env::remove_var("SUBSTRATE_FRESH_PUMP_MS"),
    }
}

#[test]
fn gated_context_cancellation_ends_freshness_wait_without_thread_local_socket() {
    let _g = serial();
    let fx = fixture("context-cancel");
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let worker = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        flag.store(true, Ordering::Release);
    });
    let start = Instant::now();
    let w = await_min_stamp_with(
        &fx.store,
        &fx.idx,
        Some(u64::MAX / 2),
        Some(1000),
        None,
        &|| cancelled.load(Ordering::Acquire),
    );
    assert_eq!(w.outcome, "client_gone");
    assert!(start.elapsed() < Duration::from_millis(500));
    worker.join().unwrap();
}
