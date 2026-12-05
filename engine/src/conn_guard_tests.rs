//! Tests for conn_guard.rs and the connection handling in wire.rs / hangup.rs.
//!
//! conn_guard.rs declares this module with #[cfg(test)] #[path = ...] mod tests.
//! Plain #[test] on std threads and real loopback sockets (the engine has no async runtime). Run:
//!     cargo test --lib conn_guard -- --test-threads=1
//! --test-threads=1 is required for the same reason the hangup regression tests in wire.rs need it:
//! ACTIVE_CONNS, the watchdog registry and /proc/net/tcp are process-wide.
//!
//! "Socket released" is asserted from the engine's own bookkeeping where it exists: wire.rs
//! ACTIVE_CONNS (ConnSlot count) and conn_guard::live() (watchdog registry), plus /proc/net/tcp
//! state 08 (CLOSE_WAIT) on the server port, the in-process equivalent of ss -tan state close-wait
//! '( sport = :PORT )' (operators: use the ss form against :7510). Not covered (needs the encoder
//! and a real era): the real /save route end to end. T12 drives the same store critical section
//! (receipt check, alloc_ids, put_node, receipt put_raw, commit under one store.lock()) under the
//! same guard layer. Guards returned by lock_store / read_idx borrow their lock, so every test
//! drops them before it drops the Arc.
use super::super::{
    install_refreshed_index_with, refresh_if_stale_mode, spawn_conn_with, ConnSlot, Served,
    ACTIVE_CONNS, REFRESH_SLOW,
};
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

static SERIAL: Mutex<()> = Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (s, _) = l.accept().unwrap();
    (s, c)
}

fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    f()
}

/// /proc/net/tcp state codes of every socket whose LOCAL port is `port` (08 = CLOSE_WAIT, 09 = LAST_ACK, 0A = LISTEN).
fn states_on(port: u16) -> Vec<String> {
    std::fs::read_to_string("/proc/net/tcp")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let p = f
                .get(1)
                .and_then(|a| a.rsplit(':').next())
                .and_then(|p| u16::from_str_radix(p, 16).ok());
            if f.len() > 3 && p == Some(port) {
                Some(f[3].to_string())
            } else {
                None
            }
        })
        .collect()
}
fn close_wait_on(port: u16) -> usize {
    states_on(port)
        .iter()
        .filter(|s| s.as_str() == "08")
        .count()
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

fn small_store(tag: &str) -> (std::path::PathBuf, Store) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("l14-{tag}-{}-{nanos}", std::process::id()));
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

/// Another thread takes `lock` and keeps it for `hold_ms`; returns once it HAS the lock.
fn hold_store(store: &Arc<Mutex<Store>>, hold_ms: u64) -> std::thread::JoinHandle<()> {
    let s2 = Arc::clone(store);
    let (tx, rx) = std::sync::mpsc::channel();
    let h = std::thread::spawn(move || {
        let g = s2.lock().unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(hold_ms));
        drop(g);
    });
    rx.recv().unwrap();
    h
}

/// A real connection handler (spawn_conn_with: holds a ConnSlot, gets the Closer) that does what handle() does first
/// (hangup::install, register with the watchdog, consume the request) and then PARKS somewhere that never looks at the
/// socket, like a /query blocked in a lock. When released it writes "ok" and returns.
struct Parked {
    port: u16,
    park: Arc<AtomicBool>,
    up: Arc<AtomicBool>,
    acceptor: Option<std::thread::JoinHandle<()>>,
}
fn parked_handler(first_probe_ms: u64) -> (Parked, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let park = Arc::new(AtomicBool::new(true));
    let up = Arc::new(AtomicBool::new(false));
    let (p2, u2) = (Arc::clone(&park), Arc::clone(&up));
    let acceptor = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        spawn_conn_with(
            s,
            ConnSlot::acquire_with(usize::MAX),
            usize::MAX,
            move |mut s| {
                let _scope = hangup::install(&s);
                let _watch = register_current();
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf);
                // A real handler's first checkpoint probes at once; that classifies a FIN right behind the request as a
                // half-close (M8). first_probe_ms = 0 models a handler that parked before its first checkpoint.
                let t = Instant::now();
                while t.elapsed() < Duration::from_millis(first_probe_ms) {
                    let _ = hangup::current_gone();
                    std::thread::sleep(Duration::from_millis(1));
                }
                u2.store(true, Ordering::SeqCst);
                while p2.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = s.write_all(b"ok");
                Ok(())
            },
        );
    });
    let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    (
        Parked {
            port,
            park,
            up,
            acceptor: Some(acceptor),
        },
        c,
    )
}
impl Parked {
    fn finish(mut self) {
        self.park.store(false, Ordering::SeqCst);
        self.acceptor.take().unwrap().join().unwrap();
    }
}

// ---- T1 -------------------------------------------------------------------------------------------------------

#[test]
fn t1_poll_zero_cap_is_one_try_and_gone_ends_the_wait_early() {
    let t = Instant::now();
    let r: Result<(), WaitErr> = poll_until(Duration::ZERO, &|| false, || Step::Pending);
    assert_eq!(r, Err(WaitErr::TimedOut));
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "{:?}",
        t.elapsed()
    );
    let t = Instant::now();
    let r: Result<(), WaitErr> = poll_until(Duration::from_secs(30), &|| true, || Step::Pending);
    assert_eq!(r, Err(WaitErr::Gone));
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    let n = AtomicUsize::new(0);
    let r: Result<usize, WaitErr> = poll_until(Duration::from_secs(5), &|| false, || {
        if n.fetch_add(1, Ordering::SeqCst) == 100 {
            Step::Ready(7)
        } else {
            Step::Pending
        }
    });
    assert_eq!(
        r,
        Ok(7),
        "a lock that frees after a while is taken, not skipped"
    );
}

// ---- T2 / T3: the store lock in the freshness probe ----------------------------------------------------------------

#[test]
fn t2_probe_ends_at_the_hangup_while_a_writer_holds_the_store() {
    let _g = serial();
    let (dir, st) = small_store("probe-gone");
    let store = Arc::new(Mutex::new(st));
    let (srv, cli) = pair();
    let holder = hold_store(&store, 1500); // a /save commit, a ship apply, a census slice ...
    let _scope = hangup::install(&srv); // this test thread plays the connection thread
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200)); // longer than the 50 ms half-close window: an abandonment
        drop(cli);
    });
    let t = Instant::now();
    let got = lock_store_for_probe(&store);
    let took = t.elapsed();
    assert!(
        got.is_none(),
        "the writer still holds the store: no guard may be returned"
    );
    drop(got);
    assert!(
        took < Duration::from_millis(1000),
        "the hangup must end the wait long before the 1.5 s hold: {took:?}"
    );
    assert!(
        request_gone(),
        "and the request now reads as gone, so the next checkpoint answers 499"
    );
    closer.join().unwrap();
    holder.join().unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t3_probe_waits_a_live_writer_out_and_never_parks_past_the_cap() {
    let _g = serial();
    let (dir, st) = small_store("probe-live");
    let store = Arc::new(Mutex::new(st));
    let (srv, _cli) = pair(); // a live client
    let _scope = hangup::install(&srv);
    let holder = hold_store(&store, 150);
    let t = Instant::now();
    let got = lock_store_for_probe(&store);
    let took = t.elapsed();
    assert!(
        got.is_some(),
        "a live client waits the writer out (same result as the old blocking lock)"
    );
    drop(got);
    assert!(took < Duration::from_secs(3), "{took:?}");
    holder.join().unwrap();
    // cap: a writer that never lets go
    let g = store.lock().unwrap();
    let t = Instant::now();
    {
        let r = lock_store(&store, Duration::from_millis(60), &|| false);
        assert!(matches!(r, Err(WaitErr::TimedOut)));
    }
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    {
        let r = lock_store(&store, Duration::ZERO, &|| false);
        assert!(matches!(r, Err(WaitErr::TimedOut)), "cap 0 = pure try_lock");
    }
    drop(g);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ---- T4: the real refresh_if_stale_mode, stale snapshot, writer holds the store, client leaves ---------------------

#[test]
fn t4_refresh_probe_returns_at_the_hangup_without_starting_a_rebuild() {
    let _g = serial();
    let (dir, mut st) = small_store("e2e-gone");
    let old_stamp = st.change_stamp().unwrap();
    let old_ix = crate::index::Index::build(&st).unwrap();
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
    assert_ne!(
        st.change_stamp().unwrap(),
        old_stamp,
        "the snapshot is stale"
    );
    let store = Arc::new(Mutex::new(st));
    let idx: Arc<RwLock<Option<Served>>> = Arc::new(RwLock::new(Some((old_stamp, old_ix))));
    let rebuilding = Arc::new(AtomicBool::new(false));
    let (srv, cli) = pair();
    let holder = hold_store(&store, 1500);
    let _scope = hangup::install(&srv);
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(cli);
    });
    let t = Instant::now();
    refresh_if_stale_mode(&store, &idx, &rebuilding, true, false);
    let took = t.elapsed();
    assert!(
        took < Duration::from_millis(1000),
        "pre-patch this parked in store.lock() for the whole 1.5 s: {took:?}"
    );
    assert!(
        !rebuilding.load(Ordering::Acquire),
        "no rebuild was started for a client that left"
    );
    assert_eq!(
        idx.read().unwrap().as_ref().unwrap().0,
        old_stamp,
        "the previous snapshot is untouched"
    );
    closer.join().unwrap();
    holder.join().unwrap();
    drop(idx);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ---- T5: /query-shaped calls while a slow rebuild is in flight and a writer holds the real store lock ----------------

#[test]
fn t5_query_path_is_not_blocked_by_a_slow_rebuild_or_by_a_writer_holding_the_store() {
    let _g = serial();
    let (dir, mut st) = small_store("slow-rebuild");
    let old_stamp = st.change_stamp().unwrap();
    let old_ix = crate::index::Index::build(&st).unwrap();
    super::super::equiv_installed(st.retrieval_dirty());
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
    *REFRESH_SLOW.lock().unwrap() = st.snapshot_path().map(|p| (p, 2000));
    let store = Arc::new(Mutex::new(st));
    let idx: Arc<RwLock<Option<Served>>> = Arc::new(RwLock::new(Some((old_stamp, old_ix))));
    let rebuilding = Arc::new(AtomicBool::new(false));
    let t = Instant::now();
    refresh_if_stale_mode(&store, &idx, &rebuilding, true, false); // MEM7: no join, wait cap 0
    assert!(
        t.elapsed() < Duration::from_millis(1200),
        "{:?}",
        t.elapsed()
    );
    assert!(
        rebuilding.load(Ordering::Acquire),
        "the rebuild is in flight"
    );
    // the rebuild thread owns its own read-only store view: it must hold NOTHING a request needs
    assert!(
        store.try_lock().is_ok(),
        "the rebuild worker must not hold the serving store mutex"
    );
    assert!(idx.try_read().is_ok(), "nor the index lock");
    // now a writer (a capture /save commit) takes the REAL store lock for a long time
    let holder = hold_store(&store, 1200);
    let t = Instant::now();
    refresh_if_stale_mode(&store, &idx, &rebuilding, true, false); // returns at wire.rs:1290 (rebuilding), takes no lock
    let probe = t.elapsed();
    let t = Instant::now();
    let rd =
        read_idx(&idx, Duration::from_millis(300), &|| false).map(|g| g.as_ref().map(|(s, _)| *s));
    let read = t.elapsed();
    assert!(
        probe < Duration::from_millis(300),
        "freshness probe parked behind the rebuild or the writer: {probe:?}"
    );
    assert!(
        read < Duration::from_millis(300),
        "index read parked: {read:?}"
    );
    assert_eq!(
        rd,
        Ok(Some(old_stamp)),
        "the previous index is served meanwhile"
    );
    holder.join().unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while rebuilding.load(Ordering::Acquire) {
        assert!(Instant::now() < until, "rebuild never finished");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        idx.read().unwrap().as_ref().unwrap().0,
        new_stamp,
        "the new index landed"
    );
    *REFRESH_SLOW.lock().unwrap() = None;
    drop(idx);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// ---- T6: the blocking swap fallback cannot park a hangup-aware reader ----------------------------------------------

#[test]
fn t6_blocking_swap_writer_cannot_park_a_guarded_reader() {
    let _g = serial();
    let (dir, st) = small_store("swap-fallback");
    let ix_old = crate::index::Index::build(&st).unwrap();
    let ix_new = crate::index::Index::build(&st).unwrap();
    let idx: Arc<RwLock<Option<Served>>> = Arc::new(RwLock::new(Some((1u64, ix_old))));
    let long = Arc::clone(&idx);
    let (tx, rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let g = long.read().unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        drop(g);
    });
    rx.recv().unwrap();
    let w = Arc::clone(&idx);
    // patience 0 = straight to the blocking write, which queues behind the long reader (std RwLock is writer-preferring)
    let swapper =
        std::thread::spawn(move || install_refreshed_index_with(&w, 2, ix_new, Duration::ZERO));
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    {
        let r = read_idx(&idx, Duration::from_millis(300), &|| false);
        assert!(
            matches!(r, Err(WaitErr::TimedOut)),
            "a new reader queues behind the pending writer: it must time out, not park"
        );
    }
    assert!(
        t.elapsed() < Duration::from_millis(900),
        "{:?}",
        t.elapsed()
    );
    let t = Instant::now();
    {
        let r = read_idx(&idx, Duration::from_secs(30), &|| true);
        assert!(
            matches!(r, Err(WaitErr::Gone)),
            "a hangup ends the wait at once"
        );
    }
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    holder.join().unwrap();
    assert!(swapper.join().unwrap(), "the swap still lands");
    assert_eq!(idx.read().unwrap().as_ref().unwrap().0, 2);
    drop(idx);
    drop(st);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t6b_read_idx_or_reply_maps_busy_to_503_and_gone_to_499() {
    let _g = serial();
    let idx: RwLock<Option<(u64, u8)>> = RwLock::new(Some((1, 0)));
    let w = idx.write().unwrap();
    std::env::set_var("SUBSTRATE_INDEX_READ_WAIT_MS", "80");
    let r = read_idx_or_reply(&idx, 3);
    std::env::remove_var("SUBSTRATE_INDEX_READ_WAIT_MS");
    match r {
        Err((503, body)) => assert_eq!(body["error"], "index busy"),
        other => panic!("expected 503 index busy, got ok={}", other.is_ok()),
    }
    drop(w);
    // gone: needs an installed Peer on this thread
    let (srv, cli) = pair();
    let _scope = hangup::install(&srv);
    let w = idx.write().unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(cli);
    });
    let t = Instant::now();
    match read_idx_or_reply(&idx, 3) {
        Err((499, body)) => assert_eq!(body["outcome"], "client_gone"),
        other => panic!("expected 499, got ok={}", other.is_ok()),
    }
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    closer.join().unwrap();
    drop(w);
}

// ---- T7: poisoned index lock (unwind builds only; release is panic=abort, Cargo.toml:59) --------------------------

#[test]
fn t7_poisoned_index_lock_is_recovered_by_the_swap_and_by_guarded_readers() {
    let _g = serial();
    let (dir, st) = small_store("poison");
    let ix_old = crate::index::Index::build(&st).unwrap();
    let idx: Arc<RwLock<Option<Served>>> = Arc::new(RwLock::new(Some((1u64, ix_old))));
    let p = Arc::clone(&idx);
    let r = std::thread::spawn(move || {
        let _w = p.write().unwrap();
        panic!("poison the index lock on purpose (test)");
    })
    .join();
    assert!(r.is_err());
    assert!(idx.is_poisoned());
    assert!(
        read_idx(&idx, Duration::from_millis(100), &|| false).is_ok(),
        "guarded reader recovers a poisoned lock"
    );
    // swap through the try_write Poisoned arm
    let ix2 = crate::index::Index::build(&st).unwrap();
    assert!(
        install_refreshed_index_with(&idx, 2, ix2, Duration::from_secs(1)),
        "pre-patch: panics at idx.write().unwrap()"
    );
    assert_eq!(
        idx.read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .unwrap()
            .0,
        2
    );
    // swap through the blocking fallback with a poisoned lock (a reader makes try_write report WouldBlock)
    let rd = Arc::clone(&idx);
    let (tx, rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let g = rd.read().unwrap_or_else(|e| e.into_inner());
        tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        drop(g);
    });
    rx.recv().unwrap();
    let ix3 = crate::index::Index::build(&st).unwrap();
    assert!(install_refreshed_index_with(&idx, 3, ix3, Duration::ZERO));
    holder.join().unwrap();
    assert_eq!(
        idx.read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .unwrap()
            .0,
        3
    );
    drop(idx);
    drop(st);
    let _ = std::fs::remove_dir_all(dir);
}

// ---- T8: accept cap over a real listener ----------------------------------------------------------------------------

#[test]
fn t8_accept_cap_answers_503_server_busy_spawns_nothing_and_recovers() {
    let _g = serial();
    let base = ACTIVE_CONNS.load(Ordering::SeqCst);
    let cap = base + 2;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let release = Arc::new(AtomicBool::new(false));
    let ran = Arc::new(AtomicUsize::new(0));
    let (rel, ran2) = (Arc::clone(&release), Arc::clone(&ran));
    let acceptor = std::thread::spawn(move || {
        for s in l.incoming().take(4) {
            let s = s.unwrap();
            let (rel, ran) = (Arc::clone(&rel), Arc::clone(&ran2));
            spawn_conn_with(s, ConnSlot::acquire_with(cap), cap, move |_s| {
                ran.fetch_add(1, Ordering::SeqCst);
                while !rel.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(())
            });
        }
    });
    let _c1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _c2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    assert!(wait_until(3000, || ran.load(Ordering::SeqCst) == 2));
    assert_eq!(ACTIVE_CONNS.load(Ordering::SeqCst), base + 2);
    let mut c3 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c3.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut out = String::new();
    c3.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 503"), "{out}");
    assert!(out.contains("server busy"), "{out}");
    assert!(
        out.contains(&format!("\"max_conns\": {cap}")),
        "the 503 reports the cap it enforced: {out}"
    );
    assert_eq!(
        ran.load(Ordering::SeqCst),
        2,
        "no handler thread ran for the refused connection"
    );
    assert_eq!(
        ACTIVE_CONNS.load(Ordering::SeqCst),
        base + 2,
        "and it holds no slot"
    );
    release.store(true, Ordering::SeqCst);
    assert!(
        wait_until(3000, || ACTIVE_CONNS.load(Ordering::SeqCst) == base),
        "slots released when the handlers end"
    );
    let mut c4 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c4.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut b = [0u8; 8];
    let n = c4.read(&mut b).unwrap(); // the handler returns Ok(()) with no body: the Closer ends the connection (EOF), not a 503
    assert_eq!(n, 0, "after recovery the connection is admitted (EOF from a handler that wrote nothing), not refused");
    assert_eq!(ran.load(Ordering::SeqCst), 3);
    acceptor.join().unwrap();
}

// ---- T9: FIN after the half-close window, handler parked: the watchdog closes the kernel socket -------------------

#[test]
fn t9_watchdog_clears_close_wait_of_a_parked_handler_without_cancelling_it() {
    let _g = serial();
    let base = ACTIVE_CONNS.load(Ordering::SeqCst);
    let live0 = live();
    let forced0 = FORCED.load(Ordering::SeqCst);
    let (p, mut c) = parked_handler(0);
    c.write_all(b"GET /query?q=x HTTP/1.1\r\n\r\n").unwrap();
    assert!(
        wait_until(3000, || p.up.load(Ordering::SeqCst)),
        "handler registered, request consumed, parked"
    );
    assert_eq!(live(), live0 + 1);
    std::thread::sleep(Duration::from_millis(200)); // beyond the 50 ms half-close window: an abandonment
    drop(c); // FIN
    assert!(
        wait_until(2000, || close_wait_on(p.port) == 1),
        "baseline: with nobody acting the server socket sits in CLOSE-WAIT"
    );
    assert!(wait_until(3000, || {
        sweep(Instant::now(), Duration::ZERO); // the watchdog thread does this every 20 ms with the 1.5 s grace
        FORCED.load(Ordering::SeqCst) > forced0
    }));
    assert!(
        wait_until(3000, || close_wait_on(p.port) == 0),
        "shutdown(Both) lets the kernel finish the close"
    );
    assert_eq!(
        ACTIVE_CONNS.load(Ordering::SeqCst),
        base + 1,
        "the handler is NOT cancelled: it still runs and holds its slot"
    );
    let port = p.port;
    p.finish();
    assert!(
        wait_until(3000, || ACTIVE_CONNS.load(Ordering::SeqCst) == base),
        "slot released when the handler returns"
    );
    assert!(
        wait_until(1000, || live() == live0),
        "registry back to its baseline"
    );
    assert_eq!(close_wait_on(port), 0);
}

#[test]
fn t9b_rst_while_parked_is_counted_and_the_handler_still_finishes() {
    let _g = serial();
    let base = ACTIVE_CONNS.load(Ordering::SeqCst);
    let forced0 = FORCED.load(Ordering::SeqCst);
    let (p, mut c) = parked_handler(0);
    c.write_all(b"GET /query?q=x HTTP/1.1\r\n\r\n").unwrap();
    assert!(wait_until(3000, || p.up.load(Ordering::SeqCst)));
    rst_close(c); // RST: no 50 ms window, the peer is gone at once
    assert!(wait_until(3000, || {
        sweep(Instant::now(), Duration::ZERO);
        FORCED.load(Ordering::SeqCst) > forced0
    }));
    assert_eq!(ACTIVE_CONNS.load(Ordering::SeqCst), base + 1);
    p.finish();
    assert!(wait_until(3000, || ACTIVE_CONNS.load(Ordering::SeqCst) == base));
}

// ---- T10: half-close (nc -N, proxies) is still served ---------------------------------------------------------------

#[test]
fn t10_watchdog_never_force_closes_a_half_closed_client_and_it_gets_its_answer() {
    let _g = serial();
    let base = ACTIVE_CONNS.load(Ordering::SeqCst);
    let forced0 = FORCED.load(Ordering::SeqCst);
    let (p, mut c) = parked_handler(40); // the handler's first checkpoint probes within the half-close window
    c.write_all(b"GET /query?q=x HTTP/1.1\r\n\r\n").unwrap();
    c.shutdown(std::net::Shutdown::Write).unwrap(); // FIN right behind the request
    assert!(wait_until(3000, || p.up.load(Ordering::SeqCst)));
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(400) {
        sweep(Instant::now(), Duration::ZERO);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        FORCED.load(Ordering::SeqCst),
        forced0,
        "a half-closed client may still be reading: never shut down"
    );
    c.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut b = [0u8; 8];
    match c.read(&mut b) {
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut => {}
        other => panic!("the server must not have closed its side yet: {other:?}"),
    }
    p.park.store(false, Ordering::SeqCst);
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(&got, b"ok", "the half-closed client got its answer");
    p.finish();
    assert!(wait_until(3000, || ACTIVE_CONNS.load(Ordering::SeqCst) == base));
}

// ---- a live client is never touched by sweeps --------------------------------------------------------------------

#[test]
fn live_clients_are_never_touched_by_sweeps() {
    let _g = serial();
    let base = ACTIVE_CONNS.load(Ordering::SeqCst);
    let forced0 = FORCED.load(Ordering::SeqCst);
    let (p, mut c) = parked_handler(0);
    c.write_all(b"GET /query?q=x HTTP/1.1\r\n\r\n").unwrap();
    assert!(wait_until(3000, || p.up.load(Ordering::SeqCst)));
    for _ in 0..50 {
        sweep(Instant::now() + Duration::from_secs(3600), Duration::ZERO); // even an absurd clock and zero grace
        std::thread::sleep(Duration::from_millis(4));
    }
    assert_eq!(FORCED.load(Ordering::SeqCst), forced0);
    p.park.store(false, Ordering::SeqCst);
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(&got, b"ok");
    p.finish();
    assert!(wait_until(3000, || ACTIVE_CONNS.load(Ordering::SeqCst) == base));
}

// ---- T12: capture write durable and not duplicated across a hangup --------------------------------------------------

/// The /save critical section (wire.rs:2077-2143) without the encoder: refresh, receipt lookup, alloc_ids, put_node,
/// receipt put_raw, commit, all under one store.lock(). Returns (duplicate, id).
fn save_once(store: &Arc<Mutex<Store>>, key: &[u8]) -> (bool, u64) {
    let mut s = store.lock().unwrap();
    s.refresh().unwrap();
    if let Some(bytes) = s.get_raw("meta", key).unwrap() {
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        return (true, v["id"].as_u64().unwrap());
    }
    let id = s.alloc_ids(1);
    let n = crate::node::Node::new(
        id,
        "capture",
        "durable capture quokkaframe",
        "conversations/native/agent1/abc",
        crate::node::Class::Memory,
        "agent1",
        2,
    );
    s.put_node(&n).unwrap();
    let receipt = serde_json::to_vec(&serde_json::json!({"id": id, "fingerprint": "f"})).unwrap();
    s.put_raw("meta", key, &receipt).unwrap();
    s.commit().unwrap();
    (false, id)
}
fn count_capture_nodes(store: &Arc<Mutex<Store>>) -> usize {
    let s = store.lock().unwrap();
    let top = s.next_id();
    (1..top)
        .filter(|id| matches!(s.get_node(*id), Ok(Some(n)) if n.content.contains("quokkaframe")))
        .count()
}

#[test]
fn t12_capture_write_commits_exactly_once_when_the_client_hangs_up_while_the_handler_waits_for_the_store(
) {
    let _g = serial();
    let base = ACTIVE_CONNS.load(Ordering::SeqCst);
    let forced0 = FORCED.load(Ordering::SeqCst);
    let (dir, st) = small_store("capture");
    let store = Arc::new(Mutex::new(st));
    let key: &'static [u8] = b"harness-v2:agent1:gw_x:m_1";
    let result: Arc<Mutex<Option<(bool, u64)>>> = Arc::new(Mutex::new(None));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let started = Arc::new(AtomicBool::new(false));
    let (st2, res2, started2) = (
        Arc::clone(&store),
        Arc::clone(&result),
        Arc::clone(&started),
    );
    let acceptor = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        // the handler: registered like handle(), consumed the request, then blocks in store.lock() exactly like /save
        spawn_conn_with(
            s,
            ConnSlot::acquire_with(usize::MAX),
            usize::MAX,
            move |mut s| {
                let _scope = hangup::install(&s);
                let _watch = register_current();
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf);
                started2.store(true, Ordering::SeqCst);
                let r = save_once(&st2, key); // blocks until the test releases the store
                *res2.lock().unwrap() = Some(r);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n"); // the client is gone: the answer is lost, the write is not
                Ok(())
            },
        );
    });
    let hold = store.lock().unwrap(); // the REAL store lock: another writer, a census slice ...
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"POST /save HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    assert!(wait_until(3000, || started.load(Ordering::SeqCst)));
    std::thread::sleep(Duration::from_millis(200));
    drop(c); // the capture client times out and hangs up while its /save is queued behind the lock
    assert!(
        wait_until(3000, || {
            sweep(Instant::now(), Duration::ZERO);
            FORCED.load(Ordering::SeqCst) > forced0
        }),
        "the watchdog shut the dead client's socket"
    );
    assert!(
        result.lock().unwrap().is_none(),
        "the write is still pending: the watchdog cancelled nothing"
    );
    drop(hold); // the lock frees; the queued write runs to completion for a client that is gone
    acceptor.join().unwrap();
    assert!(
        wait_until(5000, || result.lock().unwrap().is_some()),
        "the handler completed its write"
    );
    let (dup, id) = result.lock().unwrap().unwrap();
    assert!(!dup);
    assert!(
        wait_until(3000, || ACTIVE_CONNS.load(Ordering::SeqCst) == base),
        "slot released"
    );
    assert_eq!(count_capture_nodes(&store), 1, "durable: exactly one node");
    // the capture client retries with the same idempotency key (receipt in the same commit): no duplicate
    let (dup2, id2) = save_once(&store, key);
    assert!(dup2 && id2 == id, "retry is answered from the receipt");
    assert_eq!(count_capture_nodes(&store), 1, "and still exactly one node");
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}
