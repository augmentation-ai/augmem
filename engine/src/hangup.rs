//! hangup: client-disconnect handling for the thread-per-connection HTTP server.
//!
//! PROBLEM OBSERVED (earlier build, default port): 458 sockets stuck in CLOSE-WAIT, max_conns 512 hit
//! ("503 server busy"), journal full of "connection error: Broken pipe", anon memory 17 GB. Root cause: a
//! connection thread owned the socket for the whole of a /query or /context run and never looked at the
//! socket again until it tried to WRITE the answer. A client that timed out and hung up (FIN -> CLOSE-WAIT on
//! our side) left the handler running full recall + rerank to the end, holding its ConnSlot, its fd and its
//! buffers; retrying clients stacked more of them. Nothing noticed the peer was gone.
//!
//! FIX (this module): the connection thread keeps a `Peer` (a dup of the connection fd) and asks the kernel,
//! without consuming data, whether the peer has gone (`recv(MSG_PEEK|MSG_DONTWAIT)`: 0 = FIN, error = RST /
//! ETIMEDOUT / EPIPE). The probe runs at every pipeline checkpoint (tier / deadline boundaries) and every
//! `POLL` while the gate waits for its worker; on a hangup the work is cancelled (the existing Run cancel flag
//! and rerank CancelToken), a 499 is returned (the write is best effort) and the thread unwinds, which drops
//! the stream, the reader clone, the Peer dup and the ConnSlot. `Closer` shuts the socket down on every exit
//! path (including panic unwind) so nothing can leave it in CLOSE-WAIT.
//!
//! Semantics: EOF on the read side is treated as "client gone" (what Go net/http and nginx do). A client that
//! half-closes after sending its request and still waits for the answer is therefore cancelled; set
//! SUBSTRATE_HANGUP_WATCH=0 to disable the probe (the Closer / error classification stay on).
use std::cell::RefCell;
use std::io::ErrorKind;
use std::net::{Shutdown, TcpStream};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// How often a waiting thread re-probes the socket.
pub(super) const POLL: Duration = Duration::from_millis(20);

/// Connections found gone by a probe (each connection counted once).
pub(super) static HANGUPS: AtomicUsize = AtomicUsize::new(0);
/// Requests whose work was cancelled because the client left.
pub(super) static CANCELLED: AtomicUsize = AtomicUsize::new(0);
/// Connection handlers that ended with a hangup-class I/O error (EPIPE, ECONNRESET, ...).
pub(super) static IO_HANGUPS: AtomicUsize = AtomicUsize::new(0);

pub(super) fn enabled() -> bool {
    static E: OnceLock<bool> = OnceLock::new();
    *E.get_or_init(|| {
        std::env::var("SUBSTRATE_HANGUP_WATCH")
            .map(|v| v.trim() != "0")
            .unwrap_or(true)
    })
}

/// True when the kernel reports the peer gone: EOF (FIN received, our side CLOSE-WAIT) or a socket error
/// (ECONNRESET, EPIPE, ETIMEDOUT, ...). Never blocks, never consumes data.
#[cfg(unix)]
pub(super) fn peer_closed(fd: RawFd) -> bool {
    let mut b = 0u8;
    // SAFETY: one-byte stack buffer, valid for the call; MSG_PEEK leaves the queue untouched.
    let n = unsafe {
        libc::recv(
            fd,
            &mut b as *mut u8 as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n > 0 {
        return false;
    }
    if n == 0 {
        return true;
    }
    !matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAGAIN) | Some(libc::EINTR)
    )
}

#[cfg(not(unix))]
pub(super) fn peer_closed(_fd: i32) -> bool {
    false
}

pub(super) enum Probe {
    Alive,
    Eof,
    Reset,
}
/// Like `peer_closed` but tells FIN (Eof) from RST/EPIPE/ETIMEDOUT (Reset). Never consumes data.
#[cfg(unix)]
pub(super) fn probe(fd: RawFd) -> Probe {
    let mut b = 0u8;
    let n = unsafe {
        libc::recv(
            fd,
            &mut b as *mut u8 as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n > 0 {
        return Probe::Alive;
    }
    if n == 0 {
        // recv() returns 0 for ever after a FIN (SOCK_DONE), even when a RST arrives later: only tcp_info shows TCP_CLOSE (7).
        if tcp_state(fd) == Some(7) {
            return Probe::Reset;
        }
        return Probe::Eof;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EAGAIN) | Some(libc::EINTR) => Probe::Alive,
        _ => Probe::Reset,
    }
}

#[cfg(not(unix))]
pub(super) fn probe(_fd: i32) -> Probe {
    Probe::Alive
}

/// tcp_info.tcpi_state (u8 at byte offset 0 of struct tcp_info): 7 = TCP_CLOSE, 8 = TCP_CLOSE_WAIT.
#[cfg(target_os = "linux")]
pub(super) fn tcp_state(fd: RawFd) -> Option<u8> {
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len < 1 {
        return None;
    }
    Some(buf[0])
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn tcp_state(_fd: RawFd) -> Option<u8> {
    None
}

#[cfg(not(unix))]
pub(super) fn tcp_state(_fd: i32) -> Option<u8> {
    None
}

/// Milliseconds since the last data segment arrived on `fd`: tcp_info.tcpi_last_data_recv (u32 at byte offset 52 of struct tcp_info).
#[cfg(target_os = "linux")]
pub(super) fn last_data_recv_ms(fd: RawFd) -> Option<u64> {
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < 56 {
        return None;
    }
    Some(u32::from_ne_bytes([buf[52], buf[53], buf[54], buf[55]]) as u64)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn last_data_recv_ms(_fd: RawFd) -> Option<u64> {
    None
}

#[cfg(not(unix))]
pub(super) fn last_data_recv_ms(_fd: i32) -> Option<u64> {
    None
}
fn env_ms(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}
/// A FIN first seen within this many ms of the last request bytes is a half-close (nc -N, proxies), not a hangup. 0 = off (5de9cc6 behaviour).
pub(super) fn half_close_ms() -> u64 {
    static V: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *V.get_or_init(|| env_ms("SUBSTRATE_HANGUP_HALFCLOSE_MS", 50))
}
/// A half-closed client is served for at most this long without further evidence (a later plain close() sends no new FIN). 0 = no cap.
pub(super) fn half_max_ms() -> u64 {
    static V: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *V.get_or_init(|| env_ms("SUBSTRATE_HANGUP_HALFCLOSE_MAX_MS", 30_000))
}
static HALF_CLOSES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// The connection thread's view of its client socket.
pub(super) struct Peer {
    sock: TcpStream,
    gone: AtomicBool,
    half: std::sync::OnceLock<std::time::Instant>,
}

impl Peer {
    pub(super) fn new(stream: &TcpStream) -> Option<Arc<Peer>> {
        let sock = stream.try_clone().ok()?;
        Some(Arc::new(Peer {
            sock,
            gone: AtomicBool::new(false),
            half: std::sync::OnceLock::new(),
        }))
    }
    /// Cached after the first positive probe. M8: a FIN first seen within `half_close_ms()` of the last request bytes is a half-close
    /// (client shut its write side and still reads): keep serving it. RST / socket errors always cancel; a half-closed client is served
    /// for at most `half_max_ms()` (a later plain close() sends no second FIN, so EOF alone can no longer tell).
    pub(super) fn gone(&self) -> bool {
        #[cfg(not(unix))]
        {
            self.gone.load(Ordering::Acquire)
        }
        #[cfg(unix)]
        {
            if self.gone.load(Ordering::Acquire) {
                return true;
            }
            let fd = self.sock.as_raw_fd();
            match probe(fd) {
                Probe::Alive => return false,
                Probe::Eof => {
                    if let Some(t) = self.half.get() {
                        let cap = half_max_ms();
                        if cap == 0 || (t.elapsed().as_millis() as u64) < cap {
                            return false;
                        }
                    } else {
                        let win = half_close_ms();
                        if win > 0 && matches!(last_data_recv_ms(fd), Some(ms) if ms <= win) {
                            if self.half.set(std::time::Instant::now()).is_ok() {
                                let n = HALF_CLOSES
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                    + 1;
                                if n <= 20 || n.is_multiple_of(100) {
                                    eprintln!("augmem: client half-close (FIN within {win} ms of the request) (#{n}): serving the answer, not cancelling");
                                }
                            }
                            return false;
                        }
                    }
                }
                Probe::Reset => {}
            }
            if !self.gone.swap(true, Ordering::AcqRel) {
                HANGUPS.fetch_add(1, Ordering::Relaxed);
            }
            true
        }
    }
    /// a FIN that was classified as a half-close (the client shut its write side and still reads its answer).
    pub(super) fn half_closed(&self) -> bool {
        self.half.get().is_some()
    }
    /// connection watchdog backstop: let the kernel finish the close although the handler cannot be interrupted.
    pub(super) fn shutdown_both(&self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }
}

thread_local! { static CUR: RefCell<Option<Arc<Peer>>> = const { RefCell::new(None) }; }

/// Clears the thread's Peer (dropping the fd dup) when the handler returns, on every path.
pub(super) struct Scope;
impl Drop for Scope {
    fn drop(&mut self) {
        CUR.with(|c| *c.borrow_mut() = None);
    }
}
pub(super) fn install(stream: &TcpStream) -> Scope {
    let p = if enabled() { Peer::new(stream) } else { None };
    CUR.with(|c| *c.borrow_mut() = p);
    Scope
}
pub(super) fn current() -> Option<Arc<Peer>> {
    CUR.with(|c| c.borrow().clone())
}
/// Probe the current connection (checkpoint helper for inline work). False when no connection is installed.
pub(super) fn current_gone() -> bool {
    CUR.with(|c| c.borrow().as_ref().map(|p| p.gone()).unwrap_or(false))
}

pub(super) fn note_cancel(what: &str, phase: &str) {
    let n = CANCELLED.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 50 || n.is_multiple_of(100) {
        eprintln!("augmem: client hangup: cancelled {what} work at phase {phase} (#{n}); connection closed, slot released");
    }
}
/// 499 for inline (ungated) work that noticed the client left at checkpoint `phase`.
pub(super) fn gone_reply(phase: u8) -> (u16, serde_json::Value) {
    note_cancel("request", &phase.to_string());
    (
        499,
        serde_json::json!({"error": "client closed request", "outcome": "client_gone", "phase": phase, "context": "", "ids": [],
                           "store": "native-v2", "evidence_available": false}),
    )
}

pub(super) fn is_hangup_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}
pub(super) fn note_io_hangup(e: &std::io::Error) {
    let n = IO_HANGUPS.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 20 || n.is_multiple_of(100) {
        eprintln!("augmem: client hangup ({e}) (#{n}); connection closed, slot released");
    }
}

/// Holds a dup of the connection fd and shuts the socket down when dropped, on every exit path of the
/// connection thread (normal return, error, panic unwind). A shutdown moves a CLOSE-WAIT socket on to
/// LAST_ACK/CLOSED even if some clone of the fd is still alive somewhere.
pub(super) struct Closer(Option<TcpStream>);
impl Closer {
    pub(super) fn new(s: &TcpStream) -> Closer {
        Closer(s.try_clone().ok())
    }
}
impl Drop for Closer {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (s, c)
    }
    fn wait(ms: u64, f: impl Fn() -> bool) -> bool {
        let end = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < end {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        f()
    }
    #[test]
    #[cfg(unix)]
    fn peer_closed_probe_distinguishes_alive_pending_data_fin_and_rst() {
        let (mut s, mut c) = pair();
        assert!(!peer_closed(s.as_raw_fd()), "idle open socket is not gone");
        c.write_all(b"abc").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert!(!peer_closed(s.as_raw_fd()), "pending data is not a hangup");
        let mut buf = [0u8; 3];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"abc", "the probe must not consume data");
        drop(c);
        assert!(
            wait(1000, || peer_closed(s.as_raw_fd())),
            "FIN (CLOSE-WAIT) is a hangup"
        );
        let (s2, c2) = pair();
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                c2.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &l as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as u32,
            )
        };
        assert_eq!(rc, 0);
        drop(c2);
        assert!(
            wait(1000, || peer_closed(s2.as_raw_fd())),
            "RST (ECONNRESET) is a hangup"
        );
        assert!(peer_closed(s2.as_raw_fd()), "and stays gone on re-probe");
    }
    #[test]
    #[cfg(unix)]
    fn peer_gone_is_cached_and_counted_once() {
        let (s, c) = pair();
        let p = Peer::new(&s).unwrap();
        let before = HANGUPS.load(Ordering::Relaxed);
        assert!(!p.gone());
        std::thread::sleep(Duration::from_millis(150)); // an immediate FIN is a half-close (M8); this one is an abandonment
        drop(c);
        assert!(wait(1000, || p.gone()));
        assert!(p.gone() && p.gone());
        assert!(HANGUPS.load(Ordering::Relaxed) >= before + 1);
    }
    #[test]
    fn closer_shuts_the_socket_even_while_a_clone_is_alive() {
        let (s, mut c) = pair();
        let keep = s.try_clone().unwrap();
        let closer = Closer::new(&s);
        drop(s);
        drop(closer);
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 1];
        assert_eq!(
            c.read(&mut b).unwrap(),
            0,
            "peer sees EOF although a clone is still open"
        );
        drop(keep);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn last_data_recv_ms_tracks_time_since_last_data() {
        use std::io::Write;
        let (mut a, b) = pair();
        a.write_all(b"x").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let fresh = last_data_recv_ms(b.as_raw_fd()).expect("tcp_info readable");
        assert!(fresh < 100, "fresh data: {fresh} ms");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let old = last_data_recv_ms(b.as_raw_fd()).unwrap();
        assert!(old >= 250 && old < 5000, "old data: {old} ms");
    }
    #[test]
    #[cfg(unix)]
    fn probe_tells_fin_from_rst() {
        let (a, b) = pair();
        assert!(matches!(probe(b.as_raw_fd()), Probe::Alive));
        a.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(
            wait(2000, || matches!(probe(b.as_raw_fd()), Probe::Eof)),
            "FIN is Eof"
        );
        let (c, d) = pair();
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                c.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &l as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as u32,
            )
        };
        drop(c);
        assert!(
            wait(2000, || matches!(probe(d.as_raw_fd()), Probe::Reset)),
            "RST is Reset"
        );
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn rst_after_fin_is_reset() {
        let (a, b) = pair();
        a.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(
            wait(2000, || matches!(probe(b.as_raw_fd()), Probe::Eof)),
            "FIN is Eof"
        );
        assert_eq!(tcp_state(b.as_raw_fd()), Some(8), "CLOSE_WAIT");
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                a.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &l as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as u32,
            )
        };
        drop(a);
        assert!(
            wait(2000, || matches!(probe(b.as_raw_fd()), Probe::Reset)),
            "RST after a FIN is Reset"
        );
    }
    #[test]
    fn io_error_classification() {
        for k in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::NotConnected,
            ErrorKind::UnexpectedEof,
        ] {
            assert!(is_hangup_error(&std::io::Error::from(k)), "{k:?}");
        }
        for k in [
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
        ] {
            assert!(!is_hangup_error(&std::io::Error::from(k)), "{k:?}");
        }
    }
}
