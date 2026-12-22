//! SESSION TRAIL (session trail).
//!
//! Supersedes the rolled-back 15d210b trail (one process-wide counter shared by
//! every caller, omission only after >3 serves, reset only on restart -- brief
//! recall fell 47 -> 6). This trail is:
//!
//!   * KEYED BY `session_id`. Sessions never see each other's state. No
//!     `session_id` = no trail (the request path is untouched).
//!   * FIRST DELIVERY WINS. A node DELIVERED (rendered, not merely ranked) once
//!     in a session is suppressed on that session's later turns, unless it is
//!     in the request's `must_recall`. Suppression happens on the ranked list
//!     BEFORE the k cut and the next candidate back-fills (`recall_meta`), so a
//!     brief still gets k items -- the 47 -> 6 failure was removal after the cut.
//!   * BUILT ON THE SRS DELIVERY LEDGER, NOT A PARALLEL COUNTER. The same
//!     delivered ids that `recall_feedback::note_render_session` queues for the
//!     `recall_delivered` ledger (and FSRS) are recorded here; on first use after
//!     a start the trail is rebuilt from ledger rows younger than the idle TTL.
//!     So a restart neither resets nor is the expiry. (Persistence therefore
//!     needs `SUBSTRATE_RECALL_FEEDBACK=1`; deliveries newer than the last fold,
//!     default 60 s, are lost on a crash.)
//!   * IDLE EXPIRY. `trail.idle_ttl_secs` = env `SUBSTRATE_TRAIL_IDLE_TTL_SECS`,
//!     default 1800, clamped 1..=86400. A session idle longer than that starts
//!     empty.
//!   * BOUNDED. <= 10 000 live sessions (least-recently-active evicted), <= 4096
//!     ids per session (oldest delivered forgotten first).
//!   * KILL SWITCH. `SUBSTRATE_SESSION_TRAIL=0` disables it (session_id ignored).
use crate::recall_feedback::{Delivery, LEDGER};
use crate::store::Store;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

pub const TTL_ENV: &str = "SUBSTRATE_TRAIL_IDLE_TTL_SECS";
pub const ENABLE_ENV: &str = "SUBSTRATE_SESSION_TRAIL";
pub const DEFAULT_TTL_SECS: i64 = 1800;
pub const MAX_SESSIONS: usize = 10_000;
pub const MAX_IDS_PER_SESSION: usize = 4096;

#[derive(Debug, Clone, Default)]
pub struct View {
    pub delivered: HashSet<u64>,
    pub expires_at: i64,
}

#[derive(Debug, Default)]
struct Sess {
    order: VecDeque<u64>,
    set: HashSet<u64>,
    last: i64,
}

#[derive(Default)]
struct Trails {
    map: HashMap<String, Sess>,
}

fn trails() -> &'static Mutex<Trails> {
    static T: OnceLock<Mutex<Trails>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(Trails::default()))
}

pub fn ttl_secs() -> i64 {
    std::env::var(TTL_ENV)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_TTL_SECS)
        .clamp(1, 86_400)
}
pub fn enabled() -> bool {
    std::env::var(ENABLE_ENV).as_deref() != Ok("0")
}

impl Trails {
    fn live(&mut self, session: &str, now: i64, ttl: i64) -> Option<&mut Sess> {
        let expired = self
            .map
            .get(session)
            .is_some_and(|s| now.saturating_sub(s.last) > ttl);
        if expired {
            self.map.remove(session);
        }
        self.map.get_mut(session)
    }
    fn add(&mut self, session: &str, ids: &[u64], at: i64, ttl: i64) -> (usize, i64) {
        if !self.map.contains_key(session) && self.map.len() >= MAX_SESSIONS {
            // evict expired first, then the least recently active
            self.map.retain(|_, s| at.saturating_sub(s.last) <= ttl);
            if self.map.len() >= MAX_SESSIONS {
                if let Some(k) = self
                    .map
                    .iter()
                    .min_by_key(|(_, s)| s.last)
                    .map(|(k, _)| k.clone())
                {
                    self.map.remove(&k);
                }
            }
        }
        let _ = self.live(session, at, ttl);
        let s = self.map.entry(session.to_string()).or_default();
        for id in ids {
            if s.set.insert(*id) {
                s.order.push_back(*id);
                if s.order.len() > MAX_IDS_PER_SESSION {
                    if let Some(old) = s.order.pop_front() {
                        s.set.remove(&old);
                    }
                }
            }
        }
        s.last = s.last.max(at);
        (s.set.len(), s.last.saturating_add(ttl))
    }
}

/// Rebuild once per process from the SRS delivery ledger (rows within TTL).
fn rebuild_once(store: &Arc<Mutex<Store>>, now: i64) {
    static DONE: OnceLock<usize> = OnceLock::new();
    DONE.get_or_init(|| {
        let ttl = ttl_secs();
        let mut rows: Vec<Delivery> = Vec::new();
        if let Ok(s) = store.lock() {
            let _ = s.for_each_raw(LEDGER, &mut |_k, v| {
                if let Ok(d) = serde_json::from_slice::<Delivery>(v) {
                    if d.session.is_some() && now.saturating_sub(d.at) <= ttl {
                        rows.push(d);
                    }
                }
                true
            });
        }
        rows.sort_by_key(|d| d.at);
        let mut t = trails().lock().unwrap_or_else(|e| e.into_inner());
        for d in &rows {
            if let Some(sid) = d.session.as_deref() {
                t.add(sid, &d.ids, d.at, ttl);
            }
        }
        rows.len()
    });
}

/// Open the trail for one request. `shown` (deprecated `shown=`) is unioned
/// into this request's view only. None when disabled.
pub fn begin(store: &Arc<Mutex<Store>>, session: &str, shown: &[u64], now: i64) -> Option<View> {
    if !enabled() {
        return None;
    }
    rebuild_once(store, now);
    let ttl = ttl_secs();
    let mut t = trails().lock().unwrap_or_else(|e| e.into_inner());
    let mut v = View {
        delivered: HashSet::new(),
        expires_at: now + ttl,
    };
    if let Some(s) = t.live(session, now, ttl) {
        v.delivered.extend(s.set.iter().copied());
        v.expires_at = s.last + ttl;
    }
    v.delivered.extend(shown.iter().copied());
    Some(v)
}

/// Record delivered ids. Returns (delivered_total, expires_at).
pub fn record(session: &str, ids: &[u64], now: i64) -> (usize, Option<i64>) {
    if !enabled() {
        return (0, None);
    }
    let ttl = ttl_secs();
    let mut t = trails().lock().unwrap_or_else(|e| e.into_inner());
    let (n, e) = t.add(session, ids, now, ttl);
    (n, Some(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ttl() -> i64 {
        DEFAULT_TTL_SECS
    }

    #[test]
    fn first_delivery_then_suppressed_and_sessions_isolated() {
        let mut t = Trails::default();
        t.add("A", &[1, 2, 3], 100, ttl());
        assert!(t.live("A", 101, ttl()).unwrap().set.contains(&2));
        assert!(t.live("B", 101, ttl()).is_none(), "B sees nothing of A");
        let (n, e) = t.add("A", &[3, 4], 110, ttl());
        assert_eq!(n, 4);
        assert_eq!(e, 110 + ttl());
    }

    #[test]
    fn idle_expiry_resets_session() {
        let mut t = Trails::default();
        t.add("A", &[1], 100, 60);
        assert!(t.live("A", 160, 60).is_some(), "exactly ttl: still live");
        assert!(t.live("A", 161, 60).is_none(), "past ttl: reset");
        let (n, _) = t.add("A", &[2], 161, 60);
        assert_eq!(n, 1, "old id 1 forgotten after expiry");
    }

    #[test]
    fn bounded_ids_and_sessions() {
        let mut t = Trails::default();
        let ids: Vec<u64> = (0..(MAX_IDS_PER_SESSION as u64 + 10)).collect();
        let (n, _) = t.add("A", &ids, 1, ttl());
        assert_eq!(n, MAX_IDS_PER_SESSION);
        assert!(!t.map["A"].set.contains(&0), "oldest forgotten first");
        for i in 0..(MAX_SESSIONS + 5) {
            t.add(&format!("s{i}"), &[1], 10 + i as i64, ttl());
        }
        assert!(t.map.len() <= MAX_SESSIONS);
    }

    #[test]
    fn filter_suppresses_backfills_and_honours_must_recall() {
        // drive recall_meta::Plan through a real View
        let mut v = View::default();
        v.delivered.extend([1u64, 2]);
        let mut req = crate::recall_meta::Req::default();
        req.session_id = Some("A".into());
        req.must_recall = vec![2];
        let mut p = crate::recall_meta::Plan::for_tests(req, Some(v), 3);
        let out = p.filter(vec![(1, 1.0), (2, 0.9), (3, 0.8), (4, 0.7), (5, 0.6)]);
        assert_eq!(
            out.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![2, 3, 4],
            "1 suppressed, 2 must_recall kept, back-filled to k"
        );
        assert_eq!(p.json(6144)["trail"]["suppressed"], 1);
    }

    #[test]
    fn ledger_rows_round_trip_with_and_without_session() {
        let old = r#"{"at":5,"ids":[1,2]}"#;
        let d: Delivery = serde_json::from_str(old).unwrap();
        assert!(d.session.is_none(), "pre-trail ledger rows still parse");
        let d2 = Delivery {
            at: 5,
            ids: vec![1],
            session: Some("S".into()),
        };
        let back: Delivery = serde_json::from_slice(&serde_json::to_vec(&d2).unwrap()).unwrap();
        assert_eq!(back.session.as_deref(), Some("S"));
        assert!(
            !serde_json::to_string(&Delivery {
                at: 5,
                ids: vec![1],
                session: None
            })
            .unwrap()
            .contains("session"),
            "no-session rows are byte-identical to the old format"
        );
    }
}
