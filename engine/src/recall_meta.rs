//! RECALL-META: per-request recall parameters for `/context`, and the ONE hook point that the
//! session trail (`session_trail.rs`) and the in-engine tuner (`tuner.rs`) plug into.
//!
//! The wire hooks are kept tiny on purpose so they rebase cleanly onto other
//! recall-path work: parse (`Req::parse_kv`), plan (`Req::plan`), filter the
//! ranked list (`Plan::filter`), record what was delivered
//! (`Plan::after_render`), report (`Plan::json`).
//!
//! Interface (agreed with Harness Dev): request `session_id`, `brief_id`,
//! `must_recall` (<= 32 ids); response `recall_meta {depth, budget_tokens,
//! tuner_rev, tuner_source, trail {session_id, suppressed, delivered_total,
//! expires_at}}`. With no `session_id` there is no trail and ranking is
//! untouched. `budget_tokens` = ceil(budget_bytes / 4) (the engine budgets in
//! bytes; 4 bytes/token is the stated estimate).
use crate::store::Store;
use std::sync::{Arc, Mutex};

pub const DEFAULT_BUDGET_BYTES: usize = 6144;
pub const MAX_MUST_RECALL: usize = 32;

#[derive(Debug, Default, Clone)]
pub struct Req {
    pub session_id: Option<String>,
    pub brief_id: Option<String>,
    pub must_recall: Vec<u64>,
    pub k_explicit: bool,
    pub budget_explicit: bool,
    /// Internal tuner self-measurement: no trail, no SRS evidence.
    pub tuner_probe: bool,
}

fn clean_id(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() {
        None
    } else {
        Some(v.chars().take(128).collect())
    }
}

impl Req {
    /// Returns true if the key was consumed here (the wire `continue`s).
    /// `k` and `budget_bytes` are only noted (explicit) and still parsed by the wire.
    pub fn parse_kv(&mut self, key: &str, val: &str) -> bool {
        match key {
            "session_id" => {
                self.session_id = clean_id(val);
                true
            }
            "brief_id" => {
                self.brief_id = clean_id(val);
                true
            }
            "must_recall" => {
                self.must_recall = val
                    .split(',')
                    .filter_map(|x| {
                        let t = x.trim_matches(|c| c == ' ' || c == '\t');
                        (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| t.parse::<u64>().ok())
                            .flatten()
                    })
                    .take(MAX_MUST_RECALL)
                    .collect();
                true
            }
            "tuner_probe" => {
                self.tuner_probe = val == "1";
                true
            }
            "k" => {
                self.k_explicit = true;
                false
            }
            "budget_bytes" => {
                self.budget_explicit = true;
                false
            }
            _ => false,
        }
    }

    /// Decide depth/budget for this request and open the session trail.
    /// Mutates `k` (tuned depth when the caller gave none; widened by the
    /// session's delivered count, capped, so suppression back-fills).
    pub fn plan(
        &self,
        store: &Arc<Mutex<Store>>,
        k: &mut usize,
        shown: &[u64],
        k_cap: usize,
    ) -> Plan {
        let tuner = crate::tuner::effective();
        let mut tuned_applied = false;
        if !self.k_explicit && !self.tuner_probe {
            if let Some(d) = tuner.depth {
                *k = d.min(k_cap.max(1));
                tuned_applied = true;
            }
        }
        let budget_default = match (
            self.budget_explicit || self.tuner_probe,
            tuner.budget_tokens,
        ) {
            (false, Some(t)) => {
                tuned_applied = true;
                t * 4
            }
            _ => DEFAULT_BUDGET_BYTES,
        };
        let k_user = *k;
        let now = crate::supersede::now_secs();
        let view = if self.tuner_probe {
            None
        } else {
            self.session_id
                .as_deref()
                .and_then(|s| crate::session_trail::begin(store, s, shown, now))
        };
        if let Some(v) = &view {
            let extra = v.delivered.len().min(32);
            *k = (*k + extra).min(k_cap.max(k_user));
        }
        Plan {
            req: self.clone(),
            view,
            k_user,
            budget_default,
            tuner_rev: tuner.rev,
            tuner_source: if tuned_applied { "tuned" } else { "default" },
            suppressed: 0,
            delivered_total: 0,
            expires_at: None,
        }
    }
}

#[derive(Debug)]
pub struct Plan {
    req: Req,
    view: Option<crate::session_trail::View>,
    pub k_user: usize,
    pub budget_default: usize,
    tuner_rev: u64,
    tuner_source: &'static str,
    suppressed: usize,
    delivered_total: usize,
    expires_at: Option<i64>,
}

impl Plan {
    /// Inert plan for routes other than `/context`.
    pub fn inert(k: usize) -> Plan {
        Plan {
            req: Req::default(),
            view: None,
            k_user: k,
            budget_default: DEFAULT_BUDGET_BYTES,
            tuner_rev: 0,
            tuner_source: "default",
            suppressed: 0,
            delivered_total: 0,
            expires_at: None,
        }
    }
    #[cfg(test)]
    pub fn for_tests(req: Req, view: Option<crate::session_trail::View>, k_user: usize) -> Plan {
        Plan {
            req,
            view,
            k_user,
            budget_default: DEFAULT_BUDGET_BYTES,
            tuner_rev: 0,
            tuner_source: "default",
            suppressed: 0,
            delivered_total: 0,
            expires_at: None,
        }
    }
    pub fn skip_feedback(&self) -> bool {
        self.req.tuner_probe
    }
    pub fn session(&self) -> Option<&str> {
        if self.req.tuner_probe {
            None
        } else {
            self.req.session_id.as_deref()
        }
    }

    /// Context companions follow the same session suppression rule as ranked
    /// results, without changing the ranked suppression counters or k budget.
    pub fn suppresses_context_id(&self, id: u64) -> bool {
        self.view
            .as_ref()
            .is_some_and(|v| v.delivered.contains(&id) && !self.req.must_recall.contains(&id))
    }

    /// Session trail on the ranked list, BEFORE the cut: a node already
    /// delivered in this session is suppressed unless it is in `must_recall`;
    /// the next-ranked candidate back-fills; the list is cut to the caller's k.
    /// No session: returned unchanged.
    pub fn filter(&mut self, h: Vec<(u64, f64)>) -> Vec<(u64, f64)> {
        let Some(v) = &self.view else { return h };
        let mut out = Vec::with_capacity(self.k_user);
        for (id, s) in h {
            if v.delivered.contains(&id) && !self.req.must_recall.contains(&id) {
                self.suppressed += 1;
                continue;
            }
            if out.len() < self.k_user {
                out.push((id, s));
            }
        }
        out
    }

    /// Record the ids actually DELIVERED (rendered), not merely ranked.
    pub fn after_render(&mut self, ids: &[u64], now: i64) {
        if let Some(s) = self.session() {
            let s = s.to_string();
            let (t, e) = crate::session_trail::record(&s, ids, now);
            self.delivered_total = t;
            self.expires_at = e;
        }
    }

    pub fn json(&self, budget_bytes: usize) -> serde_json::Value {
        let trail = match self.session() {
            Some(s) if self.view.is_some() => serde_json::json!({
                "session_id": s, "suppressed": self.suppressed,
                "delivered_total": self.delivered_total, "expires_at": self.expires_at,
            }),
            _ => serde_json::Value::Null,
        };
        serde_json::json!({
            "depth": self.k_user, "budget_tokens": budget_bytes.div_ceil(4),
            "tuner_rev": self.tuner_rev, "tuner_source": self.tuner_source,
            "brief_id": self.req.brief_id, "must_recall": self.req.must_recall.len(),
            "trail": trail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_caps_must_recall_and_notes_explicit() {
        let mut r = Req::default();
        let many: Vec<String> = (1..=40).map(|i| i.to_string()).collect();
        assert!(r.parse_kv("must_recall", &many.join(",")));
        assert_eq!(r.must_recall.len(), 32);
        assert!(r.parse_kv("session_id", "  s1 "));
        assert_eq!(r.session_id.as_deref(), Some("s1"));
        assert!(r.parse_kv("session_id", ""));
        assert!(r.session_id.is_none());
        assert!(!r.parse_kv("k", "6"));
        assert!(r.k_explicit);
        assert!(!r.parse_kv("budget_bytes", "100"));
        assert!(r.budget_explicit);
    }
    #[test]
    fn no_session_filter_is_identity() {
        let mut p = Plan::inert(3);
        let h = vec![(1, 1.0), (2, 0.9), (3, 0.8), (4, 0.7)];
        assert_eq!(p.filter(h.clone()), h);
        assert!(p.json(6144)["trail"].is_null());
        assert_eq!(p.json(6144)["budget_tokens"], 1536);
    }
}
