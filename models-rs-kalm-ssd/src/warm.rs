//! Cache warmer building blocks (default OFF; the engine arms them with KALM_WARM=1). Nothing here scores,
//! ranks or caches a margin: the only side effect is `Kalm::prime_doc` filling the exact SSD encoder tier.
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

fn text_key(t: &str) -> u64 {
    let h = blake3::hash(t.as_bytes());
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap())
}

/// Bounded frequency table of document texts that appeared in live reranker pools (text exactly as scored).
/// Persisted as JSONL {"n":count,"t":text}; ordered most-frequent first, ties newest first.
pub struct HotDocs {
    map: HashMap<u64, (u32, u64, String)>,
    cap: usize,
    seq: u64,
    dirty: bool,
}
impl HotDocs {
    pub fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            cap: cap.max(1),
            seq: 0,
            dirty: false,
        }
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn dirty(&self) -> bool {
        self.dirty
    }
    pub fn record(&mut self, text: &str) {
        self.add(text, 1)
    }
    fn add(&mut self, text: &str, n: u32) {
        if text.trim().is_empty() {
            return;
        }
        self.seq += 1;
        let seq = self.seq;
        let e = self
            .map
            .entry(text_key(text))
            .or_insert_with(|| (0, seq, text.to_string()));
        e.0 = e.0.saturating_add(n);
        e.1 = seq;
        self.dirty = true;
        if self.map.len() > self.cap * 2 {
            self.trim();
        }
    }
    fn trim(&mut self) {
        let keep: std::collections::HashSet<u64> = self
            .ranked()
            .into_iter()
            .take(self.cap)
            .map(|(k, ..)| k)
            .collect();
        self.map.retain(|k, _| keep.contains(k));
    }
    fn ranked(&self) -> Vec<(u64, u32, u64)> {
        let mut v: Vec<(u64, u32, u64)> =
            self.map.iter().map(|(k, (n, s, _))| (*k, *n, *s)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
        v
    }
    /// The `n` most frequently returned document texts.
    pub fn top(&self, n: usize) -> Vec<String> {
        self.ranked()
            .into_iter()
            .take(n)
            .map(|(k, ..)| self.map[&k].2.clone())
            .collect()
    }
    /// Merge a JSONL file (missing file = nothing). Malformed lines are skipped, never fatal.
    pub fn load(&mut self, path: &Path) -> usize {
        let Ok(text) = std::fs::read_to_string(path) else {
            return 0;
        };
        let mut n = 0;
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let (Some(t), c) = (v["t"].as_str(), v["n"].as_u64().unwrap_or(1)) else {
                continue;
            };
            self.add(t, c.min(u32::MAX as u64) as u32);
            n += 1;
        }
        self.dirty = false;
        n
    }
    /// Atomic write (tmp + rename), mode 0600, top `cap` entries.
    pub fn save(&mut self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut out = String::new();
        for (k, n, _) in self.ranked().into_iter().take(self.cap) {
            out.push_str(&serde_json::json!({"n": n, "t": self.map[&k].2}).to_string());
            out.push('\n');
        }
        let tmp = path.with_extension("jsonl.tmp");
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(tmp, path)?;
        self.dirty = false;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Go,
    Wait,
    Stop,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WarmStats {
    pub encoded: usize,
    pub already: usize,
    pub skipped: usize,
    pub errors: usize,
    pub waits: usize,
    pub stopped: bool,
}

/// One pass over `docs`, most valuable first. Before EVERY document the gate is consulted: `Wait` sleeps `poll` and asks
/// again (yielding to live queries), `Stop` ends the pass at once. `prime` must only populate caches.
pub fn run_warmer<G, P>(
    docs: &[String],
    mut gate: G,
    mut prime: P,
    stop: &AtomicBool,
    poll: std::time::Duration,
) -> WarmStats
where
    G: FnMut() -> Gate,
    P: FnMut(&str) -> anyhow::Result<crate::PrimeOutcome>,
{
    let mut st = WarmStats::default();
    'docs: for d in docs {
        loop {
            if stop.load(Ordering::Relaxed) {
                st.stopped = true;
                break 'docs;
            }
            match gate() {
                Gate::Stop => {
                    st.stopped = true;
                    break 'docs;
                }
                Gate::Wait => {
                    st.waits += 1;
                    std::thread::sleep(poll);
                }
                Gate::Go => break,
            }
        }
        match prime(d) {
            Ok(crate::PrimeOutcome::Encoded) => st.encoded += 1,
            Ok(crate::PrimeOutcome::AlreadyCached) => st.already += 1,
            Ok(_) => st.skipped += 1,
            Err(_) => st.errors += 1,
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PrimeOutcome;
    use std::time::Duration;

    #[test]
    fn hot_docs_rank_by_frequency_then_recency_and_stay_bounded() {
        let mut h = HotDocs::new(3);
        for t in ["a", "b", "b", "c", "c", "c", "d"] {
            h.record(t);
        }
        assert_eq!(h.top(2), vec!["c", "b"]);
        assert_eq!(h.top(10)[2], "d"); // tie a/d at 1: newest first
        for i in 0..50 {
            h.record(&format!("x{i}"));
        }
        assert!(h.len() <= 6);
        assert_eq!(h.top(1), vec!["c"]);
        h.record("   ");
        assert!(!h.top(100).iter().any(|t| t.trim().is_empty()));
    }

    #[test]
    fn journal_round_trips_and_ignores_garbage() {
        let p = std::env::temp_dir().join(format!(
            "kalm-hot-{}-{}.jsonl",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut h = HotDocs::new(10);
        for t in ["alpha \"quoted\"\nline", "alpha \"quoted\"\nline", "beta"] {
            h.record(t);
        }
        assert!(h.dirty());
        h.save(&p).unwrap();
        assert!(!h.dirty());
        {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&p)
                .unwrap()
                .write_all(b"not json\n{\"n\":2}\n")
                .unwrap();
        }
        let mut g = HotDocs::new(10);
        assert_eq!(g.load(&p), 2);
        assert_eq!(g.top(5), vec!["alpha \"quoted\"\nline", "beta"]);
        assert_eq!(g.load(Path::new("/nonexistent/none.jsonl")), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn warmer_yields_to_live_traffic_and_stops() {
        let docs: Vec<String> = (0..5).map(|i| format!("d{i}")).collect();
        let stop = AtomicBool::new(false);
        // gate: busy for 3 polls before every doc
        let mut busy = 0;
        let mut seen = vec![];
        let st = run_warmer(
            &docs,
            || {
                if busy < 3 {
                    busy += 1;
                    Gate::Wait
                } else {
                    busy = 0;
                    Gate::Go
                }
            },
            |d| {
                seen.push(d.to_string());
                Ok(if d == "d1" {
                    PrimeOutcome::AlreadyCached
                } else {
                    PrimeOutcome::Encoded
                })
            },
            &stop,
            Duration::from_millis(1),
        );
        assert_eq!(seen, docs);
        assert_eq!(
            (st.encoded, st.already, st.waits, st.stopped),
            (4, 1, 15, false)
        );
        // a live query is "in flight" forever: nothing is primed; flipping stop ends the pass
        let stop = AtomicBool::new(false);
        let mut polls = 0;
        let mut primed = 0;
        let st = run_warmer(
            &docs,
            || {
                polls += 1;
                if polls == 5 {
                    stop.store(true, Ordering::Relaxed);
                }
                Gate::Wait
            },
            |_| {
                primed += 1;
                Ok(PrimeOutcome::Encoded)
            },
            &stop,
            Duration::from_millis(1),
        );
        assert_eq!(primed, 0);
        assert!(st.stopped);
        // Gate::Stop and errors
        let stop = AtomicBool::new(false);
        let mut n = 0;
        let st = run_warmer(
            &docs,
            || {
                n += 1;
                if n > 2 {
                    Gate::Stop
                } else {
                    Gate::Go
                }
            },
            |_| Err(anyhow::anyhow!("forced test failure")),
            &stop,
            Duration::from_millis(1),
        );
        assert_eq!((st.errors, st.encoded, st.stopped), (2, 0, true));
    }
}
