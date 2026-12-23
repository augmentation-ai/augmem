//! THE SIDECAR-RERANK LANE.
//!
//! A store-external, query-time-read-only sidecar of candidate scores
//! produced by the external DeBERTa cross-encoder scorer (`bears_answer(question,
//! candidate)` as a calibrated noul, p(yes)). One JSONL row per item:
//!   {"set":"lme-single-session-preference","i":12,"scores":{"3502002":0.83,...}}
//! The engine reranks the item's top-20 distinct-parent pool by score desc,
//! ties broken by ORIGINAL ENGINE ORDER (deterministic), then cuts to k.
//! No flag = lane absent = byte-identical stock behavior.
//!
//! Leak guard by construction: the sidecar carries only node-id -> p(yes).
//! It never carries gold labels, and the scorer that produced it saw only
//! question text + candidate text (verified in the harness, prereg guard 4).

use std::collections::HashMap;
use std::io::BufRead;

#[derive(Default, Clone)]
pub struct RerankTable {
    /// (set_name, item index) -> (parent node id -> p(yes))
    pub rows: HashMap<(String, usize), HashMap<u64, f64>>,
    pub n_rows: usize,
}

impl RerankTable {
    /// Hard-refuses malformed or empty sidecars, same discipline as
    /// `ExpandTable::load`: a silently-absent lane is honest; a half-parsed
    /// one is silently wrong and worse.
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        const MAX_RERANK_BYTES: u64 = 32 * 1024 * 1024;
        use std::io::Read;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = opts
            .open(path)
            .map_err(|e| format!("rerank sidecar {}: {e}", path.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("rerank sidecar {}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "rerank sidecar {}: not a regular file",
                path.display()
            ));
        }
        if meta.len() > MAX_RERANK_BYTES {
            return Err(format!(
                "rerank sidecar {}: exceeds {} byte cap",
                path.display(),
                MAX_RERANK_BYTES
            ));
        }
        let mut raw = Vec::new();
        f.take(MAX_RERANK_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("rerank sidecar {}: {e}", path.display()))?;
        if raw.len() as u64 > MAX_RERANK_BYTES {
            return Err(format!(
                "rerank sidecar {}: exceeds {} byte cap",
                path.display(),
                MAX_RERANK_BYTES
            ));
        }
        let rdr = std::io::BufReader::new(std::io::Cursor::new(raw));
        let mut t = RerankTable::default();
        for (ln, line) in rdr.lines().enumerate() {
            let line = line.map_err(|e| format!("sidecar line {}: {e}", ln + 1))?;
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(line)
                .map_err(|e| format!("sidecar line {}: bad JSON: {e}", ln + 1))?;
            let set = v
                .get("set")
                .and_then(|s| s.as_str())
                .ok_or_else(|| format!("sidecar line {}: missing \"set\"", ln + 1))?
                .to_string();
            let i = v
                .get("i")
                .and_then(|s| s.as_u64())
                .ok_or_else(|| format!("sidecar line {}: missing \"i\"", ln + 1))?
                as usize;
            let scores = v
                .get("scores")
                .and_then(|s| s.as_object())
                .ok_or_else(|| format!("sidecar line {}: missing \"scores\"", ln + 1))?;
            if scores.is_empty() {
                return Err(format!("sidecar line {}: empty scores map", ln + 1));
            }
            let mut m = HashMap::with_capacity(scores.len());
            for (nid, p) in scores {
                let id: u64 = nid
                    .parse()
                    .map_err(|_| format!("sidecar line {}: bad node id {nid:?}", ln + 1))?;
                let pv = p
                    .as_f64()
                    .ok_or_else(|| format!("sidecar line {}: bad score for {nid}", ln + 1))?;
                if !(0.0..=1.0).contains(&pv) {
                    return Err(format!(
                        "sidecar line {}: score {pv} for {nid} outside [0,1] (not a calibrated p)",
                        ln + 1
                    ));
                }
                m.insert(id, pv);
            }
            t.rows.insert((set, i), m);
            t.n_rows += 1;
        }
        if t.rows.is_empty() {
            return Err(format!("rerank sidecar {}: no rows", path.display()));
        }
        Ok(t)
    }

    /// Score lookup for one item's candidate. `None` = unscored candidate
    /// (scorer never saw it); the caller keeps engine order for it.
    pub fn score(&self, set: &str, i: usize, parent: u64) -> Option<f64> {
        self.rows
            .get(&(set.to_string(), i))
            .and_then(|m| m.get(&parent).copied())
    }

    /// Fixed-seed within-pool permutation for the SHUFFLED falsifier arm.
    /// Same sidecar, scores redistributed across each item's candidates —
    /// so any gain must come from the scorer's assignment, not its presence.
    pub fn shuffled(self, seed: u64) -> Self {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut t = RerankTable {
            n_rows: self.n_rows,
            rows: HashMap::with_capacity(self.rows.len()),
        };
        for ((set, i), m) in self.rows {
            // DETERMINISM: both sides of the zip are keyed off the SORTED id
            // list. Iterating the HashMap directly would bake its random
            // iteration order into the permutation — two loads of the same
            // sidecar would "shuffle" differently, and the falsifier would
            // be irreproducible (caught by shuffle_is_deterministic test).
            let mut ids: Vec<u64> = m.keys().copied().collect();
            ids.sort_unstable();
            let mut vals: Vec<f64> = ids.iter().map(|id| m[id]).collect();
            // deterministic per-item permutation from the fixed seed
            let mut h = DefaultHasher::new();
            seed.hash(&mut h);
            set.hash(&mut h);
            i.hash(&mut h);
            let mut state = h.finish();
            for j in (1..vals.len()).rev() {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let r = ((state >> 33) as usize) % (j + 1);
                vals.swap(j, r);
            }
            let m2: HashMap<u64, f64> = ids.into_iter().zip(vals).collect();
            t.rows.insert((set, i), m2);
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_tag() -> String {
        std::concat!(file!(), ":", line!()).replace(['/', '.'], "_")
    }

    fn write_sidecar(tag: &str, rows: &[(&str, usize, &[(&str, f64)])]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("rerank-{tag}-{}", std::process::id()));
        let mut s = String::new();
        for (set, i, sc) in rows {
            let scores: Vec<String> = sc.iter().map(|(id, v)| format!("\"{id}\":{v}")).collect();
            s.push_str(&format!(
                "{{\"set\":\"{set}\",\"i\":{i},\"scores\":{{{}}}}}\n",
                scores.join(",")
            ));
        }
        std::fs::write(&p, s).unwrap();
        p
    }

    #[test]
    fn loads_and_looks_up() {
        let p = write_sidecar(
            &std::concat!(file!(), line!()).replace(['/', '.'], "_"),
            &[("s", 1, &[("3502002", 0.9), ("7", 0.2)])],
        );
        let t = RerankTable::load(&p).unwrap();
        assert_eq!(t.n_rows, 1);
        assert!((t.score("s", 1, 3502002).unwrap() - 0.9).abs() < 1e-12);
        assert_eq!(t.score("s", 1, 999), None); // unscored candidate
        assert_eq!(t.score("s", 2, 3502002), None); // unknown item
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn refuses_malformed_and_out_of_range() {
        let p =
            std::env::temp_dir().join(format!("rerank-bad-{}-{}", tmp_tag(), std::process::id()));
        std::fs::write(&p, "{\"set\":\"s\",\"i\":0,\"scores\":{\"5\":1.7}}\n").unwrap();
        assert!(RerankTable::load(&p).is_err()); // 1.7 not a probability
        std::fs::write(&p, "{\"set\":\"s\",\"scores\":{}}\n").unwrap();
        assert!(RerankTable::load(&p).is_err()); // missing i
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn shuffle_is_deterministic_and_same_multiset() {
        let p = write_sidecar(
            &std::concat!(file!(), line!()).replace(['/', '.'], "_"),
            &[("s", 0, &[("1", 0.1), ("2", 0.5), ("3", 0.9)])],
        );
        let t = RerankTable::load(&p).unwrap();
        let a = t.clone().shuffled(0x5EED_C0DE_5EED);
        let b = RerankTable::load(&p).unwrap().shuffled(0x5EED_C0DE_5EED);
        for id in [1u64, 2, 3] {
            assert_eq!(a.score("s", 0, id), b.score("s", 0, id)); // same seed, same permutation
        }
        let mut va: Vec<f64> = (1..=3).filter_map(|id| a.score("s", 0, id)).collect();
        let mut vb: Vec<f64> = vec![0.1, 0.5, 0.9];
        va.sort_unstable_by(|x, y| x.partial_cmp(y).unwrap());
        vb.sort_unstable_by(|x, y| x.partial_cmp(y).unwrap());
        assert_eq!(va, vb); // permutation, not corruption
        std::fs::remove_file(&p).ok();
    }
}
