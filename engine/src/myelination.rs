//! Wave 5 D9: `myelination` pair-decay math gated on a real skill/routing reader.
//!
//! Default-OFF (`UOS_MYELINATION=0`): routing is bit-identical when disabled. When enabled, sleep
//! updates trace pair co-occurrences (`THRESHOLD=3`, `BUMP=+0.5`, `DECAY=*0.5`, `STRENGTH_MAX=1.0`,
//! `FLOOR_EPS=1e-3` snapping to `0.0` at 10 idle cycles), persist bounded `relations/<pair>` rows
//! capped per tick (`MAX_WRITES_PER_TICK`), and expose `relation_strength` for `skills.rs`.

use crate::store::{Store, StoreError};
use std::collections::BTreeMap;

/// Dedicated raw Store side-table for myelination pair state (zero `nodes` / BM25 pollution).
pub const MYELIN_TABLE: &str = "myelination";

/// Co-occurrence threshold within a trace epoch required to earn a strength bump.
pub const THRESHOLD: u32 = 3;
/// Additive strength increment when a pair hits `THRESHOLD`.
pub const BUMP: f64 = 0.5;
/// Multiplicative decay per idle sleep cycle when below `THRESHOLD`.
pub const DECAY: f64 = 0.5;
/// Upper bound on relation strength.
pub const STRENGTH_MAX: f64 = 1.0;
/// Idle floor: strengths `< FLOOR_EPS` snap cleanly to `0.0` (1.0 * 0.5^10 < 1e-3 at 10 cycles).
pub const FLOOR_EPS: f64 = 1e-3;
/// Default hard per-tick write cap (`MAX_RELINK`-style) preventing 6,600-write static loops.
pub const MAX_WRITES_PER_TICK: usize = 64;
/// Bounded bonus weight applied by the skill/routing reader (`skills.rs`) so aligned ties flip
/// cleanly without letting single-word overlaps override much longer specific triggers.
pub const ROUTE_READER_WEIGHT: f64 = 4.0;

/// Legacy namespace prefix (used ONLY when converting records tagged `myelination-relation/1-legacy-prefixed`).
pub const RELATIONS_NS_PREFIX: &str = "relations/";
pub const RECORD_SCHEMA_V2: &str = "myelination-relation/2";
pub const LEGACY_PREFIXED_SCHEMA: &str = "myelination-relation/1-legacy-prefixed";

/// Default-OFF runtime gate (`UOS_MYELINATION=1` or `true` enables).
pub fn enabled() -> bool {
    enabled_from_opt(std::env::var("UOS_MYELINATION").ok().as_deref())
}

/// Pure env-value parser for `UOS_MYELINATION`.
pub fn enabled_from_opt(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn clean_endpoint(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.contains('~') || s.chars().any(char::is_control) {
        return None;
    }
    Some(s)
}

/// Order-independent canonical pair key (`a~b` where `a <= b`).
pub fn canonical_pair_key(a: &str, b: &str) -> Option<String> {
    let ca = clean_endpoint(a)?;
    let cb = clean_endpoint(b)?;
    if ca == cb {
        return None;
    }
    if ca <= cb {
        Some(format!("{ca}~{cb}"))
    } else {
        Some(format!("{cb}~{ca}"))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PairState {
    pub pair_key: String,
    pub strength: f64,
    pub epoch_hits: u32,
    pub idle_cycles: u32,
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleepUpdateReceipt {
    pub bumped: usize,
    pub decayed: usize,
    pub snapped_zero: usize,
    pub writes_committed: usize,
    pub writes_capped_deferred: usize,
}

/// Deterministic in-memory & store-backed myelination pair-decay table.
#[derive(Debug, Clone, Default)]
pub struct MyelinTable {
    enabled: bool,
    pairs: BTreeMap<String, PairState>,
}

impl MyelinTable {
    /// Construct table using `UOS_MYELINATION` runtime flag (default OFF).
    pub fn from_env() -> Self {
        Self::new(enabled())
    }

    /// Construct table with explicit activation bit (safe for parallel tests).
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            pairs: BTreeMap::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn state(&self, a: &str, b: &str) -> Option<&PairState> {
        let key = canonical_pair_key(a, b)?;
        self.pairs.get(&key)
    }

    /// Deterministic order-independent co-occurrence deposit (no store writes during deposit).
    pub fn deposit_trace(&mut self, a: &str, b: &str) -> Option<u32> {
        let key = canonical_pair_key(a, b)?;
        let st = self.pairs.entry(key.clone()).or_insert_with(|| PairState {
            pair_key: key,
            strength: 0.0,
            epoch_hits: 0,
            idle_cycles: 0,
            dirty: false,
        });
        st.epoch_hits = st.epoch_hits.saturating_add(1);
        Some(st.epoch_hits)
    }

    /// Read canonical pair strength (`0.0` when disabled, missing, or snapped below `FLOOR_EPS`).
    pub fn relation_strength(&self, a: &str, b: &str) -> f64 {
        if !self.enabled {
            return 0.0;
        }
        self.state(a, b).map(|st| st.strength).unwrap_or(0.0)
    }

    /// Sleep update step without persistence: updates strengths from accumulated `epoch_hits`
    /// (`>= THRESHOLD -> +BUMP`, else `*DECAY` with `< FLOOR_EPS -> 0.0` snap).
    pub fn sleep_update(&mut self) -> SleepUpdateReceipt {
        let mut bumped = 0usize;
        let mut decayed = 0usize;
        let mut snapped_zero = 0usize;

        for st in self.pairs.values_mut() {
            let prev = st.strength;
            if st.epoch_hits >= THRESHOLD {
                let next = (prev + BUMP).clamp(0.0, STRENGTH_MAX);
                st.strength = next;
                st.idle_cycles = 0;
                st.epoch_hits = 0;
                bumped += 1;
                if (next - prev).abs() > f64::EPSILON {
                    st.dirty = true;
                }
            } else {
                st.epoch_hits = 0;
                if prev > 0.0 {
                    st.idle_cycles = st.idle_cycles.saturating_add(1);
                    let mut next = prev * DECAY;
                    if next < FLOOR_EPS {
                        next = 0.0;
                        snapped_zero += 1;
                    }
                    st.strength = next;
                    decayed += 1;
                    if (next - prev).abs() > f64::EPSILON {
                        st.dirty = true;
                    }
                }
            }
        }

        SleepUpdateReceipt {
            bumped,
            decayed,
            snapped_zero,
            writes_committed: 0,
            writes_capped_deferred: 0,
        }
    }

    /// Deterministic SHUF null-control clone (Decision #29298): permutes the exact multiset of
    /// `(strength, idle_cycles)` across existing canonical keys without changing global statistics.
    pub fn shuffled_strengths(&self, seed: u64) -> Self {
        let mut out = Self::new(self.enabled);
        let keys: Vec<String> = self.pairs.keys().cloned().collect();
        let n = keys.len();
        if n == 0 {
            return out;
        }
        if n == 1 {
            let k = keys.into_iter().next().expect("len == 1");
            let st = &self.pairs[&k];
            out.pairs.insert(
                k.clone(),
                PairState {
                    pair_key: k,
                    strength: st.strength,
                    epoch_hits: 0,
                    idle_cycles: st.idle_cycles,
                    dirty: false,
                },
            );
            return out;
        }
        let mut vals: Vec<(f64, u32)> = self
            .pairs
            .values()
            .map(|st| (st.strength, st.idle_cycles))
            .collect();
        let mut rng = seed ^ 0x9E37_79B9_7F4A_7C15_u64;
        for i in (1..n).rev() {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let j = ((rng >> 33) as usize) % (i + 1);
            vals.swap(i, j);
        }
        // Guarantee active (> 0) entries shift off their original keys when distinct values exist.
        let has_distinct = vals.iter().any(|v| (v.0 - vals[0].0).abs() > f64::EPSILON);
        if has_distinct {
            for _ in 0..n {
                let any_active_fixed = keys.iter().enumerate().any(|(idx, k)| {
                    vals[idx].0 > 0.0 && (self.pairs[k].strength - vals[idx].0).abs() < f64::EPSILON
                });
                if !any_active_fixed {
                    break;
                }
                vals.rotate_left(1);
            }
        }
        for (pair_key, (strength, idle_cycles)) in keys.into_iter().zip(vals) {
            out.pairs.insert(
                pair_key.clone(),
                PairState {
                    pair_key,
                    strength,
                    epoch_hits: 0,
                    idle_cycles,
                    dirty: false,
                },
            );
        }
        out
    }

    /// Sleep update + declared bounded writes to the dedicated `MYELIN_TABLE` raw side table in
    /// `Store` (never touching `nodes` or BM25 recall when `UOS_MYELINATION=0`).
    /// Never writes unchanged (`!dirty`) rows and strictly caps writes at `per_tick_cap`.
    pub fn sleep_tick_persist(
        &mut self,
        store: &mut Store,
        per_tick_cap: usize,
        now_ts: i64,
    ) -> Result<SleepUpdateReceipt, StoreError> {
        if !self.enabled {
            return Ok(SleepUpdateReceipt {
                bumped: 0,
                decayed: 0,
                snapped_zero: 0,
                writes_committed: 0,
                writes_capped_deferred: 0,
            });
        }
        let mut receipt = self.sleep_update();
        let cap = per_tick_cap.min(MAX_WRITES_PER_TICK);
        let dirty_keys: Vec<String> = self
            .pairs
            .iter()
            .filter(|(_, st)| st.dirty)
            .map(|(k, _)| k.clone())
            .collect();
        if dirty_keys.is_empty() || cap == 0 {
            receipt.writes_capped_deferred = dirty_keys.len();
            return Ok(receipt);
        }

        if let Err(err) = store.ensure_table(MYELIN_TABLE) {
            let _ = store.discard_staged();
            return Err(err);
        }
        let to_write = dirty_keys.len().min(cap);
        for key in &dirty_keys[..to_write] {
            let st = self.pairs.get(key).expect("key exists");
            let payload = serde_json::json!({
                "schema": RECORD_SCHEMA_V2,
                "pair": key,
                "relation_strength": st.strength,
                "idle_cycles": st.idle_cycles,
                "updated_at": now_ts,
            });
            let bytes = payload.to_string();
            if let Err(err) = store.put_raw(MYELIN_TABLE, key.as_bytes(), bytes.as_bytes()) {
                let _ = store.discard_staged();
                return Err(err);
            }
        }
        if to_write > 0 {
            if let Err(err) = store.commit() {
                let _ = store.discard_staged();
                return Err(err);
            }
            for key in &dirty_keys[..to_write] {
                if let Some(st) = self.pairs.get_mut(key) {
                    st.dirty = false;
                }
                receipt.writes_committed += 1;
            }
        }
        receipt.writes_capped_deferred = dirty_keys.len().saturating_sub(to_write);
        Ok(receipt)
    }

    /// Load persisted pair records strictly from `MYELIN_TABLE` (`O(|pairs|)`, zero `nodes` scan).
    pub fn load_from_store(store: &Store, enabled: bool) -> Result<Self, StoreError> {
        let mut table = Self::new(enabled);
        let scan_res = store.for_each_raw(MYELIN_TABLE, &mut |k, v| {
            let Ok(raw_key) = std::str::from_utf8(k) else {
                return true;
            };
            let Ok(val) = serde_json::from_slice::<serde_json::Value>(v) else {
                return true;
            };
            let schema = val
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let trimmed = raw_key.trim();
            // Decode canonical keys literally; strip RELATIONS_NS_PREFIX only with explicit legacy metadata.
            let key = if schema == LEGACY_PREFIXED_SCHEMA {
                trimmed.strip_prefix(RELATIONS_NS_PREFIX).unwrap_or(trimmed)
            } else {
                trimmed
            };
            let mut parts = key.split('~');
            let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
                return true;
            };
            let Some(canon_key) = canonical_pair_key(a, b) else {
                return true;
            };
            {
                let strength = val
                    .get("relation_strength")
                    .and_then(serde_json::Value::as_f64)
                    .filter(|x| x.is_finite())
                    .map(|x| {
                        let c = x.clamp(0.0, STRENGTH_MAX);
                        if c < FLOOR_EPS {
                            0.0
                        } else {
                            c
                        }
                    });
                let idle = val
                    .get("idle_cycles")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as u32;
                if let Some(s) = strength {
                    table.pairs.insert(
                        canon_key.clone(),
                        PairState {
                            pair_key: canon_key,
                            strength: s,
                            epoch_hits: 0,
                            idle_cycles: idle,
                            dirty: false,
                        },
                    );
                }
            }
            true
        });
        if let Err(StoreError::Backend(msg)) = &scan_res {
            if msg.starts_with("no table ") {
                return Ok(table);
            }
        }
        scan_res?;
        Ok(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d9_pair_key_is_order_independent_and_threshold_bumps() {
        assert_eq!(
            canonical_pair_key("skill-b", "skill-a"),
            Some("skill-a~skill-b".to_owned())
        );
        assert_eq!(
            canonical_pair_key("skill-a", "skill-b"),
            canonical_pair_key("skill-b", "skill-a")
        );

        let mut t = MyelinTable::new(true);
        t.deposit_trace("alpha", "beta");
        t.deposit_trace("beta", "alpha");
        t.sleep_update();
        assert_eq!(
            t.relation_strength("alpha", "beta"),
            0.0,
            "2 hits (< THRESHOLD=3) must not bump"
        );

        t.deposit_trace("alpha", "beta");
        t.deposit_trace("beta", "alpha");
        t.deposit_trace("alpha", "beta");
        let r = t.sleep_update();
        assert_eq!(r.bumped, 1);
        assert_eq!(t.len(), 1, "order-independent pairs must occupy one row");
        assert!((t.relation_strength("alpha", "beta") - 0.5).abs() < 1e-12);

        for _ in 0..3 {
            t.deposit_trace("beta", "alpha");
        }
        t.sleep_update();
        assert!((t.relation_strength("alpha", "beta") - 1.0).abs() < 1e-12);
    }

    #[test]
    fn d9_idle_pair_snaps_to_zero_after_10_idle_cycles() {
        let mut t = MyelinTable::new(true);
        for _ in 0..2 {
            for _ in 0..3 {
                t.deposit_trace("anchor", "target");
            }
            t.sleep_update();
        }
        assert!((t.relation_strength("anchor", "target") - 1.0).abs() < 1e-12);

        for cycle in 1..=9 {
            t.sleep_update();
            assert!(
                t.relation_strength("anchor", "target") >= FLOOR_EPS,
                "cycle {cycle} should still stay >= FLOOR_EPS"
            );
        }
        let r10 = t.sleep_update();
        assert_eq!(r10.snapped_zero, 1);
        assert_eq!(t.relation_strength("anchor", "target"), 0.0);
    }

    #[test]
    fn d9_static_corpus_writes_per_tick_never_exceed_cap() {
        let dir = std::env::temp_dir().join(format!("myelin-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, 1).unwrap();

        let mut t = MyelinTable::new(true);
        for i in 0..500u32 {
            let a = format!("node_{i}");
            let b = format!("peer_{i}");
            for _ in 0..3 {
                t.deposit_trace(&a, &b);
            }
        }
        let r1 = t.sleep_tick_persist(&mut store, 16, 1_700_000_000).unwrap();
        assert!(
            r1.writes_committed <= 16,
            "writes per tick exceeded cap: {}",
            r1.writes_committed
        );
        assert_eq!(r1.writes_committed, 16);
        assert_eq!(r1.writes_capped_deferred, 484);

        // Clean static tick (no new deposits) does NOT keep rewriting unchanged dormant rows.
        let mut noop = MyelinTable::new(true);
        let r_idle = noop
            .sleep_tick_persist(&mut store, 16, 1_700_000_100)
            .unwrap();
        assert_eq!(r_idle.writes_committed, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn d9_side_table_never_pollutes_nodes_or_bm25_recall() {
        let dir = std::env::temp_dir().join(format!("myelin-sidetable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open_native(&dir).unwrap();
        let doc = crate::node::Node::new(
            1,
            "Anchor workflow runbook",
            "Anchor workflow calibration note for zeta route.",
            "notes",
            crate::node::Class::Memory,
            "test",
            1_700_000_000,
        );
        store.put_node(&doc).unwrap();
        store.commit().unwrap();

        let pre_idx = crate::index::Index::build(&store).unwrap();
        let pre_docs = pre_idx.n_docs();
        let pre_hits =
            pre_idx.query_parents("anchor workflow", 5, crate::index::Weights::default());
        let pre_ids = store.node_ids().unwrap();

        let mut t = MyelinTable::new(true);
        for _ in 0..2 {
            for _ in 0..3 {
                t.deposit_trace("anchor-workflow", "zeta-route");
            }
            t.sleep_tick_persist(&mut store, 16, 1_700_000_100).unwrap();
        }
        for cycle in 1..=10 {
            t.sleep_tick_persist(&mut store, 16, 1_700_000_100 + cycle)
                .unwrap();
        }

        let post_idx = crate::index::Index::build(&store).unwrap();
        assert_eq!(
            post_idx.n_docs(),
            pre_docs,
            "nodes/index doc count must stay unchanged"
        );
        assert_eq!(
            store.node_ids().unwrap(),
            pre_ids,
            "nodes table must stay unchanged"
        );
        assert_eq!(
            post_idx.query_parents("anchor workflow", 5, crate::index::Weights::default()),
            pre_hits,
            "BM25 recall with UOS_MYELINATION=0 must remain bit-identical"
        );
        let reloaded = MyelinTable::load_from_store(&store, true).unwrap();
        assert_eq!(reloaded.len(), 1);
        assert_eq!(
            reloaded.relation_strength("anchor-workflow", "zeta-route"),
            0.0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn d9_relations_prefixed_endpoint_retains_identity_across_reload() {
        let dir = std::env::temp_dir().join(format!("myelin-relpref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, 1).unwrap();

        let mut t = MyelinTable::new(true);
        for _ in 0..THRESHOLD {
            t.deposit_trace("relations/alpha", "zeta");
        }
        let rec = t.sleep_tick_persist(&mut store, 16, 1_700_000_200).unwrap();
        assert_eq!(rec.writes_committed, 1);
        assert!((t.relation_strength("relations/alpha", "zeta") - 0.5).abs() < 1e-12);
        assert_eq!(t.relation_strength("alpha", "zeta"), 0.0);

        let reloaded = MyelinTable::load_from_store(&store, true).unwrap();
        assert!(
            (reloaded.relation_strength("relations/alpha", "zeta") - 0.5).abs() < 1e-12,
            "relations/alpha~zeta must retain 0.5 strength on reload"
        );
        assert_eq!(
            reloaded.relation_strength("alpha", "zeta"),
            0.0,
            "untouched alpha~zeta must remain 0.0 on reload"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn d9_disabled_sleep_tick_is_noop_and_n1_shuffle_preserves_pair() {
        let dir = std::env::temp_dir().join(format!("myelin-disabled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, 1).unwrap();

        let mut on = MyelinTable::new(true);
        for _ in 0..THRESHOLD {
            on.deposit_trace("single-a", "single-b");
        }
        let rec_on = on
            .sleep_tick_persist(&mut store, 16, 1_700_000_300)
            .unwrap();
        assert_eq!(rec_on.writes_committed, 1);

        let shuf1 = on.shuffled_strengths(42);
        assert_eq!(shuf1.len(), 1, "n=1 shuffled_strengths must preserve pair");
        assert!((shuf1.relation_strength("single-a", "single-b") - 0.5).abs() < 1e-12);

        // Disabled table with prior state must never mutate strengths or epochs on sleep_tick_persist.
        let mut disabled = MyelinTable::load_from_store(&store, false).unwrap();
        let pre_str = disabled.relation_strength("single-a", "single-b");
        let rec_off = disabled
            .sleep_tick_persist(&mut store, 16, 1_700_000_301)
            .unwrap();
        assert_eq!(rec_off.bumped, 0);
        assert_eq!(rec_off.decayed, 0);
        assert_eq!(rec_off.writes_committed, 0);
        assert!(
            (disabled.relation_strength("single-a", "single-b") - pre_str).abs() < 1e-12,
            "disabled table must not mutate on sleep_tick_persist"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
