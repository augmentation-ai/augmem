//! Wave 5 D8: `event_linker` + `temporal_events` episode-sibling expansion with UUID-v8 bijection.
//!
//! Default-OFF (`UOS_TEMPORAL_EVENTS=0`): when disabled or unattached, recall output is
//! bit-identical to pre-wave behavior. Not to be conflated with `lanes_temporal.rs` (F4 session-day
//! rank boost).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Episode-size decay exponent: `w = clamp(1 / (|event| - 1)^EVENT_SIZE_GAMMA, 0, 1)`.
pub const EVENT_SIZE_GAMMA: f64 = 1.0;

/// Mild sibling attenuation so exact lexical seed matches retain rank #1 over zero-overlap siblings
/// while 3-member episodes (`0.5 * 0.85 = 0.425`) still strictly outrank 50-member episodes (`0.0173`).
pub const SIBLING_ATTENUATION: f64 = 0.85;

/// Deterministic 128-bit domain salt XORed into canonical RFC-4122 lowercase UUID `fact_id` values.
pub const EVENT_LINK_ID_SALT: u128 = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C834;

/// Default-OFF runtime gate helper (`UOS_TEMPORAL_EVENTS=1` or `true` enables).
pub fn enabled() -> bool {
    enabled_from_opt(std::env::var("UOS_TEMPORAL_EVENTS").ok().as_deref())
}

/// Pure env-value parser for `UOS_TEMPORAL_EVENTS` (avoids process env races in unit tests).
pub fn enabled_from_opt(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// Parse strict canonical lowercase hyphenated RFC-4122 UUID (`8-4-4-4-12`).
/// Rejects uppercase hex, `{...}` braces, missing hyphens, and non-hex characters so that
/// `format_uuid(u) == fact_id` strictly holds for every `Some(u)`.
pub fn parse_canonical_lowercase_uuid(raw: &str) -> Option<u128> {
    let b = raw.as_bytes();
    if b.len() != 36 {
        return None;
    }
    for (idx, &ch) in b.iter().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if ch != b'-' {
                return None;
            }
        } else if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
            return None;
        }
    }
    let mut val: u128 = 0;
    for &ch in b {
        if ch == b'-' {
            continue;
        }
        let nib = match ch {
            b'0'..=b'9' => (ch - b'0') as u128,
            b'a'..=b'f' => (ch - b'a' + 10) as u128,
            _ => return None,
        };
        val = (val << 4) | nib;
    }
    Some(val)
}

/// Format a `u128` as a canonical lowercase hyphenated `8-4-4-4-12` UUID string.
pub fn format_uuid(val: u128) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        (val >> 96) as u32,
        ((val >> 80) & 0xFFFF) as u16,
        ((val >> 64) & 0xFFFF) as u16,
        ((val >> 48) & 0xFFFF) as u16,
        (val & 0xFFFF_FFFF_FFFF) as u64,
    )
}

/// 128-bit FNV-1a hash fallback for non-canonical / non-UUID `fact_id` inputs.
pub fn fnv1a_128(bytes: &[u8]) -> u128 {
    const FNV_OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const FNV_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut h = FNV_OFFSET_BASIS;
    for &byte in bytes {
        h ^= byte as u128;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// Stamp RFC-4122 version 8 (bits 76..80 = 0x8) and RFC-4122 variant 1 (bits 62..64 = 0b10).
#[inline]
pub fn stamp_uuid_v8(raw: u128) -> u128 {
    let ver_cleared = raw & !(0xFu128 << 76);
    let ver_stamped = ver_cleared | (0x8u128 << 76);
    let var_cleared = ver_stamped & !(0x3u128 << 62);
    var_cleared | (0x2u128 << 62)
}

/// Deterministic `link_node_id(fact_id)` avoiding the 182,049-duplicate-node v4 bloat:
/// canonical lowercase hyphenated UUIDs map via XOR-salt + RFC-4122 v8 stamp; aliases and arbitrary
/// strings map deterministically via 128-bit FNV-1a + RFC-4122 v8 stamp.
pub fn link_node_id(fact_id: &str) -> String {
    let base = match parse_canonical_lowercase_uuid(fact_id) {
        Some(u) => u ^ EVENT_LINK_ID_SALT,
        None => fnv1a_128(fact_id.as_bytes()),
    };
    format_uuid(stamp_uuid_v8(base))
}

pub fn resolve_collision_link_node_id(fact_id: &str, attempt: u32) -> String {
    let tag = format!("augmem-d8-coll:{attempt}:{fact_id}");
    format_uuid(stamp_uuid_v8(fnv1a_128(tag.as_bytes())))
}
/// Episode size penalty: `0.0` when `|event| < 2`, else `clamp(1 / (|event| - 1)^gamma, 0, 1)`.
#[inline]
pub fn episode_weight(event_size: usize) -> f64 {
    if event_size < 2 {
        return 0.0;
    }
    let denom = ((event_size - 1) as f64).powf(EVENT_SIZE_GAMMA);
    if !denom.is_finite() || denom <= 0.0 {
        return 0.0;
    }
    (1.0 / denom).clamp(0.0, 1.0)
}

/// One deterministic link-node entry keyed O(1) by `link_node_id(fact_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLinkNode {
    pub link_id: String,
    pub fact_id: String,
    pub event_id: String,
    pub node_id: u64,
}

/// One timestamp-bounded temporal version for `as_of(T)` supersede queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporalFactVersion {
    pub entity_key: String,
    pub fact_id: String,
    pub node_id: u64,
    pub value: String,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
    pub seq: u64,
    explicit_valid_to: bool,
}

impl TemporalFactVersion {
    /// True when this version is active at instant `ts` (`valid_from <= ts < valid_to`).
    #[inline]
    pub fn is_active_at(&self, ts: i64) -> bool {
        ts >= self.valid_from && self.valid_to.is_none_or(|vt| ts < vt)
    }
}

/// Deterministic event-sibling expansion & temporal version graph attachable to `Index`.
#[derive(Debug, Clone, Default)]
pub struct TemporalEventGraph {
    enabled: bool,
    /// Primary link map keyed by full canonical `fact_id` (no lossy truncation/version-bit collapse).
    links: BTreeMap<String, EventLinkNode>,
    /// Reverse index mapping derived UUID-v8 `link_id` -> owning `fact_id` for collision resolution.
    derived_link_owners: BTreeMap<String, String>,
    episodes: BTreeMap<String, BTreeSet<u64>>,
    node_events: BTreeMap<u64, BTreeSet<String>>,
    temporal_history: BTreeMap<String, Vec<TemporalFactVersion>>,
    next_seq: u64,
}

impl TemporalEventGraph {
    /// Construct graph using `UOS_TEMPORAL_EVENTS` runtime flag (default OFF).
    pub fn from_env() -> Self {
        Self::new(enabled())
    }

    /// Construct graph with explicit activation bit (safe for parallel tests).
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            ..Self::default()
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    pub fn get_link(&self, fact_id: &str) -> Option<&EventLinkNode> {
        self.links.get(fact_id)
    }

    fn allocate_unique_link_id(&self, fact_id: &str) -> String {
        let primary = link_node_id(fact_id);
        match self.derived_link_owners.get(&primary) {
            None => primary,
            Some(owner) if owner == fact_id => primary,
            Some(_) => {
                let mut attempt = 1u32;
                loop {
                    let cand = resolve_collision_link_node_id(fact_id, attempt);
                    match self.derived_link_owners.get(&cand) {
                        None => return cand,
                        Some(owner) if owner == fact_id => return cand,
                        Some(_) => attempt = attempt.saturating_add(1),
                    }
                }
            }
        }
    }

    /// Idempotent O(1) point upsert & consistent atomic reassignment of a fact link node.
    /// - Keyed by full `fact_id`; derived UUID-v8 collisions are resolved explicitly.
    /// - Identical `(event_id, fact_id, node_id)` repeats are idempotent no-ops.
    /// - Reassigning `fact_id` to a new `event_id`/`node_id` updates `links`, `episodes`, and `node_events` together.
    pub fn upsert_event_link(&mut self, event_id: &str, fact_id: &str, node_id: u64) -> String {
        if let Some(prev) = self.links.get(fact_id).cloned() {
            if prev.event_id == event_id && prev.node_id == node_id {
                return prev.link_id;
            }
            let still_used_in_old = self.links.values().any(|other| {
                other.fact_id != fact_id
                    && other.event_id == prev.event_id
                    && other.node_id == prev.node_id
            });
            if !still_used_in_old {
                if let Some(members) = self.episodes.get_mut(&prev.event_id) {
                    members.remove(&prev.node_id);
                    if members.is_empty() {
                        self.episodes.remove(&prev.event_id);
                    }
                }
                if let Some(evs) = self.node_events.get_mut(&prev.node_id) {
                    evs.remove(&prev.event_id);
                    if evs.is_empty() {
                        self.node_events.remove(&prev.node_id);
                    }
                }
            }
            let lid = prev.link_id.clone();
            if let Some(slot) = self.links.get_mut(fact_id) {
                slot.event_id = event_id.to_owned();
                slot.node_id = node_id;
            }
            self.episodes
                .entry(event_id.to_owned())
                .or_default()
                .insert(node_id);
            self.node_events
                .entry(node_id)
                .or_default()
                .insert(event_id.to_owned());
            return lid;
        }

        let lid = self.allocate_unique_link_id(fact_id);
        self.derived_link_owners
            .insert(lid.clone(), fact_id.to_owned());
        self.links.insert(
            fact_id.to_owned(),
            EventLinkNode {
                link_id: lid.clone(),
                fact_id: fact_id.to_owned(),
                event_id: event_id.to_owned(),
                node_id,
            },
        );
        self.episodes
            .entry(event_id.to_owned())
            .or_default()
            .insert(node_id);
        self.node_events
            .entry(node_id)
            .or_default()
            .insert(event_id.to_owned());
        lid
    }

    /// Record a temporal fact version; automatically closes any active prior open version AND
    /// clamps open historical entries when backfilled out of chronological order.
    pub fn record_temporal_fact(
        &mut self,
        entity_key: &str,
        fact_id: &str,
        node_id: u64,
        value: &str,
        valid_from: i64,
        valid_to: Option<i64>,
    ) {
        if valid_to.is_some_and(|vt| vt <= valid_from) {
            return;
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let versions = self
            .temporal_history
            .entry(entity_key.to_owned())
            .or_default();
        versions.push(TemporalFactVersion {
            entity_key: entity_key.to_owned(),
            fact_id: fact_id.to_owned(),
            node_id,
            value: value.to_owned(),
            valid_from,
            valid_to,
            seq,
            explicit_valid_to: valid_to.is_some(),
        });
        versions.sort_by(|a, b| {
            a.valid_from
                .cmp(&b.valid_from)
                .then_with(|| a.seq.cmp(&b.seq))
        });
        for idx in 0..versions.len() {
            if !versions[idx].explicit_valid_to {
                versions[idx].valid_to = versions.get(idx + 1).map(|next| next.valid_from);
            }
        }
    }

    /// Timestamp-ordered supersede point query: returns the version active at timestamp `ts`, not
    /// blindly the latest current row.
    pub fn as_of(&self, entity_key: &str, ts: i64) -> Option<&TemporalFactVersion> {
        let versions = self.temporal_history.get(entity_key)?;
        versions
            .iter()
            .filter(|v| v.is_active_at(ts))
            .max_by(|a, b| {
                a.valid_from
                    .cmp(&b.valid_from)
                    .then_with(|| a.seq.cmp(&b.seq))
            })
    }

    /// Ordered profile timeline up to `ts` (excluding future entries `valid_from > ts`).
    pub fn profile_as_of(&self, entity_key: &str, ts: i64) -> Vec<&TemporalFactVersion> {
        let Some(versions) = self.temporal_history.get(entity_key) else {
            return Vec::new();
        };
        versions.iter().filter(|v| v.valid_from <= ts).collect()
    }

    /// Expand seeded candidate scores with co-episodic siblings (including zero lexical overlap).
    /// Enforces the D7 non-null invariant (never emits zero/non-finite boosts) and `|event| < 2 -> w = 0`.
    pub fn coactivate_event_siblings(&self, seeds: &[(u64, f64)]) -> Vec<(u64, f64)> {
        if !self.enabled || seeds.is_empty() {
            return Vec::new();
        }
        let mut sibling_scores: BTreeMap<u64, f64> = BTreeMap::new();
        for &(seed_id, seed_score) in seeds {
            if !seed_score.is_finite() || seed_score <= 0.0 {
                continue;
            }
            let Some(ev_ids) = self.node_events.get(&seed_id) else {
                continue;
            };
            for ev_id in ev_ids {
                let Some(members) = self.episodes.get(ev_id) else {
                    continue;
                };
                let w = episode_weight(members.len());
                if w <= 0.0 || !w.is_finite() {
                    continue;
                }
                let contrib = seed_score * w * SIBLING_ATTENUATION;
                if !contrib.is_finite() || contrib <= 0.0 {
                    continue;
                }
                for &sib_id in members {
                    if sib_id == seed_id {
                        continue;
                    }
                    let slot = sibling_scores.entry(sib_id).or_insert(0.0);
                    if contrib > *slot {
                        *slot = contrib;
                    }
                }
            }
        }
        sibling_scores
            .into_iter()
            .filter(|(_, s)| s.is_finite() && *s > 0.0)
            .collect()
    }

    /// Recall-path candidate expansion: injects absent zero-overlap co-episodic siblings into
    /// `score_map` without scope/live filtering (for standalone graph tests).
    pub fn expand_recall_pool(&self, score_map: &mut HashMap<u64, f64>) {
        self.expand_recall_pool_impl(score_map, None);
    }

    /// Scoped/index recall expansion: maps seeds and siblings through `ret_of` and strictly filters
    /// expanded siblings against `allowed_parents` (live, non-superseded, tenant-in-scope parents).
    pub fn expand_recall_pool_scoped(
        &self,
        score_map: &mut HashMap<u64, f64>,
        ret_of: &HashMap<u64, u64>,
        allowed_parents: &HashSet<u64>,
    ) {
        self.expand_recall_pool_impl(score_map, Some((ret_of, allowed_parents)));
    }

    fn expand_recall_pool_impl(
        &self,
        score_map: &mut HashMap<u64, f64>,
        scope_filter: Option<(&HashMap<u64, u64>, &HashSet<u64>)>,
    ) {
        if !self.enabled || score_map.is_empty() {
            return;
        }
        let mut parent_to_chunks: HashMap<u64, Vec<u64>> = HashMap::new();
        if let Some((ret_of, allowed_parents)) = scope_filter {
            for (&chunk_id, &parent_id) in ret_of {
                if allowed_parents.contains(&parent_id) && self.node_events.contains_key(&chunk_id)
                {
                    parent_to_chunks
                        .entry(parent_id)
                        .or_default()
                        .push(chunk_id);
                }
            }
        }

        let mut seeds: Vec<(u64, f64)> = score_map
            .iter()
            .filter(|(id, s)| {
                if !s.is_finite() || **s <= 0.0 {
                    return false;
                }
                match scope_filter {
                    Some((ret_of, allowed_parents)) => {
                        let parent_id = ret_of.get(id).copied().unwrap_or(**id);
                        allowed_parents.contains(&parent_id)
                    }
                    None => true,
                }
            })
            .map(|(id, s)| (*id, *s))
            .collect();
        seeds.sort_by(|a, b| a.0.cmp(&b.0));

        let mut expanded: BTreeMap<u64, f64> = BTreeMap::new();
        for (seed_id, seed_score) in seeds {
            let seed_parent = match scope_filter {
                Some((ret_of, _)) => ret_of.get(&seed_id).copied().unwrap_or(seed_id),
                None => seed_id,
            };
            let mut query_keys: Vec<u64> = vec![seed_id];
            if seed_parent != seed_id {
                query_keys.push(seed_parent);
            }
            if let Some(chunks) = parent_to_chunks.get(&seed_parent) {
                query_keys.extend(chunks.iter().copied());
            }
            query_keys.sort_unstable();
            query_keys.dedup();

            for qk in query_keys {
                let Some(ev_ids) = self.node_events.get(&qk) else {
                    continue;
                };
                for ev_id in ev_ids {
                    let Some(members) = self.episodes.get(ev_id) else {
                        continue;
                    };
                    let w = episode_weight(members.len());
                    if w <= 0.0 || !w.is_finite() {
                        continue;
                    }
                    let contrib = seed_score * w * SIBLING_ATTENUATION;
                    if !contrib.is_finite() || contrib <= 0.0 {
                        continue;
                    }
                    for &raw_sib_id in members {
                        let out_id = match scope_filter {
                            Some((ret_of, allowed_parents)) => {
                                let mapped = ret_of.get(&raw_sib_id).copied().unwrap_or(raw_sib_id);
                                if mapped == seed_parent || !allowed_parents.contains(&mapped) {
                                    continue;
                                }
                                mapped
                            }
                            None => {
                                if raw_sib_id == seed_id {
                                    continue;
                                }
                                raw_sib_id
                            }
                        };
                        let slot = expanded.entry(out_id).or_insert(0.0);
                        if contrib > *slot {
                            *slot = contrib;
                        }
                    }
                }
            }
        }

        for (sib_id, sib_score) in expanded {
            score_map
                .entry(sib_id)
                .and_modify(|existing| {
                    if sib_score > *existing {
                        *existing = sib_score;
                    }
                })
                .or_insert(sib_score);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d8_uuid_v8_bijection_is_idempotent_and_rejects_aliases() {
        let canonical = "550e8400-e29b-41d4-a716-446655440000";
        let upper_alias = "550E8400-E29B-41D4-A716-446655440000";
        let braced_alias = "{550e8400-e29b-41d4-a716-446655440000}";

        let l1 = link_node_id(canonical);
        let l2 = link_node_id(canonical);
        assert_eq!(
            l1, l2,
            "canonical fact_id must yield identical link_node_id"
        );
        assert_eq!(l1.as_bytes()[14], b'8', "must carry RFC-4122 version 8");
        assert!(
            matches!(l1.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
            "must carry RFC-4122 variant 1"
        );

        let l_upper = link_node_id(upper_alias);
        let l_braced = link_node_id(braced_alias);
        assert_ne!(
            l1, l_upper,
            "uppercase alias must use fnv1a fallback, not XOR bijection"
        );
        assert_ne!(
            l1, l_braced,
            "braced alias must use fnv1a fallback, not XOR bijection"
        );

        let mut g = TemporalEventGraph::new(true);
        let id_a = g.upsert_event_link("ep1", canonical, 101);
        let id_b = g.upsert_event_link("ep1", canonical, 101);
        assert_eq!(id_a, id_b);
        assert_eq!(g.link_count(), 1, "repeated fact write must yield ONE node");
    }

    #[test]
    fn d8_single_fact_episode_and_size_penalty_math() {
        assert_eq!(episode_weight(0), 0.0);
        assert_eq!(episode_weight(1), 0.0);
        assert!((episode_weight(3) - 0.5).abs() < 1e-12);
        assert!((episode_weight(50) - (1.0 / 49.0)).abs() < 1e-12);

        let mut g_single = TemporalEventGraph::new(true);
        g_single.upsert_event_link("ep_solo", "f_solo", 10);
        assert!(
            g_single.coactivate_event_siblings(&[(10, 1.0)]).is_empty(),
            "single-fact episode must contribute nothing"
        );

        let mut g = TemporalEventGraph::new(true);
        for i in 0..50u64 {
            g.upsert_event_link("ep_big", &format!("big_{i}"), 1000 + i);
        }
        g.upsert_event_link("ep_small", "small_seed", 2001);
        g.upsert_event_link("ep_small", "small_sib_a", 2002);
        g.upsert_event_link("ep_small", "small_sib_b", 2003);

        let sibs = g.coactivate_event_siblings(&[(1000, 1.0), (2001, 1.0)]);
        let big_w = sibs.iter().find(|(id, _)| *id == 1001).unwrap().1;
        let small_w = sibs.iter().find(|(id, _)| *id == 2002).unwrap().1;
        assert!(
            small_w > big_w * 10.0,
            "3-member episode ({small_w}) must dominate 50-member episode ({big_w})"
        );
    }

    #[test]
    fn d8_as_of_returns_historical_superseded_version() {
        let mut g = TemporalEventGraph::new(true);
        g.record_temporal_fact("user:city", "f_city_1", 1, "Seattle", 100, None);
        g.record_temporal_fact("user:city", "f_city_2", 2, "Austin", 200, None);
        g.record_temporal_fact("user:city", "f_city_3", 3, "Chicago", 300, None);

        assert_eq!(g.as_of("user:city", 99), None);
        assert_eq!(g.as_of("user:city", 150).unwrap().value, "Seattle");
        assert_eq!(g.as_of("user:city", 250).unwrap().value, "Austin");
        assert_eq!(g.as_of("user:city", 350).unwrap().value, "Chicago");
        assert_eq!(g.profile_as_of("user:city", 250).len(), 2);
    }

    #[test]
    fn d8_out_of_order_backfill_closes_valid_to_without_resurrection() {
        let mut g = TemporalEventGraph::new(true);
        // Newer explicitly bounded entry ingested first, then older open entry backfilled later.
        g.record_temporal_fact("user:city", "f_austin", 2, "Austin", 200, Some(300));
        g.record_temporal_fact("user:city", "f_seattle", 1, "Seattle", 100, None);

        assert_eq!(
            g.as_of("user:city", 150).unwrap().value,
            "Seattle",
            "backfilled version active in [100, 200)"
        );
        assert_eq!(g.as_of("user:city", 250).unwrap().value, "Austin");
        assert_eq!(
            g.as_of("user:city", 350),
            None,
            "backfilled entry must NOT resurrect after [200, 300) expired"
        );
        let prof = g.profile_as_of("user:city", 400);
        let intervals: Vec<(&str, i64, Option<i64>)> = prof
            .iter()
            .map(|v| (v.value.as_str(), v.valid_from, v.valid_to))
            .collect();
        assert_eq!(
            intervals,
            vec![("Seattle", 100, Some(200)), ("Austin", 200, Some(300))]
        );

        // Middle backfill [150, None) tightens 100->150 and clamps 150->200 identically.
        g.record_temporal_fact("user:city", "f_denver", 3, "Denver", 150, None);
        let prof2: Vec<(&str, i64, Option<i64>)> = g
            .profile_as_of("user:city", 400)
            .iter()
            .map(|v| (v.value.as_str(), v.valid_from, v.valid_to))
            .collect();
        assert_eq!(
            prof2,
            vec![
                ("Seattle", 100, Some(150)),
                ("Denver", 150, Some(200)),
                ("Austin", 200, Some(300)),
            ]
        );
    }

    #[test]
    fn d8_flag_default_off_and_expand_noop() {
        assert!(!enabled_from_opt(None));
        assert!(!enabled_from_opt(Some("0")));
        assert!(enabled_from_opt(Some("1")));

        let mut g = TemporalEventGraph::new(false);
        g.upsert_event_link("ep1", "f1", 10);
        g.upsert_event_link("ep1", "f2", 20);
        assert!(g.coactivate_event_siblings(&[(10, 1.0)]).is_empty());
        let mut map = HashMap::from([(10u64, 5.0)]);
        g.expand_recall_pool(&mut map);
        assert_eq!(map.len(), 1);
        assert!(!map.contains_key(&20));
    }

    #[test]
    fn d8_uuid_version_collision_is_independently_retrievable() {
        let uuid_v4 = "550e8400-e29b-41d4-a716-446655440000";
        let uuid_v7 = "550e8400-e29b-71d4-a716-446655440000";
        assert_ne!(uuid_v4, uuid_v7);

        let mut g = TemporalEventGraph::new(true);
        let l1 = g.upsert_event_link("ep1", uuid_v4, 101);
        let l2 = g.upsert_event_link("ep2", uuid_v7, 102);

        assert_eq!(
            g.link_count(),
            2,
            "two distinct UUID versions must produce 2 link nodes"
        );
        assert_ne!(
            l1, l2,
            "colliding derived link_ids must resolve unambiguously"
        );
        assert_eq!(g.get_link(uuid_v4).unwrap().fact_id, uuid_v4);
        assert_eq!(g.get_link(uuid_v4).unwrap().node_id, 101);
        assert_eq!(g.get_link(uuid_v7).unwrap().fact_id, uuid_v7);
        assert_eq!(g.get_link(uuid_v7).unwrap().node_id, 102);
    }

    #[test]
    fn d8_reassignment_updates_links_and_stops_stale_sibling_coactivation() {
        let mut g = TemporalEventGraph::new(true);
        g.upsert_event_link("ep_old", "fact_a", 10);
        g.upsert_event_link("ep_old", "fact_old_sib", 11);
        g.upsert_event_link("ep_new", "fact_new_sib", 12);

        // Identical retry stays idempotent
        let l_same = g.upsert_event_link("ep_old", "fact_a", 10);
        assert_eq!(g.get_link("fact_a").unwrap().link_id, l_same);

        // Reassign fact_a from ep_old -> ep_new
        let l_moved = g.upsert_event_link("ep_new", "fact_a", 10);
        assert_eq!(l_same, l_moved);
        assert_eq!(g.link_count(), 3);
        assert_eq!(g.get_link("fact_a").unwrap().event_id, "ep_new");

        let sibs = g.coactivate_event_siblings(&[(10, 1.0)]);
        assert!(
            sibs.iter().any(|(id, _)| *id == 12),
            "reassigned node must coactivate new ep_new sibling 12"
        );
        assert!(
            !sibs.iter().any(|(id, _)| *id == 11),
            "reassigned node must NOT coactivate stale ep_old sibling 11"
        );
    }

    #[test]
    fn d8_inverted_interval_is_ignored_without_clamping_prior_history() {
        let mut g = TemporalEventGraph::new(true);
        g.record_temporal_fact("user:role", "f1", 1, "engineer", 100, None);
        g.record_temporal_fact("user:role", "f_bad_eq", 2, "invalid", 200, Some(200));
        g.record_temporal_fact("user:role", "f_bad_inv", 3, "invalid", 250, Some(200));
        assert_eq!(g.as_of("user:role", 300).unwrap().value, "engineer");
        assert_eq!(g.profile_as_of("user:role", 300).len(), 1);
    }
}
