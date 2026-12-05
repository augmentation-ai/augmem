//! CONSOLIDATION — the between-session pass.
//!
//! Lineage: the V1 `core/consolidator.py` (the v1 prototype source).
//! This is the ground-up V2 port of its *grouping* half:
//! clusters of low-signal fast-store rows in the same namespace-parent are
//! abstracted into ONE slow-store gist; the originals are never deleted.
//!
//! What is ported, and what is deliberately NOT:
//!
//!   PORTED (constants preserved verbatim):
//!   * `BASE_RATE` 0.1 / `PRUNE_THRESHOLD` 0.05   — consolidator.py `decay` cfg.
//!   * 24h recency guard — consolidator.py:590's `last_reinforced < now-1day`
//!     predicate: rows touched inside a day do not decay and are not consumed.
//!   * immune-core / Phi-motif exemption (consolidator.py:774-805
//!     `core_protect` + cycle-bridge encoding guard) — `dual_class == "00"` and
//!     `is_phi_motif` rows are never consumed, mirroring the same guard inside
//!     `Node::demote_low_signal`.
//!   * `K >= 5` cluster minimum — the live 48-step sleep cycle's grouping
//!     quorum; below it a namespace is noise, not a pattern.
//!
//!   NOT PORTED (no V2 counterpart exists yet; see wiki/sleep-minimal-design.md):
//!   * embedding cosine clustering (`_cluster`, threshold 0.65) — D3: the V2
//!     engine has no embedding model by policy. Grouping is by namespace-parent
//!     only, which is exact where the live clusterer was approximate.
//!   * surprise/chromatin retention weighting, AAAK complement tokens,
//!     Ebbinghaus importance decay. The V2 SRS (`srs.rs`) replaces the decay
//!     model wholesale; decay at read time means there is no decay job here.
//!
//! THE CONTRACT (same three invariants as `Node::consolidate_into`):
//!   1. Originals are NEVER deleted, NEVER invalidated. Only `reach` moves
//!      (Ambient -> OnDemand, reason ConsolidatedInto), which `reinstate()`
//!      reverses exactly.
//!   2. The gist is `Class::Derived` + slow-store (`MemType::Semantic`) and
//!      carries `derived_from` = the premise ids, so consolidation is walkable
//!      both directions and auditable.
//!   3. Idempotent by construction: premises leave the Ambient lane when
//!      consumed, and `consolidate_into` refuses slow-store and
//!      already-consolidated rows. A second pass over the same store finds
//!      nothing to do.

use crate::node::{Class, MemType, Node, Reach};
use crate::store::Store;

/// consolidator.py `decay.base_rate = 0.1`. Kept for lineage; the V2 decay
/// model is the FSRS retrievability curve in `srs.rs`, not a nightly job.
pub const BASE_RATE: f64 = 0.1;

/// consolidator.py `decay.prune_threshold = 0.05`. The accessibility below
/// which a row is consolidation-grade signal; `sleep::DEMOTE_FLOOR` (0.5) is
/// the stricter, cheaper demotion bar that fires first in the cycle.
pub const PRUNE_THRESHOLD: f64 = 0.05;

/// Minimum cluster size before a namespace-parent yields a gist. Below K=5
/// the cluster is noise, not a pattern — the live cycle's quorum.
pub const MIN_GROUP: usize = 5;

/// consolidator.py:590's recency predicate: rows younger than 24h are not
/// consumed by the between-session pass. A brand-new row has had no chance to
/// be retrieved; treating its silence as low signal is demoting on ignorance.
pub const RECENCY_GUARD_SECS: i64 = 86_400;

/// The namespace PARENT is the grouping key: everything up to the last path
/// segment. A namespace with no separator groups by itself. "project/x/y" and
/// "project/x/z" are siblings under "project/x"; the leaf is the row's own
/// address, not a cluster.
pub fn namespace_parent(namespace: &str) -> &str {
    match namespace.rfind('/') {
        Some(i) => &namespace[..i],
        None => namespace,
    }
}

/// What one pass did. Returned, not logged, so the sleep cycle can put the
/// numbers in its own persisted report and tests can assert them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Gist nodes created this pass.
    pub gists: u64,
    /// Episode rows marked `consolidated_into` a gist this pass.
    pub premises: u64,
    /// Clusters that met the K >= 5 quorum (whether or not all rows yielded).
    pub clusters: u64,
}

/// Is this row eligible to become a premise right now?
///
/// Eligible = live, NOT a chunk, FAST store, still Ambient (never-retrieved:
/// `memory == None`), outside the 24h recency guard, and NOT prune-immune
/// (immune core / Phi-motif, the same exemption `demote_low_signal` applies).
///
/// The `memory == None` clause is a deliberate consequence of cycle ORDER:
/// `sleep` runs demote BEFORE this pass, and demote has already moved every
/// decayed-but-retrieved row to OnDemand. What is left for consolidation is
/// exactly the never-retrieved bulk — the rows with no retrieval evidence at
/// all, which is the live system's "unloved corpus" and the thing the
/// slow store exists to abstract.
fn eligible(n: &Node, now: i64) -> bool {
    n.is_live()
        && !n.is_chunk()
        && n.mem_type.is_fast()
        && n.reach == Reach::Ambient
        && n.memory.is_none()
        && n.created_at <= now - RECENCY_GUARD_SECS
        && n.dual_class.as_deref() != Some("00")
        && !n.is_phi_motif
}

/// ONE between-session pass. Scans the fast store, groups eligible Ambient
/// rows by namespace-parent, and for every group with K >= `MIN_GROUP` rows
/// writes one `Class::Derived` gist whose `derived_from` is the premise ids
/// and whose content is the ordered premise title list, then marks each
/// premise via `Node::consolidate_into` (which moves only `reach`, reversibly).
///
/// Commits once. Idempotent: consumed premises are no longer Ambient, so a
/// second pass over an unchanged store reports all zeros.
pub fn pass(store: &mut Store, now: i64) -> crate::store::Result<PassReport> {
    // MG-1: a failed lock scan is never "nothing is locked" (the landed scoped helper, as in
    // scoped::run_dedup). Nothing has been read or written yet, so the refusal is clean.
    crate::scoped::validate_lock_tables(store)?;
    let mut groups: std::collections::HashMap<String, Vec<Node>> = std::collections::HashMap::new();
    store.for_each_node(&mut |n| {
        // W6-P1: a gist never mixes owner spaces and never summarises a
        // record whose reads are restricted (its titles would leak). Every
        // pre-W6 row has no space and no ACL: grouping unchanged.
        if eligible(&n, now) && n.acl_read.is_empty() {
            let key = match &n.owner_space {
                None => namespace_parent(&n.namespace).to_string(),
                Some(sp) => format!("@{sp}\u{0}{}", namespace_parent(&n.namespace)),
            };
            // MG-1: refine the legacy key above (owner_space + namespace-parent) with the organization
            // (landed scoped::org_key) and the ACL lists in STORED order: not normalised, so [a, b] and
            // [b, a] are different groups (never looser than scoped::scope_key). `{:?}` quotes every
            // element, so distinct scopes cannot collapse into one key string. acl_read is empty here
            // (guard above); it stays in the key so the invariant is local.
            let key = format!(
                "{key}\u{0}{:?}\u{0}{:?}\u{0}{:?}",
                crate::scoped::org_key(&n),
                n.acl_read,
                n.acl_write
            );
            groups.entry(key).or_default().push(n);
        }
        true
    })?;

    let mut report = PassReport::default();
    for (_ns, mut rows) in groups {
        // MG-1: a locked node (node lock, or covered by a namespace lock) is never consolidated,
        // regardless of the SUBSTRATE_LOCK_ENFORCE setting (the global default is unchanged). Dropping it here
        // also keeps its title out of the gist body and its row out of the MIN_GROUP quorum.
        rows.retain(|n| !crate::supersede::is_locked(store, n.id));
        if rows.len() < MIN_GROUP {
            continue;
        }
        report.clusters += 1;
        // Deterministic order: by id. The gist's title list and derived_from
        // are a stable function of the premise set, so two runs over the same
        // cluster produce the same gist content.
        rows.sort_by_key(|n| n.id);

        let gid = store.alloc_ids(1);
        let titles: Vec<&str> = rows.iter().map(|n| n.title.as_str()).collect();
        let mut gist = Node::new(
            gid,
            format!("gist of {}", namespace_parent(&rows[0].namespace)),
            titles
                .iter()
                .map(|t| format!("- {t}"))
                .collect::<Vec<_>>()
                .join("\n"),
            namespace_parent(&rows[0].namespace),
            Class::Derived,
            "agent:consolidator",
            now,
        );
        gist.owner_space = rows[0].owner_space.clone();
        // MG-1: the gist carries the organization and write ACL its premises share (identical by
        // the grouping key), so a tenant's gist is never an organization-less summary of its rows.
        gist.organization = rows[0].organization.clone();
        gist.acl_write = rows[0].acl_write.clone();
        gist.mem_type = MemType::Semantic; // the slow store IS the output of consolidation
        let mut consolidated_ids = Vec::new();
        for p in &mut rows {
            if p.consolidate_into(gid, now) {
                // W3-P3: consolidation is a typed Proposer. Flag off: always
                // Write. Flag on: a locked premise is refused (left as is).
                if crate::supersede::Proposer::sleep_consolidation().gate(
                    store,
                    p.id,
                    crate::supersede::Action::Consolidate,
                    None,
                    "consolidation",
                    now,
                )? != crate::supersede::Gate::Write
                {
                    continue;
                }
                consolidated_ids.push(p.id);
                store.put_node(p)?;
            }
        }
        if consolidated_ids.is_empty() {
            // Every premise refused (already consolidated elsewhere, or a
            // concurrent writer moved them). Write no orphan gist.
            continue;
        }
        gist.derived_from = consolidated_ids.clone();
        store.put_node(&gist)?;
        report.gists += 1;
        report.premises += consolidated_ids.len() as u64;
    }

    // S13: delta-default batch commit (consolidation gists are a multi-key batch; the scaled cap
    // degrades to a full commit when exceeded).
    let cap = store.s13_max_delta()?;
    store.commit_delta(cap)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::ReachReason;
    use crate::store::Store;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("consol-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn episode(id: u64, title: &str, ns: &str, now: i64, age_days: i64) -> Node {
        let mut n = Node::new(
            id,
            title,
            format!("content of {title}"),
            ns,
            Class::Memory,
            "agent:test",
            now - age_days * 86_400,
        );
        n.mem_type = MemType::Episodic;
        n
    }

    #[test]
    fn five_siblings_yield_one_gist_and_reversible_premises() {
        let now = 1_800_000_000;
        let dir = scratch("five");
        let mut st = Store::open(&dir, 1).expect("open");
        for i in 0..5 {
            st.put_node(&episode(
                10 + i,
                &format!("ep-{i}"),
                "project/sleep/ns-a",
                now,
                3,
            ))
            .unwrap();
        }
        st.commit().unwrap();

        let r = pass(&mut st, now).unwrap();
        assert_eq!(r.gists, 1, "one gist for the K=5 cluster");
        assert_eq!(r.premises, 5);
        assert_eq!(r.clusters, 1);

        let mut gist: Option<Node> = None;
        let mut premises = Vec::new();
        st.for_each_node(&mut |n| {
            if n.class == Class::Derived {
                gist = Some(n);
            } else {
                premises.push(n);
            }
            true
        })
        .unwrap();
        let gist = gist.expect("gist exists");
        assert_eq!(gist.mem_type, MemType::Semantic, "gist is slow-store");
        assert!(gist.derived_from.contains(&10) && gist.derived_from.len() == 5);
        // walkable BOTH directions
        for p in &premises {
            assert_eq!(p.consolidated_into, Some(gist.id));
            assert_eq!(p.reach, Reach::OnDemand);
            assert_eq!(p.reach_reason, ReachReason::ConsolidatedInto);
            assert!(p.is_reversibly_demoted(), "inverse retained");
            assert!(
                p.is_live() && p.valid_to.is_none(),
                "original never deleted/invalidated"
            );
            assert!(gist.derived_from.contains(&p.id));
        }
    }

    #[test]
    fn below_quorum_is_untouched() {
        let now = 1_800_000_000;
        let dir = scratch("quorum");
        let mut st = Store::open(&dir, 1).expect("open");
        for i in 0..4 {
            st.put_node(&episode(
                20 + i,
                &format!("ep-{i}"),
                "project/sleep/ns-b",
                now,
                3,
            ))
            .unwrap();
        }
        st.commit().unwrap();
        let r = pass(&mut st, now).unwrap();
        assert_eq!(PassReport::default(), r, "K=4 < MIN_GROUP: nothing happens");
    }

    #[test]
    fn second_pass_is_idempotent() {
        let now = 1_800_000_000;
        let dir = scratch("idem");
        let mut st = Store::open(&dir, 1).expect("open");
        for i in 0..6 {
            st.put_node(&episode(
                30 + i,
                &format!("ep-{i}"),
                "project/sleep/ns-c",
                now,
                3,
            ))
            .unwrap();
        }
        st.commit().unwrap();
        let first = pass(&mut st, now).unwrap();
        assert_eq!(first.gists, 1);
        let second = pass(&mut st, now).unwrap();
        assert_eq!(
            PassReport::default(),
            second,
            "consumed premises are no longer Ambient: nothing left to do"
        );
    }

    #[test]
    fn recency_guard_protects_new_rows() {
        let now = 1_800_000_000;
        let dir = scratch("recency");
        let mut st = Store::open(&dir, 1).expect("open");
        for i in 0..5 {
            // created 2h ago: inside the 24h guard
            st.put_node(&episode(
                40 + i,
                &format!("ep-{i}"),
                "project/sleep/ns-d",
                now,
                0,
            ))
            .unwrap();
        }
        st.commit().unwrap();
        let r = pass(&mut st, now).unwrap();
        assert_eq!(
            PassReport::default(),
            r,
            "rows < 24h old are never consumed"
        );
    }

    #[test]
    fn immune_core_and_phi_are_exempt() {
        let now = 1_800_000_000;
        let dir = scratch("immune");
        let mut st = Store::open(&dir, 1).expect("open");
        for i in 0..5 {
            let mut n = episode(50 + i, &format!("ep-{i}"), "project/sleep/ns-e", now, 3);
            if i == 0 {
                n.dual_class = Some("00".into()); // immune core
            }
            if i == 1 {
                n.is_phi_motif = true; // cycle-bridge conduit
            }
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let r = pass(&mut st, now).unwrap();
        // K drops to 3 eligible -> below quorum, nothing consumed
        assert_eq!(PassReport::default(), r);
        let n0 = st.get_node(50).unwrap().unwrap();
        let n1 = st.get_node(51).unwrap().unwrap();
        assert_eq!(n0.reach, Reach::Ambient, "immune core survives");
        assert_eq!(n1.reach, Reach::Ambient, "phi conduit survives");
    }

    #[test]
    fn namespace_parent_groups_siblings_not_leaves() {
        assert_eq!(namespace_parent("project/x/y"), "project/x");
        assert_eq!(namespace_parent("project/x/z"), "project/x");
        assert_eq!(namespace_parent("flat"), "flat");
    }

    // ===================================================================================
    // Consolidation scope + lock tests.
    // ===================================================================================

    const MG_NS: &str = "project/mg/ns";
    const MG_NOW: i64 = 1_800_000_000;

    fn mg_org(tenant: &str) -> Option<crate::organization::Scope> {
        Some(crate::organization::Scope::new(tenant, "p1").unwrap())
    }
    fn mg_user(s: &str) -> crate::acl::Principal {
        crate::acl::Principal::parse(s).unwrap()
    }
    fn mg_names(v: &[crate::acl::Principal]) -> Vec<String> {
        v.iter().map(|p| p.as_str().to_owned()).collect()
    }
    /// `n` episodes aged past every guard: ids first..first+n, titles `<tag>-<i>`, all in `ns`.
    fn mg_rows(first: u64, n: u64, tag: &str, ns: &str, tweak: &dyn Fn(&mut Node)) -> Vec<Node> {
        (0..n)
            .map(|i| {
                let mut e = episode(first + i, &format!("{tag}-{i}"), ns, MG_NOW, 3);
                tweak(&mut e);
                e
            })
            .collect()
    }
    fn mg_open(name: &str, groups: Vec<Vec<Node>>) -> (Store, PathBuf) {
        let dir = scratch(name);
        let mut st = Store::open(&dir, 1).expect("open");
        for n in groups.iter().flatten() {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();
        (st, dir)
    }
    fn mg_lock_node(st: &mut Store, id: u64) {
        st.ensure_table(crate::supersede::LOCKS).unwrap();
        st.put_raw(crate::supersede::LOCKS, &id.to_be_bytes(), b"{}")
            .unwrap();
        st.commit().unwrap();
    }
    fn mg_lock_ns(st: &mut Store, ns: &str) {
        st.ensure_table(crate::supersede::NS_LOCKS).unwrap();
        st.put_raw(crate::supersede::NS_LOCKS, ns.as_bytes(), b"{}")
            .unwrap();
        st.commit().unwrap();
    }
    fn mg_gists(st: &Store) -> Vec<Node> {
        let mut v = Vec::new();
        st.for_each_node(&mut |n| {
            if n.class == Class::Derived {
                v.push(n);
            }
            true
        })
        .unwrap();
        v.sort_by_key(|n| n.id);
        v
    }
    fn mg_json(st: &Store, id: u64) -> String {
        serde_json::to_string(&st.get_node(id).unwrap().unwrap()).unwrap()
    }
    fn mg_untouched(st: &Store, ids: &[u64]) -> bool {
        ids.iter().all(|&id| {
            let n = st.get_node(id).unwrap().unwrap();
            n.reach == Reach::Ambient && n.consolidated_into.is_none() && n.reach_prior.is_none()
        })
    }
    fn mg_ids(first: u64, n: u64) -> Vec<u64> {
        (first..first + n).collect()
    }

    /// GAP-1: two tenants in one namespace parent used to make ONE organization-less gist.
    #[test]
    fn mg_gist_never_mixes_organizations() {
        let (mut st, dir) = mg_open(
            "mg-org-two",
            vec![
                mg_rows(100, 5, "ta", MG_NS, &|n: &mut Node| {
                    n.organization = mg_org("tenant-a")
                }),
                mg_rows(110, 5, "tb", MG_NS, &|n: &mut Node| {
                    n.organization = mg_org("tenant-b")
                }),
            ],
        );
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!((r.gists, r.premises, r.clusters), (2, 10, 2), "{r:?}");
        let gists = mg_gists(&st);
        assert_eq!(gists.len(), 2);
        let ga = gists
            .iter()
            .find(|g| g.derived_from.contains(&100))
            .expect("tenant-a gist");
        let gb = gists
            .iter()
            .find(|g| g.derived_from.contains(&110))
            .expect("tenant-b gist");
        assert_ne!(ga.id, gb.id);
        assert_eq!(
            ga.organization,
            mg_org("tenant-a"),
            "the gist carries its premises' organization"
        );
        assert_eq!(gb.organization, mg_org("tenant-b"));
        assert_eq!((ga.derived_from.len(), gb.derived_from.len()), (5, 5));
        assert!(
            !ga.content.contains("tb-") && !gb.content.contains("ta-"),
            "titles leaked across tenants"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// GAP-1, the sharp form: 4 + 4 rows used to reach K = 5 as one mixed group. Now each tenant is below quorum.
    #[test]
    fn mg_organizations_that_each_fall_below_quorum_yield_no_gist() {
        let (mut st, dir) = mg_open(
            "mg-org-four",
            vec![
                mg_rows(100, 4, "ta", MG_NS, &|n: &mut Node| {
                    n.organization = mg_org("tenant-a")
                }),
                mg_rows(110, 4, "tb", MG_NS, &|n: &mut Node| {
                    n.organization = mg_org("tenant-b")
                }),
            ],
        );
        let rows = st.node_row_count();
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!(
            PassReport::default(),
            r,
            "tenants were consolidated together: {r:?}"
        );
        assert!(mg_gists(&st).is_empty());
        assert_eq!(st.node_row_count(), rows, "no node was written");
        assert!(mg_untouched(
            &st,
            &[mg_ids(100, 4), mg_ids(110, 4)].concat()
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Pre-scope rows (no organization, no ACL) group exactly as before.
    #[test]
    fn mg_unscoped_legacy_rows_group_exactly_as_before() {
        let (mut st, dir) = mg_open(
            "mg-legacy",
            vec![mg_rows(100, 5, "lg", MG_NS, &|_: &mut Node| {})],
        );
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!((r.gists, r.premises, r.clusters), (1, 5, 1), "{r:?}");
        let g = &mg_gists(&st)[0];
        assert!(g.organization.is_none() && g.acl_write.is_empty() && g.acl_read.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// GAP-1b: acl_write is part of the scope. ACL list ORDER is not normalised (coordinator rule): [alice, bob] and
    /// [bob, alice] are different groups, which can only split more than scoped::scope_key would, never merge.
    #[test]
    fn mg_gist_never_mixes_write_acls_and_does_not_normalise_their_order() {
        // (a) 4 + 4 across two write-ACLs: nothing.
        let (mut st, dir) = mg_open(
            "mg-acl-four",
            vec![
                mg_rows(100, 4, "al", MG_NS, &|n: &mut Node| {
                    n.acl_write = vec![mg_user("user:alice")]
                }),
                mg_rows(110, 4, "op", MG_NS, &|_: &mut Node| {}),
            ],
        );
        assert_eq!(
            PassReport::default(),
            pass(&mut st, MG_NOW).unwrap(),
            "write-ACL sets were mixed"
        );
        assert!(mg_gists(&st).is_empty());
        let _ = std::fs::remove_dir_all(dir);

        // (b) 5 + 5: two gists, each carrying its own acl_write.
        let (mut st, dir) = mg_open(
            "mg-acl-five",
            vec![
                mg_rows(100, 5, "al", MG_NS, &|n: &mut Node| {
                    n.acl_write = vec![mg_user("user:alice")]
                }),
                mg_rows(110, 5, "op", MG_NS, &|_: &mut Node| {}),
            ],
        );
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!((r.gists, r.premises), (2, 10), "{r:?}");
        let gists = mg_gists(&st);
        let ga = gists
            .iter()
            .find(|g| g.derived_from.contains(&100))
            .unwrap();
        let go = gists
            .iter()
            .find(|g| g.derived_from.contains(&110))
            .unwrap();
        assert_eq!(mg_names(&ga.acl_write), vec!["user:alice".to_string()]);
        assert!(go.acl_write.is_empty());
        let _ = std::fs::remove_dir_all(dir);

        // (c) order is significant: 3 + 2 rows with [alice, bob] vs [bob, alice] stay in two groups below the quorum.
        let (mut st, dir) = mg_open(
            "mg-acl-order",
            vec![
                mg_rows(100, 3, "x", MG_NS, &|n: &mut Node| {
                    n.acl_write = vec![mg_user("user:alice"), mg_user("user:bob")]
                }),
                mg_rows(110, 2, "y", MG_NS, &|n: &mut Node| {
                    n.acl_write = vec![mg_user("user:bob"), mg_user("user:alice")]
                }),
            ],
        );
        assert_eq!(
            PassReport::default(),
            pass(&mut st, MG_NOW).unwrap(),
            "ACL order was normalised"
        );
        let _ = std::fs::remove_dir_all(dir);

        // (d) control: the SAME list in the same order, 3 + 2 rows, is one scope and reaches the quorum.
        let (mut st, dir) = mg_open(
            "mg-acl-same",
            vec![
                mg_rows(100, 3, "x", MG_NS, &|n: &mut Node| {
                    n.acl_write = vec![mg_user("user:alice"), mg_user("user:bob")]
                }),
                mg_rows(110, 2, "y", MG_NS, &|n: &mut Node| {
                    n.acl_write = vec![mg_user("user:alice"), mg_user("user:bob")]
                }),
            ],
        );
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!((r.gists, r.premises, r.clusters), (1, 5, 1), "{r:?}");
        assert_eq!(
            mg_names(&mg_gists(&st)[0].acl_write),
            vec!["user:alice".to_string(), "user:bob".to_string()]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// GAP-4 (consolidation half): with SUBSTRATE_LOCK_ENFORCE off (the default) a locked premise used to be
    /// consolidated and its title listed in the gist. Now it is excluded before the quorum.
    #[test]
    fn mg_locked_premise_is_never_consolidated_and_its_title_stays_out_of_the_gist() {
        let (mut st, dir) = mg_open(
            "mg-lock-node",
            vec![mg_rows(200, 6, "lk", MG_NS, &|_: &mut Node| {})],
        );
        assert!(
            !st.lock_enforce(),
            "default: enforcement off, the case MG-1 changes"
        );
        mg_lock_node(&mut st, 202);
        let before = mg_json(&st, 202);
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!((r.gists, r.premises, r.clusters), (1, 5, 1), "{r:?}");
        assert_eq!(
            mg_json(&st, 202),
            before,
            "the locked row is byte-identical"
        );
        let gists = mg_gists(&st);
        assert_eq!(gists.len(), 1);
        assert!(!gists[0].derived_from.contains(&202));
        assert!(
            !gists[0].content.contains("- lk-2"),
            "a locked row's title was summarised: {}",
            gists[0].content
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A locked row also stops being counted toward the K = 5 quorum.
    #[test]
    fn mg_a_locked_row_below_quorum_blocks_the_cluster() {
        let (mut st, dir) = mg_open(
            "mg-lock-quorum",
            vec![mg_rows(200, 5, "lk", MG_NS, &|_: &mut Node| {})],
        );
        mg_lock_node(&mut st, 200);
        let rows = st.node_row_count();
        assert_eq!(PassReport::default(), pass(&mut st, MG_NOW).unwrap());
        assert_eq!(st.node_row_count(), rows);
        assert!(mg_untouched(&st, &mg_ids(200, 5)));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Namespace locks: a lock on the parent covers every child; a lock on one child covers only that subtree and
    /// never the gist's own (parent) namespace.
    #[test]
    fn mg_namespace_lock_covers_its_subtree_only() {
        // (a) lock on the parent: nothing consolidates.
        let (mut st, dir) = mg_open(
            "mg-ns-parent",
            vec![mg_rows(300, 5, "p", "project/mg/a", &|_: &mut Node| {})],
        );
        mg_lock_ns(&mut st, "project/mg");
        assert_eq!(PassReport::default(), pass(&mut st, MG_NOW).unwrap());
        assert!(mg_untouched(&st, &mg_ids(300, 5)));
        let _ = std::fs::remove_dir_all(dir);

        // (b) lock on child `a`: its 3 rows are excluded, sibling `b`'s 5 rows still make one gist in `project/mg`.
        let (mut st, dir) = mg_open(
            "mg-ns-child",
            vec![
                mg_rows(310, 3, "a", "project/mg/a", &|_: &mut Node| {}),
                mg_rows(320, 5, "b", "project/mg/b", &|_: &mut Node| {}),
            ],
        );
        mg_lock_ns(&mut st, "project/mg/a");
        let r = pass(&mut st, MG_NOW).unwrap();
        assert_eq!((r.gists, r.premises, r.clusters), (1, 5, 1), "{r:?}");
        assert!(
            mg_untouched(&st, &mg_ids(310, 3)),
            "rows in the locked subtree were touched"
        );
        let g = &mg_gists(&st)[0];
        assert!(
            g.derived_from.iter().all(|id| (320..325).contains(id)),
            "{:?}",
            g.derived_from
        );
        assert_eq!(g.namespace, "project/mg");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A lock marker that cannot be read is never "nothing is locked": the pass refuses and writes nothing.
    #[test]
    fn mg_unreadable_lock_marker_fails_closed_and_writes_nothing() {
        let (mut st, dir) = mg_open(
            "mg-lock-bad",
            vec![mg_rows(400, 5, "bad", MG_NS, &|_: &mut Node| {})],
        );
        st.ensure_table(crate::supersede::NS_LOCKS).unwrap();
        st.put_raw(crate::supersede::NS_LOCKS, b"project", b"not json")
            .unwrap();
        st.commit().unwrap();
        let rows = st.node_row_count();
        assert!(
            pass(&mut st, MG_NOW).is_err(),
            "an unreadable lock marker must refuse the pass"
        );
        assert_eq!(st.node_row_count(), rows);
        assert!(mg_gists(&st).is_empty());
        assert!(mg_untouched(&st, &mg_ids(400, 5)));
        let _ = std::fs::remove_dir_all(dir);
    }
}
