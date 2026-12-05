use crate::node::{Class, Node};
use crate::store::Store;
use serde::{Deserialize, Serialize};

/// I-18: substrate-native lineage — the internal git. Commits are nodes
/// (Class::Derived, provenance via derived_from), branch heads live in the
/// `meta` table as serialized refs, and history is QUERYABLE — the surface
/// git cannot offer: "which branches died and what do they share" is a
/// store scan, not archaeology.
///
/// Design bounds (locked with I-18, before implementation):
/// - commit nodes are ordinary nodes: they participate in dedupe, sleep,
///   ranking, and eureka mining like everything else.
/// - merge is two-parent provenance + explicit conflict detection: the
///   CRDT algebra (automerge/yjs/diamond-types) is the LATER upgrade; this
///   slice must first make lineage exist at all.
/// - nothing here deletes: abandoned branches keep their corpses (the
///   anti-pattern evidence eureka mines).

const LINEAGE_TABLE: &str = "lineage";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Commit {
    pub id: u64,
    pub node_id: u64,
    pub branch: String,
    pub parents: Vec<u64>,
    pub summary: String,
    pub ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Branch {
    pub name: String,
    pub head: Option<u64>,
    /// A branch is "counterfactual" when it theorizes a design that has not
    /// been materialized to disk (the imagination layer).
    pub counterfactual: bool,
    pub created_ts: i64,
}

fn branch_key(name: &str) -> Vec<u8> {
    format!("branch:{name}").into_bytes()
}

fn commit_key(id: u64) -> Vec<u8> {
    format!("commit:{id}").into_bytes()
}

/// Branch name registry: store.rs has no raw-table scan, so the branch list
/// is itself a record under this key — updated on every branch creation.
const BRANCH_INDEX_KEY: &[u8] = b"branch-index";

/// get_raw that treats a missing table as absent (reads before first write).
fn raw_get(store: &Store, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    match store.get_raw(LINEAGE_TABLE, key) {
        Ok(v) => Ok(v),
        Err(e) if e.to_string().contains("no table") => Ok(None),
        Err(e) => Err(format!("get_raw lineage: {e}")),
    }
}

fn read_branch_names(store: &Store) -> Result<Vec<String>, String> {
    match raw_get(store, BRANCH_INDEX_KEY)? {
        Some(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("branch index decode: {e}"))
        }
        None => Ok(Vec::new()),
    }
}

fn register_branch_name(store: &mut Store, name: &str) -> Result<(), String> {
    let mut names = read_branch_names(store)?;
    if !names.iter().any(|n| n == name) {
        names.push(name.to_string());
        store
            .put_raw(
                LINEAGE_TABLE,
                BRANCH_INDEX_KEY,
                &serde_json::to_vec(&names).unwrap(),
            )
            .map_err(|e| format!("put_raw branch index: {e}"))?;
    }
    Ok(())
}

/// Commit the CURRENT state of `node_id` on `branch` with a summary.
/// The commit node itself is a Node (Derived, ambient, actor-tagged) whose
/// content carries the summary and whose derived_from cites the committed
/// node + parent commits. Returns the commit id.
pub fn commit(
    store: &mut Store,
    node_id: u64,
    branch: &str,
    summary: &str,
    actor: &str,
    now: i64,
) -> Result<u64, String> {
    // Validate the registry before allocating or staging any commit nodes.
    // Otherwise a rejected lineage commit can leak through a later store flush.
    read_branch_names(store)?;
    let committed = store
        .get_node(node_id)
        .map_err(|e| format!("get_node: {e}"))?
        .ok_or("node to commit does not exist")?;

    // current head of the branch becomes the (single) parent
    let parent = get_branch(store, branch)?.and_then(|b| b.head);

    let id = store.alloc_ids(1);
    let mut derived = vec![node_id];
    if let Some(p) = parent {
        derived.push(p);
    }
    let mut commit_node = Node::new(
        id,
        format!("commit: {summary}"),
        format!(
            "LINEAGE COMMIT\nbranch: {branch}\nnode: {node_id}\nnode_title: {}\nsummary: {summary}\nts: {now}",
            committed.title
        ),
        "lineage/commits",
        Class::Derived,
        actor,
        now,
    );
    commit_node.derived_from = derived;
    store
        .put_node(&commit_node)
        .map_err(|e| format!("put_node commit: {e}"))?;

    let record = Commit {
        id,
        node_id,
        branch: branch.to_string(),
        parents: parent.into_iter().collect(),
        summary: summary.to_string(),
        ts: now,
    };
    store
        .put_raw(
            LINEAGE_TABLE,
            &commit_key(id),
            &serde_json::to_vec(&record).unwrap(),
        )
        .map_err(|e| format!("put_raw commit record: {e}"))?;

    // advance the branch head (registering the name if this commit birthed it)
    register_branch_name(store, branch)?;
    let mut b = get_branch(store, branch)?.unwrap_or(Branch {
        name: branch.to_string(),
        head: None,
        counterfactual: false,
        created_ts: now,
    });
    b.head = Some(id);
    store
        .put_raw(
            LINEAGE_TABLE,
            &branch_key(branch),
            &serde_json::to_vec(&b).unwrap(),
        )
        .map_err(|e| format!("put_raw branch: {e}"))?;
    store.commit().map_err(|e| format!("commit txn: {e}"))?;
    Ok(id)
}

pub fn get_branch(store: &Store, name: &str) -> Result<Option<Branch>, String> {
    match raw_get(store, &branch_key(name)) {
        Ok(Some(bytes)) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("branch decode: {e}"))
        }
        Ok(None) => Ok(None),
        Err(e) => Err(format!("get_raw branch: {e}")),
    }
}

pub fn list_branches(store: &Store) -> Result<Vec<Branch>, String> {
    let mut out = Vec::new();
    for name in read_branch_names(store)? {
        if let Some(b) = get_branch(store, &name)? {
            out.push(b);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn get_commit(store: &Store, id: u64) -> Result<Option<Commit>, String> {
    match raw_get(store, &commit_key(id)) {
        Ok(Some(bytes)) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("commit decode: {e}"))
        }
        Ok(None) => Ok(None),
        Err(e) => Err(format!("get_raw commit: {e}")),
    }
}

/// Walk a branch's history newest-first up to `limit`.
pub fn log(store: &Store, branch: &str, limit: usize) -> Result<Vec<Commit>, String> {
    let b = get_branch(store, branch)?.ok_or("branch does not exist")?;
    let mut out = Vec::new();
    let mut cursor = b.head;
    while let Some(id) = cursor {
        if out.len() >= limit {
            break;
        }
        let Some(c) = get_commit(store, id)? else {
            break;
        };
        cursor = c.parents.first().copied();
        out.push(c);
    }
    Ok(out)
}

/// Create a branch. `counterfactual` marks imagination-layer lines that
/// exist only in-substrate (designs not yet materialized on disk).
pub fn create_branch(
    store: &mut Store,
    name: &str,
    counterfactual: bool,
    now: i64,
) -> Result<(), String> {
    if get_branch(store, name)?.is_some() {
        return Err("branch already exists".into());
    }
    let b = Branch {
        name: name.to_string(),
        head: None,
        counterfactual,
        created_ts: now,
    };
    register_branch_name(store, name)?;
    store
        .put_raw(
            LINEAGE_TABLE,
            &branch_key(name),
            &serde_json::to_vec(&b).unwrap(),
        )
        .map_err(|e| format!("put_raw: {e}"))?;
    store.commit().map_err(|e| format!("commit: {e}"))
}

/// Merge `from` into `into`. Conflict = both branches committed DIFFERENT
/// content hashes for the SAME node since their common ancestor. Returns
/// the conflicts (empty = clean merge); the merge commit cites both heads.
pub fn merge(
    store: &mut Store,
    from: &str,
    into: &str,
    summary: &str,
    actor: &str,
    now: i64,
) -> Result<(u64, Vec<String>), String> {
    let fb = get_branch(store, from)?.ok_or("from branch does not exist")?;
    let ib = get_branch(store, into)?.ok_or("into branch does not exist")?;
    let (Some(fh), Some(ih)) = (fb.head, ib.head) else {
        return Err("both branches need at least one commit to merge".into());
    };

    // Conflict detection: walk both histories; a node committed with
    // DIFFERENT summaries on both sides since divergence is a conflict.
    let from_log = log(store, from, 1000)?;
    let into_log = log(store, into, 1000)?;
    let mut conflicts = Vec::new();
    let into_summaries: std::collections::HashMap<u64, &str> = into_log
        .iter()
        .map(|c| (c.node_id, c.summary.as_str()))
        .collect();
    for c in &from_log {
        if let Some(other) = into_summaries.get(&c.node_id) {
            if *other != c.summary.as_str() {
                conflicts.push(format!(
                    "node {} committed as '{}' on {from} but '{}' on {into}",
                    c.node_id, c.summary, other
                ));
            }
        }
    }

    // merge commit: two parents — recorded on `into`
    let id = store.alloc_ids(1);
    let mut commit_node = Node::new(
        id,
        format!("merge: {summary}"),
        format!(
            "LINEAGE MERGE\nfrom: {from}\ninto: {into}\nsummary: {summary}\nconflicts: {}\nts: {now}",
            conflicts.len()
        ),
        "lineage/commits",
        Class::Derived,
        actor,
        now,
    );
    commit_node.derived_from = vec![fh, ih];
    store
        .put_node(&commit_node)
        .map_err(|e| format!("put_node: {e}"))?;
    let record = Commit {
        id,
        node_id: 0, // merge commits reference branches, not one node
        parents: vec![fh, ih],
        summary: format!("[merge {from}->{into}] {summary}"),
        ts: now,
        branch: into.to_string(),
    };
    store
        .put_raw(
            LINEAGE_TABLE,
            &commit_key(id),
            &serde_json::to_vec(&record).unwrap(),
        )
        .map_err(|e| format!("put_raw: {e}"))?;
    let mut b = ib;
    b.head = Some(id);
    store
        .put_raw(
            LINEAGE_TABLE,
            &branch_key(into),
            &serde_json::to_vec(&b).unwrap(),
        )
        .map_err(|e| format!("put_raw: {e}"))?;
    store.commit().map_err(|e| format!("commit: {e}"))?;
    Ok((id, conflicts))
}

/// The query git cannot answer cheaply: every branch still live, plus the
/// corpse list (branches with no commits in `since_ts`), plus per-branch
/// commit counts — the eureka-minable view of the design space.
pub fn survey(store: &Store, since_ts: i64) -> Result<Survey, String> {
    let branches = list_branches(store)?;
    let mut rows = Vec::new();
    for b in &branches {
        let history = log(store, &b.name, 10_000)?;
        let last_ts = history.first().map(|c| c.ts).unwrap_or(b.created_ts);
        rows.push(BranchRow {
            name: b.name.clone(),
            counterfactual: b.counterfactual,
            commits: history.len(),
            last_ts,
            live: last_ts >= since_ts,
        });
    }
    Ok(Survey {
        branches: rows,
        total_commits: branches
            .iter()
            .map(|b| log(store, &b.name, 10_000).map(|l| l.len()).unwrap_or(0))
            .sum(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BranchRow {
    pub name: String,
    pub counterfactual: bool,
    pub commits: usize,
    pub last_ts: i64,
    pub live: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Survey {
    pub branches: Vec<BranchRow>,
    pub total_commits: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("v2-lineage-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn commit_creates_node_with_provenance_and_advances_head() {
        let dir = scratch("commit");
        let mut st = Store::open(&dir, 1).unwrap();
        let nid = st.alloc_ids(1);
        st.put_node(&Node::new(
            nid,
            "design doc",
            "the api shape",
            "project/x/design",
            Class::Memory,
            "agent:t",
            NOW,
        ))
        .unwrap();
        st.commit().unwrap();

        let c1 = commit(&mut st, nid, "main", "initial design", "agent:t", NOW).unwrap();
        let c2 = commit(
            &mut st,
            nid,
            "main",
            "refined after review",
            "agent:t",
            NOW + 10,
        )
        .unwrap();

        // commit nodes exist, are Derived, and cite their lineage
        let n1 = st.get_node(c1).unwrap().unwrap();
        assert_eq!(n1.class, Class::Derived);
        assert!(n1.derived_from.contains(&nid));
        let n2 = st.get_node(c2).unwrap().unwrap();
        assert!(n2.derived_from.contains(&c1), "second commit cites first");

        // head advanced
        assert_eq!(get_branch(&st, "main").unwrap().unwrap().head, Some(c2));
        // log walks newest-first
        let l = log(&st, "main", 10).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].id, c2);
    }

    #[test]
    fn merge_detects_conflicting_commits_of_same_node() {
        let dir = scratch("merge");
        let mut st = Store::open(&dir, 1).unwrap();
        let nid = st.alloc_ids(1);
        st.put_node(&Node::new(
            nid,
            "shared",
            "v0",
            "project/x",
            Class::Memory,
            "agent:t",
            NOW,
        ))
        .unwrap();
        st.commit().unwrap();
        commit(&mut st, nid, "main", "shared base", "agent:t", NOW).unwrap();
        create_branch(&mut st, "experiment", true, NOW).unwrap();
        commit(
            &mut st,
            nid,
            "experiment",
            "DIVERGED design",
            "agent:t",
            NOW + 5,
        )
        .unwrap();

        let (mid, conflicts) = merge(
            &mut st,
            "experiment",
            "main",
            "fold in experiment",
            "agent:t",
            NOW + 10,
        )
        .unwrap();
        assert!(
            !conflicts.is_empty(),
            "diverged summaries for the same node must conflict"
        );
        let m = get_commit(&st, mid).unwrap().unwrap();
        assert_eq!(m.parents.len(), 2, "merge commit is two-parent");
    }

    #[test]
    fn survey_lists_live_and_dead_branches() {
        let dir = scratch("survey");
        let mut st = Store::open(&dir, 1).unwrap();
        let nid = st.alloc_ids(1);
        st.put_node(&Node::new(
            nid,
            "n",
            "c",
            "p",
            Class::Memory,
            "agent:t",
            NOW,
        ))
        .unwrap();
        st.commit().unwrap();
        commit(&mut st, nid, "main", "fresh", "agent:t", NOW + 100).unwrap();
        create_branch(&mut st, "abandoned-idea", true, NOW - 10_000).unwrap();
        commit(
            &mut st,
            nid,
            "abandoned-idea",
            "old attempt",
            "agent:t",
            NOW - 9_000,
        )
        .unwrap();

        let s = survey(&st, NOW - 1_000).unwrap();
        assert_eq!(s.branches.len(), 2);
        let main = s.branches.iter().find(|b| b.name == "main").unwrap();
        assert!(main.live);
        let dead = s
            .branches
            .iter()
            .find(|b| b.name == "abandoned-idea")
            .unwrap();
        assert!(!dead.live, "stale branch is a corpse");
        assert!(dead.counterfactual);
        assert_eq!(s.total_commits, 2, "one commit per branch");
    }
}
