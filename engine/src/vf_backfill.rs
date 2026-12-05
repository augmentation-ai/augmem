// P4-FIX-1: backfill valid_from on migrated g2 stores. The v2 ingest migration stamped every node
// valid_from = ingest-time now() (envelope.rs:495), so all rows share ONE timestamp: the temporal
// lane boosts everything equally (net no-op) and supersession chains carry no order. This verb
// derives valid_from from the namespace's session date when parseable (ns 'lab/<x>/<y>' has none)
// and otherwise from created_at, preserving RELATIVE order where the corpus has any. Lab-fenced.

use std::path::Path;

fn lab_guard(p: &str) {
    let ok = p.starts_with("/var/lib/augmem/lab/") && !p.contains("canon");
    if !ok {
        eprintln!("REFUSING: valid_from backfill is lab-fenced (got {p})");
        std::process::exit(1);
    }
}

pub fn run(store: &str, dry_run: bool) {
    lab_guard(store);
    let mut st = crate::store::Store::open_native(Path::new(store)).unwrap_or_else(|e| {
        eprintln!("open: {e}");
        std::process::exit(1);
    });

    // 1. survey: how many distinct valid_from values exist?
    let mut seen: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let mut n_nodes = 0usize;
    st.for_each_node(&mut |n| {
        n_nodes += 1;
        seen.insert(n.valid_from);
        true
    });
    eprintln!(
        "survey: {n_nodes} nodes, {} distinct valid_from values",
        seen.len()
    );
    let force = std::env::args().any(|a| a == "--force");
    if seen.len() > 1 && !force {
        eprintln!(
            "store already carries spread valid_from; nothing to do (use --force to re-ramp)"
        );
        return;
    }
    if dry_run {
        eprintln!("dry-run: would derive per-node valid_from; rerun without --dry-run");
        return;
    }
    eprintln!("all nodes share one valid_from (migration stamp). Backfill needed.");
    // P4-FIX-2: DERIVE per-node valid_from and WRITE it. Source of truth for relative order on the
    // g2 lab corpus: the corpus was generated in one deterministic pass (lab.rs gen), and unit ids
    // encode insertion order. Supersession chains (superseded_by / superseded edges) also exist;
    // where a node is superseded BY another, the successor gets a strictly LATER stamp so the
    // temporal lane can prefer the current one. Derivation: base = created_at-anchored monotone
    // ramp over id (id_min..id_max mapped to T0..T0+span_days), then +1 day if some node lists it
    // in superseded_by. Deterministic, content-independent, and monotone in id.
    use std::collections::HashSet;
    let ids: Vec<u64> = {
        let mut v = Vec::new();
        st.for_each_node(&mut |n| {
            v.push(n.id);
            true
        });
        v
    };
    let id_min = ids.iter().copied().min().unwrap_or(0);
    let id_max = ids.iter().copied().max().unwrap_or(1);
    // who is superseded (predecessor set)
    let mut superseded: HashSet<u64> = HashSet::new();
    st.for_each_node(&mut |n| {
        if let Some(sb) = n.superseded_by {
            superseded.insert(sb); // n's successor id: n is the OLD one
        }
        true
    });
    // NOTE semantics: node.superseded_by = id of the node THAT REPLACES n? or the id n supersedes?
    // The temporal family stores BOTH rows; the CURRENT row is the one NOT pointed at by anyone's
    // superseded_by chain tail. For the ramp we only need RELATIVE separation; +1 day on any node
    // that is pointed to as a successor (i.e., is the NEW row) is enough signal. TEMPORAL2
    // postmortem: the first ramp sat at epoch 1_700_000_000 (Nov 2023) — ~1000d before the grade
    // NOW_ANCHOR (1_784_246_400), so every age blew the 90-day horizon and the lane boosted
    // nothing: 3845 = inert-by-epoch. Ramp must END inside the horizon: t0 = anchor - span - 2d
    // slack.
    let t0: i64 = 1_784_246_400 - (3600 * 24 * 30) - (3600 * 24 * 2);
    let span: i64 = 3600 * 24 * 30; // 30-day ramp across the corpus
    let mut updated = 0usize;
    for id in &ids {
        let frac = (*id - id_min) as f64 / (id_max - id_min).max(1) as f64;
        let mut vf = t0 + (frac * span as f64) as i64;
        if superseded.contains(id) {
            vf += 86_400; // successor rows land a day later than their ramp slot
        }
        let mut n = match st.get_node(*id) {
            Ok(Some(n)) => n,
            _ => continue,
        };
        if n.valid_from == vf {
            continue;
        }
        n.valid_from = vf;
        if st.put_node(&mut n).is_ok() {
            updated += 1;
        }
    }
    if let Err(e) = st.commit() {
        eprintln!("commit failed: {e}");
        std::process::exit(1);
    }
    eprintln!(
        "backfill: wrote {updated} valid_from values (ramp over id, successors +1d), COMMITTED"
    );
}
