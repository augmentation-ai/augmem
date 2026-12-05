//! W3-P1 TIERS: deterministic L0 abstract / L1 overview (L2 = the node).
//!
//! EXTRACTIVE AND TEMPLATED, NO MODEL. Every string here is a pure function of
//! node fields and child rows, so two hosts produce the same bytes and the
//! summary's `built_rev` (the merkle of its sources, see paths.rs) proves which
//! sources it describes. An LLM-written summary is explicitly deferred
//! (MASTER-ARCHITECTURE "LLM-written L0/L1 before deterministic ones": rejected
//! for cost, non-reproducibility and the "pending shown as fresh" risk).
//!
//! Design idea credited to OpenViking (L0/L1/L2 per directory); clean-room.

use crate::node::Node;
use crate::paths::{dir_name, DirRow, LeafInfo};
use std::collections::BTreeMap;

pub const LEAF_L0_MAX: usize = 200;
pub const LEAF_L1_MAX: usize = 1200;
pub const DIR_L0_MAX: usize = 280;
pub const DIR_L1_MAX: usize = 4000;
const DIR_L1_SUBDIRS: usize = 24;
const DIR_L1_ITEMS: usize = 16;

/// Truncate at a char boundary to at most `max` bytes, marking the cut.
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", s[..end].trim_end())
}

/// Collapse all whitespace runs to one space.
pub fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Markdown/heading noise at the start of a line is not content.
fn strip_line(l: &str) -> &str {
    l.trim()
        .trim_start_matches(['#', '>', '*', '-', '=', '`', '|'])
        .trim()
}

/// First sentence: up to the first `. ` / `! ` / `? ` / end of first
/// non-empty paragraph. Deterministic, byte-bounded.
pub fn first_sentence(text: &str) -> String {
    let mut para = String::new();
    for l in text.lines() {
        let t = strip_line(l);
        if t.is_empty() {
            if !para.is_empty() {
                break;
            }
            continue;
        }
        if !para.is_empty() {
            para.push(' ');
        }
        para.push_str(t);
        if para.len() > LEAF_L0_MAX * 2 {
            break;
        }
    }
    let p = one_line(&para);
    let b = p.as_bytes();
    let mut cut = p.len();
    for i in 0..b.len() {
        if matches!(b[i], b'.' | b'!' | b'?') && (i + 1 == b.len() || b[i + 1] == b' ') && i >= 12 {
            cut = i + 1;
            break;
        }
    }
    clip(&p[..cut], LEAF_L0_MAX)
}

/// LEAF L0: the first sentence of the body; the title if the body has none.
pub fn leaf_l0(n: &Node) -> String {
    let s = first_sentence(&n.content);
    if s.is_empty() {
        clip(&one_line(&n.title), LEAF_L0_MAX)
    } else {
        s
    }
}

/// LEAF L1: title line + the leading lines of the body, blank runs collapsed,
/// bounded. Line structure is kept so headings and lists stay readable.
pub fn leaf_l1(n: &Node) -> String {
    let mut out = format!("# {}\n", one_line(&n.title));
    let mut blank = false;
    for l in n.content.lines() {
        let t = l.trim_end();
        if t.trim().is_empty() {
            if !blank {
                out.push('\n');
            }
            blank = true;
            continue;
        }
        blank = false;
        if out.len() + t.len() + 1 > LEAF_L1_MAX {
            let room = LEAF_L1_MAX.saturating_sub(out.len());
            if room > 16 {
                out.push_str(&clip(t, room));
                out.push('\n');
            } else {
                out.push_str("...\n");
            }
            break;
        }
        out.push_str(t);
        out.push('\n');
    }
    out.trim_end().to_string()
}

/// DIRECTORY L0 + L1, built bottom-up (children's rows already final).
///
/// L0: one line -- what is here and how much.
/// L1: a bounded listing -- subdirectories by size, then the most important
/// live items with their own L0. Ordering keys are all stored data
/// (counts, importance, id, uri); nothing depends on wall-clock time.
///
/// engine-r16: the text itself is produced by `dir_l0_text` / `dir_l1_text`,
/// which take only what is PRINTED (top subdirectories, top items, totals), so
/// the in-engine incremental view (paths_live.rs) renders byte-identical text
/// without materialising every leaf. This wrapper is the rebuild's entry point
/// and its output is unchanged.
pub fn dir_tiers(
    uri: &str,
    direct: &[usize],
    subs: &[String],
    leaves: &[LeafInfo],
    rows: &BTreeMap<String, DirRow>,
    subtree_leaves: u64,
    subtree_live: u64,
) -> (String, String) {
    let mut live: Vec<&LeafInfo> = direct
        .iter()
        .map(|&i| &leaves[i])
        .filter(|l| l.live)
        .collect();
    sort_items(&mut live, |l| (l.importance, l.id));
    let mut sub_rows: Vec<&DirRow> = subs.iter().filter_map(|s| rows.get(s)).collect();
    sub_rows.sort_by(|a, b| b.subtree_live.cmp(&a.subtree_live).then(a.uri.cmp(&b.uri)));
    let newest = direct
        .iter()
        .map(|&i| &leaves[i])
        .filter(|l| l.live)
        .max_by_key(|l| l.id);
    let top3: Vec<String> = sub_rows.iter().take(3).map(|r| dir_name(&r.uri)).collect();
    let l0 = dir_l0_text(
        uri,
        subtree_live,
        subtree_leaves,
        subs.len(),
        &top3,
        newest.map(|n| n.title.as_str()),
    );
    let subs_top: Vec<(&str, u64, &str)> = sub_rows
        .iter()
        .take(DIR_L1_SUBDIRS)
        .map(|r| (r.uri.as_str(), r.subtree_live, r.l0.as_str()))
        .collect();
    let items_top: Vec<(&str, &str, &str)> = live
        .iter()
        .take(DIR_L1_ITEMS)
        .map(|l| (l.title.as_str(), l.uri.as_str(), l.l0.as_str()))
        .collect();
    let l1 = dir_l1_text(
        uri,
        subtree_live,
        subtree_leaves,
        direct.len(),
        sub_rows.len(),
        &subs_top,
        &items_top,
        live.len(),
    );
    (l0, l1)
}

/// How many subdirectories / items an L1 prints at most (callers that select
/// the printed rows themselves need the same caps).
pub const L1_SUBDIRS: usize = DIR_L1_SUBDIRS;
pub const L1_ITEMS: usize = DIR_L1_ITEMS;

/// The item order of an L1: importance desc, then id desc (newest first among
/// equals). `key` yields (importance, id).
pub fn sort_items<T>(v: &mut [T], key: impl Fn(&T) -> (f32, u64)) {
    v.sort_by(|a, b| {
        let (ia, da) = key(a);
        let (ib, db) = key(b);
        ib.partial_cmp(&ia)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(db.cmp(&da))
    });
}

fn shown_name(uri: &str) -> String {
    let n = dir_name(uri);
    if n.is_empty() {
        uri.to_string()
    } else {
        n
    }
}

/// Directory L0. `top_sub_names`: names of the (up to) 3 largest subdirs by
/// (subtree_live desc, uri asc); `newest_title`: the clipped title of the
/// direct live leaf with the highest id.
pub fn dir_l0_text(
    uri: &str,
    subtree_live: u64,
    subtree_leaves: u64,
    n_subs: usize,
    top_sub_names: &[String],
    newest_title: Option<&str>,
) -> String {
    let name = shown_name(uri);
    let mut l0 = format!(
        "{name}: {subtree_live} live of {subtree_leaves} items, {} subdirector{}",
        n_subs,
        if n_subs == 1 { "y" } else { "ies" }
    );
    if !top_sub_names.is_empty() {
        let top: Vec<&str> = top_sub_names.iter().take(3).map(|s| s.as_str()).collect();
        l0.push_str(&format!(" (largest: {})", top.join(", ")));
    }
    if let Some(t) = newest_title {
        l0.push_str(&format!("; newest: {}", t));
    }
    l0.push('.');
    clip(&l0, crate::tiers::DIR_L0_MAX)
}

/// Directory L1. `subs_top`: (uri, subtree_live, l0) of the printed subdirs in
/// display order (<= L1_SUBDIRS); `items_top`: (title, uri, l0) of the printed
/// live items in display order (<= L1_ITEMS); `n_subs` / `live_total` are the
/// full counts.
#[allow(clippy::too_many_arguments)]
pub fn dir_l1_text(
    uri: &str,
    subtree_live: u64,
    subtree_leaves: u64,
    direct_total: usize,
    n_subs: usize,
    subs_top: &[(&str, u64, &str)],
    items_top: &[(&str, &str, &str)],
    live_total: usize,
) -> String {
    let mut l1 = format!(
        "# {uri}\n{subtree_live} live / {subtree_leaves} items in this subtree; {} here directly; {} subdirectories.\n",
        direct_total, n_subs
    );
    if n_subs > 0 {
        l1.push_str("\n## Subdirectories\n");
        for (u, live, l0) in subs_top.iter().take(DIR_L1_SUBDIRS) {
            let line = format!("- {}/ ({} live): {}\n", dir_name(u), live, clip(l0, 140));
            if l1.len() + line.len() > DIR_L1_MAX {
                break;
            }
            l1.push_str(&line);
        }
        if n_subs > DIR_L1_SUBDIRS {
            l1.push_str(&format!("- ... {} more\n", n_subs - DIR_L1_SUBDIRS));
        }
    }
    if live_total > 0 {
        l1.push_str("\n## Items\n");
        for (title, u, l0) in items_top.iter().take(DIR_L1_ITEMS) {
            let line = format!("- {} <{}>: {}\n", title, u, clip(l0, 160));
            if l1.len() + line.len() > DIR_L1_MAX {
                break;
            }
            l1.push_str(&line);
        }
        if live_total > DIR_L1_ITEMS {
            l1.push_str(&format!(
                "- ... {} more live items (see /ls)\n",
                live_total - DIR_L1_ITEMS
            ));
        }
    }
    clip(l1.trim_end(), DIR_L1_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Class, Node};

    #[test]
    fn leaf_tiers_are_extractive_and_bounded() {
        let n = Node::new(
            1,
            "T",
            "## Heading\n\nFirst sentence here. Second one.\nmore",
            "ns",
            Class::Memory,
            "a",
            0,
        );
        assert_eq!(leaf_l0(&n), "Heading");
        let n = Node::new(
            1,
            "T",
            "First sentence is here. Second one.",
            "ns",
            Class::Memory,
            "a",
            0,
        );
        assert_eq!(leaf_l0(&n), "First sentence is here.");
        let n = Node::new(2, "Only title", "   \n\n", "ns", Class::Memory, "a", 0);
        assert_eq!(leaf_l0(&n), "Only title");
        let long = "word ".repeat(2000);
        let n = Node::new(3, "L", long.clone(), "ns", Class::Memory, "a", 0);
        assert!(leaf_l0(&n).len() <= LEAF_L0_MAX);
        assert!(leaf_l1(&n).len() <= LEAF_L1_MAX + 4);
        // multibyte never split
        let n = Node::new(4, "U", "日本語".repeat(500), "ns", Class::Memory, "a", 0);
        assert!(leaf_l0(&n).is_char_boundary(leaf_l0(&n).len()));
        // determinism
        assert_eq!(leaf_l1(&n), leaf_l1(&n.clone()));
    }
}
