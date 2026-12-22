//! Outcome-table parsing shared by falsify / paired_delta. STRICT: a malformed row is an error naming the line,
//! never silently skipped (the oracle `falsify` silently maps an unparseable rank to 0; this port refuses it).
//! TSV schema: set<TAB>item<TAB>rank<TAB>arm. rank = position of best gold, 0 = not found.
//! answer-bearing := 0 < rank <= k.
use crate::scripted_tools::tools::tool::{Guard, Guards, ToolError};
use std::collections::BTreeMap;

pub type Key = (String, String);

#[derive(Debug, Clone)]
pub struct Outcomes {
    /// (set,item) -> rank, insertion-deduped (last wins like the oracle's HashMap insert)
    pub rank: BTreeMap<Key, u64>,
    /// rows in file order (used only when the KeyPairing guard is off: positional pairing)
    pub seq: Vec<(Key, u64)>,
    pub rows: usize,
    pub duplicates: usize,
}

pub fn parse_outcomes(text: &str, label: &str, g: &Guards) -> Result<Outcomes, ToolError> {
    let mut rank = BTreeMap::new();
    let mut seq: Vec<(Key, u64)> = Vec::new();
    let (mut rows, mut dups) = (0usize, 0usize);
    for (ln, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 3 {
            return Err(ToolError::Input(format!(
                "{} line {}: expected set<TAB>item<TAB>rank[<TAB>arm], got {} field(s)",
                label,
                ln + 1,
                f.len()
            )));
        }
        if f[0].trim().is_empty() || f[1].trim().is_empty() {
            return Err(ToolError::Input(format!(
                "{} line {}: set and item keys must be non-empty",
                label,
                ln + 1
            )));
        }
        let r: u64 = match f[2].trim().parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                if g.on(Guard::StrictRank) {
                    return Err(ToolError::Input(format!(
                        "{} line {}: column 3 must be a non-negative integer RANK, got {:?} (col 3 is rank, not label)",
                        label,
                        ln + 1,
                        f[2]
                    )));
                }
                0 // oracle behaviour with the guard off: unparseable rank silently becomes 0
            }
        };
        rows += 1;
        seq.push(((f[0].to_string(), f[1].to_string()), r));
        if rank
            .insert((f[0].to_string(), f[1].to_string()), r)
            .is_some()
        {
            dups += 1;
        }
    }
    if rank.is_empty() {
        return Err(ToolError::Input(format!("{}: no outcome rows", label)));
    }
    Ok(Outcomes {
        rank,
        seq,
        rows,
        duplicates: dups,
    })
}

/// Paired vectors, in canonical (sorted) key order. Returns (keys, a_hit, b_hit, only_a, only_b).
/// `by_key` = true (guard KeyPairing ON): pair on the (set,item) key. false: pair row i with row i (the trap:
/// two files with the same items in different order silently pair wrong items).
pub fn pair(
    a: &Outcomes,
    b: &Outcomes,
    k: u64,
    by_key: bool,
) -> (Vec<Key>, Vec<bool>, Vec<bool>, usize, usize) {
    let mut keys = Vec::new();
    let (mut ah, mut bh) = (Vec::new(), Vec::new());
    if by_key {
        for (key, ra) in &a.rank {
            if let Some(rb) = b.rank.get(key) {
                keys.push(key.clone());
                ah.push(*ra > 0 && *ra <= k);
                bh.push(*rb > 0 && *rb <= k);
            }
        }
    } else {
        for ((key, ra), (_, rb)) in a.seq.iter().zip(b.seq.iter()) {
            keys.push(key.clone());
            ah.push(*ra > 0 && *ra <= k);
            bh.push(*rb > 0 && *rb <= k);
        }
    }
    let only_a = a.rank.keys().filter(|x| !b.rank.contains_key(*x)).count();
    let only_b = b.rank.keys().filter(|x| !a.rank.contains_key(*x)).count();
    (keys, ah, bh, only_a, only_b)
}
