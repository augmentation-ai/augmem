use std::collections::HashMap;
use std::path::Path;

/// SRS-WELD: drain the LIVE ratings ledger (/var/lib/augmem/base/infra/srs/var/ratings.db, read-
/// only) into engine FSRS Memory state, and emit the due set. This is the missing weld between the
/// live collection lane (rate_recall -> ratings.db, 34k+ rows) and the engine's FSRS scheduler
/// (srs.rs). Nothing here writes the canon store.
pub fn ratings_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/var/lib/augmem/base/infra/srs/var/ratings.db")
}

pub struct DrainReport {
    pub ratings_seen: usize,
    pub nodes_advanced: usize,
    pub events_emitted: usize,
}

/// One live rating row, mapped to an FSRS grade.
/// score >= 0.6 -> Easy, 0.2..0.6 -> Good, < 0.2 -> Hard, negative -> Forgot.
fn grade_from_score(score: f64) -> crate::srs::Grade {
    use crate::srs::Grade::*;
    if score < 0.0 {
        Forgot
    } else if score < 0.2 {
        Hard
    } else if score < 0.6 {
        Good
    } else {
        Easy
    }
}

/// ACT ARM: merged event stream. Human ratings from ratings.db (read-only) PLUS mechanical probe
/// grades from act_events.tsv (rows: ACT\t<epoch>\t<id>\t<grade>\t<rank>, written by an external
/// probe script against a running engine). Both are training signal; the act rows are the loop
/// closing: due -> probe -> grade -> drain.
fn act_ledger_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/var/lib/augmem/base/infra/srs/var/act_events.tsv")
}

/// All events merged and ordered: (id, score, at). Ratings first-class, act
/// rows interleaved by timestamp.
fn merged_rows(now: i64) -> Result<Vec<(i64, f64, i64)>, String> {
    let mut rows: Vec<(i64, f64, i64)> = Vec::new();
    // human ratings
    let out = std::process::Command::new("sqlite3")
        .arg("-readonly")
        .arg(ratings_path())
        .arg("SELECT node_id, score, strftime('%s', created_at) FROM ratings ORDER BY created_at ASC, rowid ASC;")
        .output()
        .map_err(|e| format!("sqlite3 spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sqlite3 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut it = line.split('|');
        let (Some(id_s), Some(sc_s)) = (it.next(), it.next()) else {
            continue;
        };
        let (Ok(id), Ok(sc)) = (id_s.trim().parse::<i64>(), sc_s.trim().parse::<f64>()) else {
            continue;
        };
        if !sc.is_finite() {
            continue;
        }
        let at = it.next().unwrap_or("").trim().parse::<i64>().unwrap_or(now);
        rows.push((id, sc, at));
    }
    // act-arm probe grades
    if let Ok(text) = std::fs::read_to_string(act_ledger_path()) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 4 || f[0] != "ACT" {
                continue;
            }
            let (Ok(at), Ok(id), Ok(sc)) = (
                f[1].trim().parse::<i64>(),
                f[2].trim().parse::<i64>(),
                f[3].trim().parse::<f64>(),
            ) else {
                continue;
            };
            if !sc.is_finite() {
                continue;
            }
            rows.push((id, sc, at));
        }
    }
    rows.sort_by_key(|(_, _, at)| *at);
    Ok(rows)
}

/// Read-only drain. Sqlite via rusqlite if available, else parse via the
/// `sqlite3` CLI (the engine does not link rusqlite by default; the CLI is
/// present in this deployment and the ledger is small enough to stream).
pub fn drain(now: i64, params: &crate::srs::Params) -> Result<DrainReport, String> {
    let rows = merged_rows(now)?;
    let mut mems: HashMap<i64, crate::srs::Memory> = HashMap::new();
    let mut seen = 0usize;
    for (id, sc, at) in rows {
        seen += 1;
        let g = grade_from_score(sc);
        match mems.get_mut(&id) {
            Some(m) => *m = m.review(g, at, params),
            None => {
                mems.insert(id, crate::srs::Memory::first(g, at, params));
            }
        }
    }
    Ok(DrainReport {
        ratings_seen: seen,
        nodes_advanced: mems.len(),
        events_emitted: seen,
    })
}

/// Due set: nodes whose retrievability is below target, weakest first.
/// Returns (node_id, retrievability) ascending.
pub fn due(
    now: i64,
    params: &crate::srs::Params,
    target: f64,
    limit: usize,
) -> Result<Vec<(i64, f64)>, String> {
    // ACT ARM: same merged stream as drain — human ratings plus act_events.tsv probe grades — so
    // the loop's grades change the due set.
    let rows = merged_rows(now)?;
    let mut mems: HashMap<i64, crate::srs::Memory> = HashMap::new();
    for (id, sc, at) in rows {
        let g = grade_from_score(sc);
        match mems.get_mut(&id) {
            Some(m) => *m = m.review(g, at, params),
            None => {
                mems.insert(id, crate::srs::Memory::first(g, at, params));
            }
        }
    }
    let mut due: Vec<(i64, f64)> = mems
        .into_iter()
        .map(|(id, m)| (id, m.retrievability(now)))
        .filter(|(_, r)| *r < target)
        .collect();
    due.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
    due.truncate(limit);
    Ok(due)
}

#[allow(dead_code)]
fn unused(_p: &Path) {}
