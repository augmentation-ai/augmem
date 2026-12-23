//! RM2 LEXICAL VARIANT CANDIDATE-EXPANSION LANE (inflection + question framing). Default OFF: SUBSTRATE_LEX_VARIANT_LANE=1.
//!
//! MECHANISM: a stored message says "deployed"; the query says "deploy".
//! "HTTP TaskTalk deploy report" misses the top 1000; "HTTP TaskTalk deployed report" is lexical rank 14; the full question
//! "what did the HTTP TaskTalk deployed report" is lexical rank 258 (three framing words cost 244 places). The dense lane
//! misses the top 1000 in all 15 probes, so only the lexical lane can recover it.
//!
//! WHY A LANE AND NOT A WEIGHT. The Porter2 stem arms (stem05/stem10) put stem hits INTO the BM25 score and regressed
//! (stem collisions outscored exact matches). This lane NEVER edits a score. It (1) generates inflected forms of the query
//! tokens and keeps only forms the index really contains, (2) strips question framing words to a keyword core, (3) ranks
//! the resulting probe queries with the EXISTING lexical ranker, and (4) APPENDS at most `cap` ids that are NOT already in the
//! fused pool after the whole base pool (RM3 D5, vote-never-displace): the base pool is an untouched prefix, no id is removed, no
//! rank moves, no score is edited. The pool grows by the admitted ids (rerank cost grows by at most `cap` documents). Flag off:
//! this module is never entered.
//!
//! The irregular table is deliberately small. A larger table in the same one-family-per-row format can be pasted into IRREGULAR unchanged.
use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

pub const FLAG_ENV: &str = "SUBSTRATE_LEX_VARIANT_LANE";
pub const CAP_ENV: &str = "SUBSTRATE_LEX_VARIANT_CAP";
pub const PROTECT_ENV: &str = "SUBSTRATE_LEX_VARIANT_PROTECT";
pub const MODES_ENV: &str = "SUBSTRATE_LEX_VARIANT_MODES";
pub const DEFAULT_CAP: usize = 4;
pub const MAX_CAP: usize = 16;
pub const DEFAULT_PROTECT: usize = 10;
pub const MAX_TERMS_PER_TOKEN: usize = 6;
pub const MAX_EXTRA_TERMS: usize = 24;
const VARIANT_CEILING: usize = 96;
const DIAG_TOP: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Knobs {
    pub on: bool,
    pub cap: usize,
    pub protect: usize,
    /// probe with inflected forms of the query tokens
    pub infl: bool,
    /// probe with the framing-stripped keyword core
    pub core: bool,
}

impl Knobs {
    pub const OFF: Knobs = Knobs {
        on: false,
        cap: DEFAULT_CAP,
        protect: DEFAULT_PROTECT,
        infl: true,
        core: true,
    };

    /// Only the exact string "1" arms the lane. Bad numbers fall back. `modes` = comma list of `infl`,`core`
    /// (unset/empty = both; a misspelled list arms neither, i.e. fails closed).
    pub fn parse(
        flag: Option<&str>,
        cap: Option<&str>,
        protect: Option<&str>,
        modes: Option<&str>,
    ) -> Knobs {
        let on = flag.map(|s| s.trim() == "1").unwrap_or(false);
        let cap = cap
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|c| c.min(MAX_CAP))
            .unwrap_or(DEFAULT_CAP);
        let protect = protect
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|p| p.min(1000))
            .unwrap_or(DEFAULT_PROTECT);
        let (infl, core) = match modes.map(|s| s.trim().to_ascii_lowercase()) {
            None => (true, true),
            Some(m) if m.is_empty() => (true, true),
            Some(m) => {
                let parts: Vec<&str> = m.split(',').map(|x| x.trim()).collect();
                (parts.contains(&"infl"), parts.contains(&"core"))
            }
        };
        Knobs {
            on,
            cap,
            protect,
            infl,
            core,
        }
    }

    pub fn from_env() -> Knobs {
        static K: OnceLock<Knobs> = OnceLock::new();
        *K.get_or_init(|| {
            Knobs::parse(
                std::env::var(FLAG_ENV).ok().as_deref(),
                std::env::var(CAP_ENV).ok().as_deref(),
                std::env::var(PROTECT_ENV).ok().as_deref(),
                std::env::var(MODES_ENV).ok().as_deref(),
            )
        })
    }
}

pub fn enabled() -> bool {
    Knobs::from_env().on
}

/// Lowercase alphanumeric words (unicode-aware split on everything else).
pub fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() {
            cur.extend(ch.to_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Question-framing and function words: never expanded, stripped to form the keyword core.
const FRAME: &[&str] = &[
    "what",
    "who",
    "whom",
    "whose",
    "which",
    "when",
    "where",
    "why",
    "how",
    "did",
    "does",
    "do",
    "is",
    "are",
    "was",
    "were",
    "be",
    "been",
    "being",
    "am",
    "the",
    "a",
    "an",
    "of",
    "to",
    "in",
    "on",
    "at",
    "for",
    "by",
    "with",
    "about",
    "now",
    "currently",
    "current",
    "today",
    "tell",
    "me",
    "us",
    "please",
    "can",
    "could",
    "would",
    "should",
    "will",
    "shall",
    "may",
    "might",
    "you",
    "we",
    "i",
    "my",
    "our",
    "your",
    "it",
    "its",
    "this",
    "that",
    "these",
    "those",
    "there",
    "here",
    "again",
    "still",
    "yet",
    "ever",
    "just",
    "also",
    "any",
    "some",
    "and",
    "or",
    "but",
    "as",
    "if",
    "then",
    "so",
    "from",
    "has",
    "have",
    "had",
    "not",
    "than",
    "into",
    "over",
    "such",
    "only",
    "very",
    "more",
    "most",
    "each",
    "their",
    "them",
    "they",
];

pub fn is_frame(w: &str) -> bool {
    FRAME.contains(&w)
}

/// The query with framing words removed (original spelling and order kept). None when nothing would change or nothing
/// would be left.
pub fn core_query(q: &str) -> Option<String> {
    let pieces: Vec<&str> = q.split_whitespace().collect();
    let kept: Vec<&str> = pieces
        .iter()
        .copied()
        .filter(|p| {
            let w = words(p);
            !w.is_empty() && !(w.len() == 1 && is_frame(&w[0]))
        })
        .collect();
    if kept.is_empty() || kept.len() == pieces.len() {
        None
    } else {
        Some(kept.join(" "))
    }
}

/// One row per irregular family: base first. A form may sit in two rows.
const IRREGULAR: &[&str] = &[
    "bear bore borne born bears bearing",
    "begin began begun begins beginning",
    "bind bound binds binding",
    "break broke broken breaks breaking",
    "bring brought brings bringing",
    "build built builds building",
    "buy bought buys buying",
    "catch caught catches catching",
    "choose chose chosen chooses choosing",
    "come came comes coming",
    "cut cuts cutting",
    "do did done does doing",
    "draw drew drawn draws drawing",
    "drive drove driven drives driving",
    "fall fell fallen falls falling",
    "feed fed feeds feeding",
    "find found finds finding",
    "fly flew flown flies flying",
    "forget forgot forgotten forgets forgetting",
    "get got gotten gets getting",
    "give gave given gives giving",
    "go went gone goes going",
    "grow grew grown grows growing",
    "hear heard hears hearing",
    "hide hid hidden hides hiding",
    "hold held holds holding",
    "keep kept keeps keeping",
    "know knew known knows knowing",
    "lead led leads leading",
    "leave left leaves leaving",
    "lose lost loses losing",
    "make made makes making",
    "meet met meets meeting",
    "pay paid pays paying",
    "put puts putting",
    "read reads reading",
    "ride rode ridden rides riding",
    "rise rose risen rises rising",
    "run ran runs running",
    "say said says saying",
    "see saw seen sees seeing",
    "sell sold sells selling",
    "send sent sends sending",
    "set sets setting",
    "show shown shows showing",
    "speak spoke spoken speaks speaking",
    "stand stood stands standing",
    "take took taken takes taking",
    "tell told tells telling",
    "think thought thinks thinking",
    "wake woke woken wakes waking",
    "wear wore worn wears wearing",
    "win won wins winning",
    "write wrote written writes writing",
];

fn irregular_forms(tok: &str) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for row in IRREGULAR {
        if row.split_whitespace().any(|f| f == tok) {
            for f in row.split_whitespace() {
                if f != tok && !out.contains(&f) {
                    out.push(f);
                }
            }
        }
    }
    out
}

fn is_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')
}

fn undouble(s: &str) -> Option<String> {
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    let n = b.len();
    if n >= 3 && b[n - 1] == b[n - 2] && !is_vowel(b[n - 1]) {
        Some(s[..n - 1].to_string())
    } else {
        None
    }
}

/// Expandable = plain lowercase ASCII word of 3..=24 letters that is not a framing word. Digits (ids, hashes, versions),
/// mixed tokens and non-ASCII are never expanded.
pub fn eligible(tok: &str) -> bool {
    (3..=24).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_lowercase()) && !is_frame(tok)
}

fn push_uniq(v: &mut Vec<String>, s: String) {
    if s.len() >= 3 && !v.contains(&s) {
        v.push(s);
    }
}

/// One suffix-stripping step (garbage is fine; the index filter removes it).
fn strip_once(t: &str) -> Vec<String> {
    if !t.is_ascii() {
        return Vec::new();
    }
    let n = t.len();
    let cut = |k: usize| t[..n - k].to_string();
    let mut v: Vec<String> = Vec::new();
    if n > 4 && (t.ends_with("ies") || t.ends_with("ied")) {
        push_uniq(&mut v, format!("{}y", cut(3)));
    }
    if n > 3 && t.ends_with("es") {
        push_uniq(&mut v, cut(2));
        push_uniq(&mut v, cut(1));
    } else if n > 3 && t.ends_with('s') && !t.ends_with("ss") {
        push_uniq(&mut v, cut(1));
    }
    if n > 3 && t.ends_with("ed") {
        let st = cut(2);
        if let Some(u) = undouble(&st) {
            push_uniq(&mut v, u);
        }
        push_uniq(&mut v, cut(1));
        push_uniq(&mut v, st);
    }
    if n > 4 && t.ends_with("ing") {
        let st = cut(3);
        if let Some(u) = undouble(&st) {
            push_uniq(&mut v, u);
        }
        push_uniq(&mut v, format!("{st}e"));
        push_uniq(&mut v, st);
    }
    if n > 3 && t.ends_with("er") {
        let st = cut(2);
        if let Some(u) = undouble(&st) {
            push_uniq(&mut v, u);
        }
        push_uniq(&mut v, cut(1));
        push_uniq(&mut v, st);
    }
    if n > 6 && t.ends_with("ment") {
        push_uniq(&mut v, cut(4));
    }
    v
}

/// `tok` itself, then everything two suffix-strip steps can reach ("deployments" -> "deployment" -> "deploy").
pub fn lemma_candidates(tok: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    push_uniq(&mut v, tok.to_string());
    let first = strip_once(tok);
    for c in &first {
        push_uniq(&mut v, c.clone());
    }
    for c in &first {
        for d in strip_once(c) {
            push_uniq(&mut v, d);
        }
    }
    v
}

/// Regular inflections of one lemma: -s, -ed, -ing, -er(s), -ment(s). Doubled-consonant forms are emitted beside the plain
/// ones because stress is not knowable from spelling.
pub fn regular_forms(l: &str) -> Vec<String> {
    if !l.is_ascii() {
        return Vec::new();
    }
    let b = l.as_bytes();
    let n = b.len();
    let mut out: Vec<String> = Vec::new();
    if n < 3 {
        return out;
    }
    let (last, prev) = (b[n - 1], b[n - 2]);
    let cons_y = last == b'y' && !is_vowel(prev);
    let ends_e = last == b'e';
    let cvc = !is_vowel(last)
        && !matches!(last, b'w' | b'x' | b'y')
        && is_vowel(prev)
        && !is_vowel(b[n - 3]);
    let dbl = if cvc {
        Some(format!("{}{}", l, last as char))
    } else {
        None
    };
    let stem_y = &l[..n - 1];
    if cons_y {
        out.push(format!("{stem_y}ies"));
    } else if matches!(last, b's' | b'x' | b'z' | b'o') || l.ends_with("ch") || l.ends_with("sh") {
        out.push(format!("{l}es"));
        out.push(format!("{l}s"));
    } else {
        out.push(format!("{l}s"));
    }
    if ends_e {
        out.push(format!("{l}d"));
    } else if cons_y {
        out.push(format!("{stem_y}ied"));
    } else {
        out.push(format!("{l}ed"));
    }
    if let Some(d) = &dbl {
        out.push(format!("{d}ed"));
    }
    if ends_e && !l.ends_with("ee") && !l.ends_with("oe") && !l.ends_with("ye") {
        out.push(format!("{stem_y}ing"));
    } else {
        out.push(format!("{l}ing"));
    }
    if let Some(d) = &dbl {
        out.push(format!("{d}ing"));
    }
    if ends_e {
        out.push(format!("{l}r"));
        out.push(format!("{l}rs"));
    } else if cons_y {
        out.push(format!("{stem_y}ier"));
    } else {
        out.push(format!("{l}er"));
        out.push(format!("{l}ers"));
    }
    if let Some(d) = &dbl {
        out.push(format!("{d}er"));
    }
    if !cons_y {
        out.push(format!("{l}ment"));
        out.push(format!("{l}ments"));
    }
    out
}

fn add(out: &mut Vec<String>, seen: &mut BTreeSet<String>, s: &str) {
    if s.len() >= 3 && seen.insert(s.to_string()) {
        out.push(s.to_string());
    }
}

/// Ordered candidate forms for one query token (irregular family, lemmas, regular inflections), never `tok` itself, never
/// duplicated. Empty for ineligible tokens. The caller keeps only forms that have postings.
pub fn variants(tok: &str) -> Vec<String> {
    if !eligible(tok) {
        return Vec::new();
    }
    let lemmas = lemma_candidates(tok);
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    seen.insert(tok.to_string());
    for l in &lemmas {
        for f in irregular_forms(l) {
            add(&mut out, &mut seen, f);
        }
    }
    for l in &lemmas {
        add(&mut out, &mut seen, l);
    }
    for l in &lemmas {
        for f in regular_forms(l) {
            add(&mut out, &mut seen, &f);
        }
    }
    out.truncate(VARIANT_CEILING);
    out
}

/// Inflected forms of the query's tokens that the index contains (`has_term`) and the query does not already say.
pub fn extra_terms(q: &str, has_term: &dyn Fn(&str) -> bool) -> Vec<String> {
    let toks = words(q);
    let have: HashSet<&str> = toks.iter().map(|s| s.as_str()).collect();
    let mut out: Vec<String> = Vec::new();
    'tokens: for t in &toks {
        let mut per = 0usize;
        for cand in variants(t) {
            if have.contains(cand.as_str()) || out.contains(&cand) || !has_term(&cand) {
                continue;
            }
            out.push(cand);
            per += 1;
            if out.len() >= MAX_EXTRA_TERMS {
                break 'tokens;
            }
            if per >= MAX_TERMS_PER_TOKEN {
                break;
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub label: &'static str,
    pub query: String,
}

/// The probe queries: `core` (framing stripped, plus present inflections) first, then `infl` (whole query plus present
/// inflections). Either is omitted when it would add nothing.
pub fn plan_probes(q: &str, extra: &[String], kn: Knobs) -> Vec<Probe> {
    let mut v = Vec::new();
    let with_extra = kn.infl && !extra.is_empty();
    if kn.core {
        if let Some(c) = core_query(q) {
            let query = if with_extra {
                format!("{} {}", c, extra.join(" "))
            } else {
                c
            };
            v.push(Probe {
                label: "core",
                query,
            });
        }
    }
    if with_extra {
        v.push(Probe {
            label: "infl",
            query: format!("{} {}", q, extra.join(" ")),
        });
    }
    v
}

/// Round-robin merge of the probe rankings (best rank of each probe first, probe order as given), de-duplicated.
pub fn combine(rankings: &[Vec<u64>]) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let longest = rankings.iter().map(|r| r.len()).max().unwrap_or(0);
    for pos in 0..longest {
        for r in rankings {
            if let Some(id) = r.get(pos) {
                if seen.insert(*id) {
                    out.push(*id);
                }
            }
        }
    }
    out
}

/// ADDITIVE ONLY (RM3 D5, vote-never-displace). Append up to `cap` lane-found ids that are not already pooled AFTER the whole base
/// pool. The base pool is returned as an untouched prefix: no id is removed, no rank moves, no score changes; scores of the appended
/// ids equal the last base score, so scores stay non-increasing. `protect` is retained for API/env compatibility; all base
/// candidates are protected now, including small/empty pools. `extras` is the lane's own ranking, best first.
/// Returns (pool, admitted, dropped); `dropped` is ALWAYS empty (kept so callers and the diag schema do not change).
pub fn merge_tail(
    base: Vec<(u64, f64)>,
    extras: &[u64],
    cap: usize,
    _protect: usize,
) -> (Vec<(u64, f64)>, Vec<u64>, Vec<u64>) {
    if cap == 0 || extras.is_empty() {
        return (base, Vec::new(), Vec::new());
    }
    let in_base: HashSet<u64> = base.iter().map(|x| x.0).collect();
    let mut fresh: Vec<u64> = Vec::new();
    for id in extras {
        if !in_base.contains(id) && !fresh.contains(id) {
            fresh.push(*id);
            if fresh.len() >= cap {
                break;
            }
        }
    }
    if fresh.is_empty() {
        return (base, Vec::new(), Vec::new());
    }
    let tail = base.last().map(|x| x.1).unwrap_or(0.0);
    let mut out = base;
    for id in &fresh {
        out.push((*id, tail));
    }
    (out, fresh, Vec::new())
}

#[derive(Debug, Clone, Default)]
pub struct Diag {
    pub status: &'static str,
    pub extra_terms: Vec<String>,
    /// (label, probe query, first ids of that probe's ranking)
    pub probes: Vec<(&'static str, String, Vec<u64>)>,
    pub admitted: Vec<u64>,
    pub dropped: Vec<u64>,
    pub cap: usize,
    pub protect: usize,
    pub pool_before: usize,
    pub pool_after: usize,
}

impl Diag {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "lane": "lex_variant", "stage": "candidate", "status": self.status, "cap": self.cap, "protect": self.protect,
            "extra_terms": self.extra_terms,
            "probes": self.probes.iter().map(|(l, q, ids)| serde_json::json!({"label": l, "query": q, "top": ids})).collect::<Vec<_>>(),
            "admitted": self.admitted, "dropped": self.dropped,
            "pool_before": self.pool_before, "pool_after": self.pool_after,
        })
    }
}

/// The only entry the engine calls. `has_term` = the index contains this term; `rank(query, depth)` = ids of the EXISTING
/// lexical ranker for that query, best first. Flag off returns `base` untouched with an inert Diag.
pub fn run_lane(
    q: &str,
    base: Vec<(u64, f64)>,
    budget: usize,
    kn: Knobs,
    has_term: &dyn Fn(&str) -> bool,
    rank: &dyn Fn(&str, usize) -> Vec<u64>,
) -> (Vec<(u64, f64)>, Diag) {
    let mut d = Diag {
        status: "off",
        cap: kn.cap,
        protect: kn.protect,
        pool_before: base.len(),
        pool_after: base.len(),
        ..Default::default()
    };
    if !kn.on {
        return (base, d);
    }
    if kn.cap == 0 || budget == 0 {
        d.status = "guard";
        return (base, d);
    }
    let extra = if kn.infl {
        extra_terms(q, has_term)
    } else {
        Vec::new()
    };
    let probes = plan_probes(q, &extra, kn);
    d.extra_terms = extra;
    if probes.is_empty() {
        d.status = "no_probe";
        return (base, d);
    }
    let depth = budget.max(base.len() + kn.cap);
    let mut rankings: Vec<Vec<u64>> = Vec::new();
    for p in &probes {
        let r = rank(&p.query, depth);
        d.probes.push((
            p.label,
            p.query.clone(),
            r.iter().take(DIAG_TOP).copied().collect(),
        ));
        rankings.push(r);
    }
    let extras = combine(&rankings);
    let (out, admitted, dropped) = merge_tail(base, &extras, kn.cap, kn.protect);
    d.status = if admitted.is_empty() {
        "no_new_candidate"
    } else {
        "admitted"
    };
    d.pool_after = out.len();
    d.admitted = admitted;
    d.dropped = dropped;
    (out, d)
}

#[cfg(test)]
#[path = "lane_variant_tests.rs"]
mod tests;
