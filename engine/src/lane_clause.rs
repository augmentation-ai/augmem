//! RM2 FLAG 3: CLAUSE / CHUNK SUB-REPRESENTATION EXPERIMENT for long multi-topic nodes. Default OFF.
//!   SUBSTRATE_CLAUSE_REPR=measure   diagnostics only: the pool is returned untouched, the best clause cosines are reported.
//!   SUBSTRATE_CLAUSE_REPR=lane      additionally APPENDS up to CAP sidecar-found parents that the pool lacks after the whole base pool (RM3 D5: additive, no displacement).
//!   SUBSTRATE_CLAUSE_SIDECAR=path   JSONL (v2) of clause vectors for an EXPLICIT id list (format below). Missing/stale = inert.
//!   SUBSTRATE_CLAUSE_STORE_ID=label operator-assigned label of the store the sidecar was built from (RM3 D4); must equal the header.
//!   Flag values (RM3 D2): SUBSTRATE_CLAUSE_REPR is armed by exactly `measure` or `lane` (trim, ASCII case-insensitive); everything
//!   else, including `1`, is OFF. `parse_mode` is the only parser; rm2_diag::enabled uses it too.
//!   Freshness (RM3 D4, fail closed): the sidecar must match the live era AND store label; every node it names must still be in the live
//!   index with the same namespace and body hash (blake3 hex) or that node's clauses are ignored. v1 sidecars are refused.
//!   SUBSTRATE_CLAUSE_TAU / _CAP / _PROTECT   admission cosine (default 0.40), slots (default 2), untouched top ranks (10).
//!
//! MOTIVATION: one long relay message (chunk_ix/chunk_span null) whose answer is
//! the OPENING clause; the whole-node vector is the OLD query-role encoding and scores cosine .232; the opening clause alone
//! scores .4902 against the same query. Correcting the role only moved .232037 -> .232734, so dilution, not the role, is the
//! lead hypothesis. chunk.rs documents the previous max-over-chunks null (score collapsed BEFORE ranking); this lane never
//! edits or collapses a score: it only ADMITS the parent as a candidate and the reranker decides.
//!
//! NO BLIND RE-EMBEDDING. Nothing in this module reads or writes the store, and the node representation is never replaced.
//! Sub-representations live in a SIDECAR file keyed by (id, content hash). Building one is a three-step, audited path:
//!   1. `plan` (dry run, always first): explicit id list -> spans, content hashes, a digest, the rollback text. Writes nothing.
//!   2. `authorize_apply(plan, apply_flag, confirm)`: succeeds only with apply_flag AND confirm == plan digest.
//!   3. `build_sidecar(plan, nodes, token, embed)`: returns the JSONL text; the OPERATOR writes it to a path outside the store.
//! `embed` MUST use the DOCUMENT-role recipe (encode::EncoderEra::build_doc_text_prefixed), never the query role.
//! ROLLBACK = unset SUBSTRATE_CLAUSE_REPR (instant, no restart state) and delete the sidecar file; the store is untouched.
use crate::lane_variant::merge_tail;
use std::collections::HashSet;
use std::sync::OnceLock;

pub const MODE_ENV: &str = "SUBSTRATE_CLAUSE_REPR";
pub const SIDECAR_ENV: &str = "SUBSTRATE_CLAUSE_SIDECAR";
pub const TAU_ENV: &str = "SUBSTRATE_CLAUSE_TAU";
pub const CAP_ENV: &str = "SUBSTRATE_CLAUSE_CAP";
pub const PROTECT_ENV: &str = "SUBSTRATE_CLAUSE_PROTECT";
pub const STORE_ID_ENV: &str = "SUBSTRATE_CLAUSE_STORE_ID";
pub const MAX_IDS: usize = 64;
pub const MAX_DIM: usize = 4096;
pub const MAX_SPANS: usize = 6;
pub const MIN_CHARS: usize = 40;
pub const MAX_CHARS: usize = 400;
const MAX_ROWS: usize = 5000;
const DIAG_TOP: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Measure,
    Lane,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Knobs {
    pub mode: Mode,
    pub tau: f32,
    pub cap: usize,
    pub protect: usize,
}

impl Knobs {
    pub const OFF: Knobs = Knobs {
        mode: Mode::Off,
        tau: 0.40,
        cap: 2,
        protect: 10,
    };
    pub fn parse(
        mode: Option<&str>,
        tau: Option<&str>,
        cap: Option<&str>,
        protect: Option<&str>,
    ) -> Knobs {
        let mode = parse_mode(mode);
        Knobs {
            mode,
            tau: tau
                .and_then(|s| s.trim().parse::<f32>().ok())
                .filter(|t| t.is_finite() && *t > -1.0 && *t < 1.0)
                .unwrap_or(0.40),
            cap: cap
                .and_then(|s| {
                    let t = s.trim_matches(|c| c == ' ' || c == '\t');
                    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| t.parse::<usize>().ok())
                        .flatten()
                })
                .map(|c| c.min(8))
                .unwrap_or(2),
            protect: protect
                .and_then(|s| {
                    let t = s.trim_matches(|c| c == ' ' || c == '\t');
                    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| t.parse::<usize>().ok())
                        .flatten()
                })
                .map(|p| p.min(1000))
                .unwrap_or(10),
        }
    }
    pub fn from_env() -> Knobs {
        static K: OnceLock<Knobs> = OnceLock::new();
        *K.get_or_init(|| {
            Knobs::parse(
                crate::encode::env_augmem_or_legacy("CLAUSE_REPR").as_deref(),
                crate::encode::env_augmem_or_legacy("CLAUSE_TAU").as_deref(),
                crate::encode::env_augmem_or_legacy("CLAUSE_CAP").as_deref(),
                crate::encode::env_augmem_or_legacy("CLAUSE_PROTECT").as_deref(),
            )
        })
    }
}

pub fn enabled() -> bool {
    Knobs::from_env().mode != Mode::Off
}

/// The single parser for SUBSTRATE_CLAUSE_REPR (RM3 D2): exactly `measure` or `lane` (trim, ASCII case-insensitive); all else Off.
pub fn parse_mode(v: Option<&str>) -> Mode {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("measure") => Mode::Measure,
        Some("lane") => Mode::Lane,
        _ => Mode::Off,
    }
}

// ---------------------------------------------------------------------------------------------- clause splitting
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

fn trim_span(text: &str, a: usize, b: usize) -> Option<(usize, usize)> {
    let s = &text[a..b];
    let lead = s.len() - s.trim_start().len();
    let trail = s.len() - s.trim_end().len();
    if lead + trail >= s.len() {
        None
    } else {
        Some((a + lead, b - trail))
    }
}

/// Split at sentence ends (. ! ? followed by whitespace), semicolons and newlines; merge pieces shorter than `min_chars` into
/// the next one; hard-split pieces longer than `max_chars` at whitespace; keep the first `max_spans` (the opening clauses).
/// Offsets are byte offsets on char boundaries.
pub fn split_clauses(
    text: &str,
    max_spans: usize,
    min_chars: usize,
    max_chars: usize,
) -> Vec<Span> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut raw: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (ci, &(bi, ch)) in chars.iter().enumerate() {
        let end_b = bi + ch.len_utf8();
        let next_ws = chars
            .get(ci + 1)
            .map(|&(_, c)| c.is_whitespace())
            .unwrap_or(true);
        let brk = match ch {
            '\n' => true,
            '.' | '!' | '?' | ';' => next_ws,
            _ => false,
        };
        if brk {
            if let Some(t) = trim_span(text, start, end_b) {
                raw.push(t);
            }
            start = end_b;
        }
    }
    if start < text.len() {
        if let Some(t) = trim_span(text, start, text.len()) {
            raw.push(t);
        }
    }
    let mut merged: Vec<(usize, usize)> = Vec::new();
    let mut cur: Option<(usize, usize)> = None;
    for (a, b) in raw {
        let c = match cur {
            Some((ca, _)) => (ca, b),
            None => (a, b),
        };
        if text[c.0..c.1].chars().count() < min_chars {
            cur = Some(c);
        } else {
            merged.push(c);
            cur = None;
        }
    }
    if let Some(c) = cur {
        merged.push(c);
    }
    let mut out: Vec<Span> = Vec::new();
    for (a, b) in merged {
        let mut s = a;
        while text[s..b].chars().count() > max_chars.max(1) {
            let mut cut = text[s..b]
                .char_indices()
                .nth(max_chars.max(1))
                .map(|(i, _)| s + i)
                .unwrap_or(b);
            if let Some(ws) = text[s..cut].rfind(char::is_whitespace) {
                if ws > 0 {
                    cut = s + ws;
                }
            }
            out.push(Span { start: s, end: cut });
            s = cut;
            match trim_span(text, s, b) {
                Some((ts, _)) => s = ts,
                None => {
                    s = b;
                    break;
                }
            }
        }
        if s < b {
            out.push(Span { start: s, end: b });
        }
    }
    out.truncate(max_spans);
    out
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let (mut d, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        d += (*x as f64) * (*y as f64);
        na += (*x as f64) * (*x as f64);
        nb += (*y as f64) * (*y as f64);
    }
    if na <= 0.0 || nb <= 0.0 {
        0.0
    } else {
        (d / (na.sqrt() * nb.sqrt())) as f32
    }
}

// ---------------------------------------------------------------------------------------------- sidecar (read side)
#[derive(Debug, Clone)]
pub struct Row {
    pub id: u64,
    /// namespace and blake3 body hash (lowercase hex) of the node when the sidecar was built (RM3 D4)
    pub ns: String,
    pub ch: String,
    pub ix: usize,
    pub start: usize,
    pub end: usize,
    pub v: Vec<f32>,
}

#[derive(Debug, Clone, Default)]
pub struct Sidecar {
    pub era: String,
    /// operator-assigned label of the store the sidecar was built from (RM3 D4)
    pub store: String,
    pub plan: String,
    pub dim: usize,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub id: u64,
    pub ix: usize,
    pub cos: f32,
    pub ns: String,
    pub ch: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Sidecar {
    /// JSONL v2: line 1 header {"rm2_clause_sidecar":2,"era","store","plan","dim"}, then {"id","ix","s","e","ns","ch","v":[...]}.
    /// v1 (no store / namespace / body hash) is refused. All rows of one id must agree on ns and ch; at most MAX_IDS ids.
    pub fn from_jsonl(s: &str) -> Result<Sidecar, String> {
        let mut lines = s.lines().filter(|l| !l.trim().is_empty());
        let h: serde_json::Value = serde_json::from_str(lines.next().ok_or("empty sidecar")?)
            .map_err(|e| format!("header: {e}"))?;
        match h["rm2_clause_sidecar"].as_u64() {
            Some(2) => {}
            Some(1) => {
                return Err(
                    "v1 sidecar carries no store/namespace/body-hash freshness fields: rebuild it"
                        .into(),
                )
            }
            _ => return Err("not an rm2 clause sidecar v2".into()),
        }
        let dim = h["dim"].as_u64().ok_or("header dim")? as usize;
        if dim == 0 || dim > MAX_DIM {
            return Err(format!("header dim {dim} outside 1..={MAX_DIM}"));
        }
        let store = h["store"]
            .as_str()
            .filter(|x| !x.trim().is_empty())
            .ok_or("header store")?
            .to_string();
        let mut sc = Sidecar {
            era: h["era"].as_str().ok_or("header era")?.to_string(),
            store,
            plan: h["plan"].as_str().unwrap_or("").to_string(),
            dim,
            rows: Vec::new(),
        };
        let mut meta: std::collections::HashMap<u64, (String, String)> =
            std::collections::HashMap::new();
        for (n, l) in lines.enumerate() {
            if n >= MAX_ROWS {
                return Err(format!("more than {MAX_ROWS} rows"));
            }
            let r: serde_json::Value =
                serde_json::from_str(l).map_err(|e| format!("row {n}: {e}"))?;
            let v: Vec<f32> = r["v"]
                .as_array()
                .ok_or("row v")?
                .iter()
                .filter_map(|x| x.as_f64())
                .map(|x| x as f32)
                .collect();
            if v.len() != dim || v.iter().any(|x| !x.is_finite()) {
                return Err(format!("row {n}: bad vector"));
            }
            let id = r["id"].as_u64().ok_or("row id")?;
            let ns = r["ns"]
                .as_str()
                .filter(|x| !x.is_empty())
                .ok_or_else(|| format!("row {n}: ns"))?
                .to_string();
            let ch = r["ch"]
                .as_str()
                .filter(|x| is_hex64(x))
                .ok_or_else(|| format!("row {n}: ch must be 64 lowercase hex chars"))?
                .to_string();
            match meta.get(&id) {
                Some((n0, c0)) if *n0 != ns || *c0 != ch => {
                    return Err(format!("row {n}: id {id} has inconsistent ns/ch"))
                }
                Some(_) => {}
                None => {
                    if meta.len() >= MAX_IDS {
                        return Err(format!("more than {MAX_IDS} distinct ids"));
                    }
                    meta.insert(id, (ns.clone(), ch.clone()));
                }
            }
            sc.rows.push(Row {
                id,
                ns,
                ch,
                ix: r["ix"].as_u64().unwrap_or(0) as usize,
                start: r["s"].as_u64().unwrap_or(0) as usize,
                end: r["e"].as_u64().unwrap_or(0) as usize,
                v,
            });
        }
        Ok(sc)
    }

    /// Best clause per parent id, best first. A query vector of the wrong dimension finds nothing.
    pub fn search(&self, qvec: &[f32]) -> Vec<Hit> {
        if qvec.len() != self.dim {
            return Vec::new();
        }
        let mut best: Vec<Hit> = Vec::new();
        for r in &self.rows {
            let c = cosine(qvec, &r.v);
            match best.iter_mut().find(|h| h.id == r.id) {
                Some(h) if c > h.cos => {
                    h.cos = c;
                    h.ix = r.ix;
                }
                Some(_) => {}
                None => best.push(Hit {
                    id: r.id,
                    ix: r.ix,
                    cos: c,
                    ns: r.ns.clone(),
                    ch: r.ch.clone(),
                }),
            }
        }
        best.sort_by(|a, b| match (a.cos.is_finite(), b.cos.is_finite()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => a.id.cmp(&b.id),
            (true, true) => b.cos.total_cmp(&a.cos).then_with(|| a.id.cmp(&b.id)),
        });
        best
    }
}

pub fn load_sidecar_nofollow(path: &std::path::Path) -> Result<Sidecar, String> {
    use std::io::Read;
    const MAX_CLAUSE_SIDECAR_BYTES: u64 = 32 * 1024 * 1024;
    let mut cursor = std::path::PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(m)
                if m.file_type().is_symlink()
                    && !crate::augmemdb::is_macos_system_root_symlink(&cursor) =>
            {
                return Err(format!(
                    "clause sidecar refuses symlink path component: {}",
                    cursor.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || meta.len() > MAX_CLAUSE_SIDECAR_BYTES {
        return Err("clause sidecar must be a regular non-symlink file <= 32 MiB".into());
    }
    let mut text = String::new();
    file.take(MAX_CLAUSE_SIDECAR_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_CLAUSE_SIDECAR_BYTES {
        return Err("clause sidecar grew past 32 MiB cap".into());
    }
    Sidecar::from_jsonl(&text)
}

/// Process-wide sidecar from SUBSTRATE_CLAUSE_SIDECAR (loaded once; any error = inert + one stderr line).
pub fn global_sidecar() -> Option<&'static Sidecar> {
    static S: OnceLock<Option<Sidecar>> = OnceLock::new();
    S.get_or_init(|| {
        let p = crate::encode::env_augmem_or_legacy("CLAUSE_SIDECAR")?;
        match load_sidecar_nofollow(std::path::Path::new(&p)) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("augmem: clause sidecar {p:?} ignored: {e}");
                None
            }
        }
    })
    .as_ref()
}

#[derive(Debug, Clone, Default)]
pub struct Diag {
    pub status: &'static str,
    pub mode: &'static str,
    /// (id, clause ix, cosine, rank in the pool or None)
    pub hits: Vec<(u64, usize, f32, Option<usize>)>,
    pub admitted: Vec<u64>,
    pub dropped: Vec<u64>,
    /// ids whose clauses were ignored because the live node no longer matches the sidecar (RM3 D4)
    pub stale: Vec<u64>,
    /// number of sidecar parents removed by the request scope (ids are not reported)
    pub scope_dropped: usize,
}

impl Diag {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "lane": "clause_repr", "stage": "candidate", "mode": self.mode, "status": self.status,
            "hits": self.hits.iter().map(|(id, ix, c, pr)| serde_json::json!({"id": id, "clause": ix, "cos": c, "pool_rank": pr})).collect::<Vec<_>>(),
            "admitted": self.admitted, "dropped": self.dropped, "stale": self.stale, "scope_dropped": self.scope_dropped,
        })
    }
}

/// What the lane asks the live engine (RM3 D3/D4). `era_hex` / `store_id` pin the sidecar to the index it was built for;
/// `node_fresh` is the per-node check (the live node must have exactly this namespace and blake3 body hash); `scope_keep` is the
/// request's candidate scope (an order-preserving subset: ids the request may not receive are removed).
pub trait Live {
    fn era_hex(&self) -> Option<String>;
    fn store_id(&self) -> Option<String>;
    fn node_fresh(&self, id: u64, namespace: &str, content_hash_hex: &str) -> bool;
    fn scope_keep(&self, ids: Vec<u64>) -> Vec<u64>;
}

/// The only query-time entry. Fail closed: a sidecar of another era or another store is never used; within a usable sidecar any node
/// whose live namespace or body hash differs (or that is gone) is ignored on its own.
pub fn run_lane(
    base: Vec<(u64, f64)>,
    qvec: &[f32],
    sc: Option<&Sidecar>,
    live: &dyn Live,
    kn: Knobs,
) -> (Vec<(u64, f64)>, Diag) {
    let mode = match kn.mode {
        Mode::Off => "off",
        Mode::Measure => "measure",
        Mode::Lane => "lane",
    };
    let mut d = Diag {
        status: "off",
        mode,
        ..Default::default()
    };
    if kn.mode == Mode::Off {
        return (base, d);
    }
    let Some(sc) = sc else {
        d.status = "no_sidecar";
        return (base, d);
    };
    if live.era_hex().map(|e| e != sc.era).unwrap_or(true) {
        d.status = "era_mismatch";
        return (base, d);
    }
    if live
        .store_id()
        .map(|s| s.is_empty() || s != sc.store)
        .unwrap_or(true)
    {
        d.status = "store_mismatch";
        return (base, d);
    }
    let raw = sc.search(qvec);
    if raw.is_empty() {
        d.status = "no_hits";
        return (base, d);
    }
    let allowed: HashSet<u64> = live
        .scope_keep(raw.iter().map(|h| h.id).collect())
        .into_iter()
        .collect();
    d.scope_dropped = raw.iter().filter(|h| !allowed.contains(&h.id)).count();
    let mut hits: Vec<Hit> = Vec::new();
    for h in raw {
        if !allowed.contains(&h.id) {
            continue;
        }
        if live.node_fresh(h.id, &h.ns, &h.ch) {
            hits.push(h);
        } else {
            d.stale.push(h.id);
        }
    }
    if hits.is_empty() {
        d.status = if d.stale.is_empty() {
            "no_hits"
        } else {
            "no_fresh_hits"
        };
        return (base, d);
    }
    let rank_in = |id: u64| base.iter().position(|x| x.0 == id);
    d.hits = hits
        .iter()
        .take(DIAG_TOP)
        .map(|h| (h.id, h.ix, h.cos, rank_in(h.id)))
        .collect();
    if kn.mode == Mode::Measure {
        d.status = "measured";
        return (base, d);
    }
    let in_pool: HashSet<u64> = base.iter().map(|x| x.0).collect();
    let extras: Vec<u64> = hits
        .iter()
        .filter(|h| h.cos >= kn.tau && !in_pool.contains(&h.id))
        .map(|h| h.id)
        .collect();
    let (out, admitted, dropped) = merge_tail(base, &extras, kn.cap, kn.protect);
    d.status = if admitted.is_empty() {
        "no_new_candidate"
    } else {
        "admitted"
    };
    d.admitted = admitted;
    d.dropped = dropped;
    (out, d)
}

// ---------------------------------------------------------------------------------------------- dry-run planner + audit
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIn {
    pub id: u64,
    /// the node's namespace as the store reports it (RM3 D4)
    pub namespace: String,
    pub content: String,
    /// lowercase hex content hash exactly as the store reports it (recorded, never recomputed here)
    pub content_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanItem {
    pub id: u64,
    pub namespace: String,
    pub chars: usize,
    pub content_hash: String,
    pub spans: Vec<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub dry_run: bool,
    pub items: Vec<PlanItem>,
    pub digest: String,
}

fn fnv1a(data: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Dry-run plan for an EXPLICIT candidate list. Refuses an empty list, more than MAX_IDS, duplicates, and ids with no node.
pub fn plan(nodes: &[NodeIn], ids: &[u64]) -> Result<Plan, String> {
    if ids.is_empty() {
        return Err("empty candidate list".into());
    }
    if ids.len() > MAX_IDS {
        return Err(format!("candidate list longer than {MAX_IDS}"));
    }
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for id in ids {
        if !seen.insert(*id) {
            return Err(format!("duplicate id {id}"));
        }
        let n = nodes
            .iter()
            .find(|n| n.id == *id)
            .ok_or_else(|| format!("no node supplied for id {id}"))?;
        if !is_hex64(&n.content_hash) {
            return Err(format!(
                "node {id}: content hash must be 64 lowercase hex chars"
            ));
        }
        if n.namespace.is_empty() {
            return Err(format!("node {id}: namespace missing"));
        }
        let spans = split_clauses(&n.content, MAX_SPANS, MIN_CHARS, MAX_CHARS);
        items.push(PlanItem {
            id: *id,
            namespace: n.namespace.clone(),
            chars: n.content.chars().count(),
            content_hash: n.content_hash.clone(),
            spans,
        });
    }
    let mut canon = String::from("rm3-clause-plan-v2");
    for it in &items {
        canon.push_str(&format!(
            "|{}:{:?}:{}:{}",
            it.id,
            it.namespace,
            it.content_hash,
            it.spans
                .iter()
                .map(|s| format!("{}-{}", s.start, s.end))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    Ok(Plan {
        dry_run: true,
        items,
        digest: format!("{:016x}", fnv1a(&canon)),
    })
}

impl Plan {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "plan": "rm2_clause_sidecar", "dry_run": self.dry_run, "digest": self.digest, "ids": self.items.iter().map(|i| i.id).collect::<Vec<_>>(),
            "items": self.items.iter().map(|i| serde_json::json!({"id": i.id, "namespace": i.namespace, "chars": i.chars, "content_hash": i.content_hash,
                "spans": i.spans.iter().map(|s| [s.start, s.end]).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "writes_store": false,
            "rollback": "unset AUGMEM_CLAUSE_REPR and delete the sidecar file; the store and node representations are never modified",
        })
    }
}

/// Proof that apply was explicitly authorised for exactly this plan. Constructible only by `authorize_apply`.
#[derive(Debug)]
pub struct ApplyToken {
    digest: String,
}

pub fn authorize_apply(plan: &Plan, apply_flag: bool, confirm: &str) -> Result<ApplyToken, String> {
    if !apply_flag {
        return Err("dry run: pass the explicit apply flag".into());
    }
    if confirm.trim() != plan.digest {
        return Err("confirm token does not match the plan digest".into());
    }
    Ok(ApplyToken {
        digest: plan.digest.clone(),
    })
}

/// One audit line for plan/apply/rollback events (the caller appends it to its audit log).
pub fn audit_line(action: &str, plan: &Plan, operator: &str, ts_unix: u64) -> String {
    serde_json::json!({"audit": "rm2_clause_sidecar", "action": action, "operator": operator, "ts": ts_unix,
        "dry_run": plan.dry_run, "plan_digest": plan.digest, "ids": plan.items.iter().map(|i| i.id).collect::<Vec<_>>()})
    .to_string()
}

/// Build the sidecar JSONL for an authorised plan. `embed` is called once per planned span with the span text and MUST apply
/// the document-role recipe. Any embedding error aborts: no partial sidecar is returned.
pub fn build_sidecar(
    plan: &Plan,
    nodes: &[NodeIn],
    token: &ApplyToken,
    era_hex: &str,
    store_id: &str,
    embed: &mut dyn FnMut(&str) -> Result<Vec<f32>, String>,
) -> Result<String, String> {
    if token.digest != plan.digest {
        return Err("token is for a different plan".into());
    }
    if store_id.trim().is_empty() {
        return Err(
            "store id required (the label the engine will run with in AUGMEM_CLAUSE_STORE_ID)"
                .into(),
        );
    }
    let mut rows: Vec<String> = Vec::new();
    let mut dim = 0usize;
    for it in &plan.items {
        let n = nodes
            .iter()
            .find(|n| n.id == it.id)
            .ok_or_else(|| format!("node {} vanished", it.id))?;
        if n.content_hash != it.content_hash || n.namespace != it.namespace {
            return Err(format!(
                "node {} changed since the plan (content hash or namespace differs)",
                it.id
            ));
        }
        for (ix, s) in it.spans.iter().enumerate() {
            let v = embed(&n.content[s.start..s.end])?;
            if v.is_empty() || v.iter().any(|x| !x.is_finite()) || (dim != 0 && v.len() != dim) {
                return Err(format!("bad embedding for {}#{ix}", it.id));
            }
            dim = v.len();
            rows.push(serde_json::json!({"id": it.id, "ix": ix, "s": s.start, "e": s.end, "ns": it.namespace, "ch": it.content_hash, "v": v}).to_string());
        }
    }
    let head = serde_json::json!({"rm2_clause_sidecar": 2, "era": era_hex, "store": store_id.trim(), "plan": plan.digest, "dim": dim, "role": "doc"}).to_string();
    Ok(format!("{}\n{}\n", head, rows.join("\n")))
}

#[cfg(test)]
#[path = "lane_clause_tests.rs"]
mod tests;
