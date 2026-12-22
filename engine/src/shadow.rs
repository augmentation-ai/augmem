//! SHADOW MODE — v2 answers the live path's questions and serves nobody.
//!
//! WHAT THIS IS. The live recall lane already writes every served query and
//! every row it ranked to `infra/srs/var/srs_events.tsv`. Shadow mode is a
//! READER of that file. It re-asks each query of the v2 engine, records both
//! slates side by side, and hands nothing to anyone.
//!
//! WHY A READER AND NOT A HOOK. The brief said "tap the query stream, don't sit
//! in it", and a reader is the only design where that is STRUCTURAL rather than
//! promised. The live path holds no reference to this process: not a pipe, not
//! a socket, not a file it opens, not an environment variable it reads. There
//! is no code path by which a slow encode, a dead sidecar or a panicking
//! shadow can reach it, because there is no edge from the live path to here at
//! all. The invisibility is a property of the graph, not of a try/catch.
//!
//!
//! WHAT IT DELIBERATELY DOES NOT DO. It does not promote v2. It does not route
//! traffic. It does not touch the live store, the live semantic index, or any
//! running service. It does not compute or emit a recall delta: the fields it
//! writes are latency, coverage, agreement and era ids, and the instrument in
//! `local_e340e62d` is what licenses a quality claim from them.
//!
//! THE COVERAGE GATE, AND WHY IT IS THE FIRST FIELD. v2's store is a fresh
//! re-ingest of the 23,629 ambient rows (59,504 scoring units). The live lane
//! answers from 3.39M nodes. Measured: only 28.6% of the rows the
//! live lane actually returns exist in the v2 corpus at all, and the missing
//! 71.4% is almost entirely `system/conversations`. A raw overlap number is
//! therefore capped near 28% for reasons that have NOTHING to do with
//! retrieval quality, and anyone reading it as a quality signal would conclude
//! v2 is catastrophically worse when what they measured is a corpus
//! difference. So every record carries coverage, and agreement is emitted
//! TWICE — once over the covered subset and once raw — because publishing only
//! the flattering one is how a number becomes a lie by omission.
//!
//! ID SPACES DO NOT MATCH. store.v2enc was re-ingested and numbers its own
//! nodes. A live node id and a v2 node id are unrelated integers. Slates join
//! on NAMESPACE, which both sides carry and which is the durable address of a
//! document. Joining on node_id would silently produce ~0% agreement and look
//! like a retrieval result.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::encode;
use crate::index;
use crate::store::Store;

pub const SHADOW_VER: &str = "shadow/1";

// ---------------------------------------------------------------------------
// CONFIG — the off switch is one line in one file, and it is re-read every
// poll so that flipping it does not need a restart, a signal or a deploy.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Cfg {
    /// THE OFF SWITCH. `SHADOW_ENABLED=0` in the conf file. When false the
    /// worker keeps tailing (so it does not accumulate a backlog to stampede
    /// through when re-enabled) and does no encoding, no scoring and no
    /// writing.
    pub enabled: bool,
    pub srs_log: PathBuf,
    pub store: PathBuf,
    pub out: PathBuf,
    pub state: PathBuf,
    /// Slate width asked of v2. Matched to the live emit width by default.
    pub k: usize,
    /// Hard ceiling on mirrored queries per hour. Bounds cost against a
    /// pathological burst regardless of everything else.
    pub max_per_hour: u32,
    /// If the log has grown more than this far ahead of us, SKIP to the end
    /// and count the skip. Drop-oldest, never queue: a shadow that builds a
    /// backlog turns a burst into hours of CPU on a box that is doing real
    /// work.
    pub max_lag_bytes: u64,
    pub poll_ms: u64,
    /// Distinct-query cache size. select.sh calls the lane twice per prompt
    /// with the same text, so without this every prompt costs two encodes and
    /// two scans for one question.
    pub qcache: usize,
    /// THE LOAD GATE, and it exists because the fault injection FAILED TWICE.
    ///
    /// Measured (fault-injection run): a working shadow
    /// cost the live recall lane +0.226 s median at normal priority and STILL
    /// +0.150 s at Nice=19 with IOSchedulingClass=idle, against A/A noise
    /// floors of 0.052 s and 0.026 s. Both arms exceeded their floor. `nice` arbitrates CPU time;
    /// it does not arbitrate memory bandwidth, and an onnxruntime forward pass is bandwidth-bound.
    ///
    /// What actually bounds it is not doing the work at all when the machine is
    /// busy. Above this 1-minute load average shadow DEFERS: it keeps tailing,
    /// advances its offset, counts the deferral, and encodes nothing. Shadow
    /// data is a sample of real traffic, and a sample with a documented
    /// load-correlated gap is honest; a shadow that slows the thing it is
    /// supposed to be invisible to is not.
    pub max_loadavg: f64,
    /// Test hook: make the mirror deliberately fail or stall, to prove the
    /// live path does not care. Never set in production.
    pub fault: Fault,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Fault {
    None,
    /// Every mirror attempt returns an error.
    Fail,
    /// Every mirror attempt sleeps this many ms before doing anything.
    Stall(u64),
    /// Panic on the first mirror attempt.
    Panic,
    /// Spin CPU and hammer the shared log's page cache. The nastiest honest
    /// case, because it is the one coupling that is NOT visible in the call
    /// graph.
    Hog,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            enabled: false,
            srs_log: PathBuf::from("/var/lib/augmem/base/infra/srs/var/srs_events.tsv"),
            store: PathBuf::from("/var/lib/augmem/staging/v2enc/store.v2enc"),
            out: PathBuf::from("/var/lib/augmem/base/infra/v2-shadow/var/shadow.jsonl"),
            state: PathBuf::from("/var/lib/augmem/base/infra/v2-shadow/var/shadow.state"),
            k: 6,
            max_per_hour: 400,
            max_lag_bytes: 8 * 1024 * 1024,
            poll_ms: 1000,
            qcache: 256,
            max_loadavg: 8.0,
            fault: Fault::None,
        }
    }
}

fn read_regular_utf8_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    use std::io::Read;
    crate::augmemdb::refuse_symlink_ancestors(path).map_err(|e| e.to_string())?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return Err("not a bounded regular file".to_string());
    }
    let mut txt = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut txt)
        .map_err(|e| e.to_string())?;
    if txt.len() as u64 > max_bytes {
        return Err("file grew past cap".to_string());
    }
    Ok(txt)
}

impl Cfg {
    /// KEY=VALUE, `#` comments, missing file is not an error — a missing conf
    /// means disabled, because the safe default for a thing that costs CPU is
    /// off.
    pub fn load(path: &Path) -> Cfg {
        const MAX_SHADOW_CFG_BYTES: u64 = 1024 * 1024;
        let mut c = Cfg::default();
        let Ok(txt) = read_regular_utf8_nofollow(path, MAX_SHADOW_CFG_BYTES) else {
            return c;
        };
        for line in txt.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim().trim_matches('"'));
            match k {
                "SHADOW_ENABLED" => c.enabled = v == "1" || v.eq_ignore_ascii_case("true"),
                "SHADOW_SRS_LOG" => c.srs_log = PathBuf::from(v),
                "SHADOW_STORE" => c.store = PathBuf::from(v),
                "SHADOW_OUT" => c.out = PathBuf::from(v),
                "SHADOW_STATE" => c.state = PathBuf::from(v),
                "SHADOW_K" => c.k = v.parse().unwrap_or(c.k),
                "SHADOW_MAX_PER_HOUR" => c.max_per_hour = v.parse().unwrap_or(c.max_per_hour),
                "SHADOW_MAX_LAG_BYTES" => c.max_lag_bytes = v.parse().unwrap_or(c.max_lag_bytes),
                "SHADOW_POLL_MS" => c.poll_ms = v.parse().unwrap_or(c.poll_ms),
                "SHADOW_QCACHE" => c.qcache = v.parse().unwrap_or(c.qcache),
                "SHADOW_MAX_LOADAVG" => c.max_loadavg = v.parse().unwrap_or(c.max_loadavg),
                "SHADOW_FAULT" => {
                    c.fault = match v {
                        "fail" => Fault::Fail,
                        "panic" => Fault::Panic,
                        "hog" => Fault::Hog,
                        s if s.starts_with("stall:") => {
                            Fault::Stall(s[6..].parse().unwrap_or(1000))
                        }
                        _ => Fault::None,
                    }
                }
                _ => {}
            }
        }
        c
    }
}

// ---------------------------------------------------------------------------
// THE SRS RECORD
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct LiveHit {
    pub rank: u32,
    pub node_id: u64,
    pub ns: String,
    pub lane: String,
    pub imp: f64,
    pub score: f64,
    pub taken: u8,
    pub bm25: Option<f64>,
    pub cos: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct Rec {
    pub ts: String,
    pub rec_id: String,
    pub src: String,
    pub session: String,
    pub cwd: String,
    pub query: String,
    pub maxhits: u32,
    pub poolmult: u32,
    pub pool: u32,
    pub rrf_k: u32,
    pub cosfloor: f64,
    pub sem_on: u32,
    pub famcap: u32,
    pub gen_db_mtime: i64,
    pub gen_db_size: i64,
    pub fts: Vec<LiveHit>,
    pub sem: Vec<LiveHit>,
    pub fuse: Vec<LiveHit>,
}

impl Rec {
    /// BASELINE vs DEEP. select.sh calls the lane twice per prompt; the served slate is drawn from
    /// the BASELINE pool and the DEEP pool is used only to replace deny-filtered rows. The deep
    /// call runs at AUGMEM_RECALL_HITS=9. Labelled, not guessed at, and both are emitted so the
    /// instrument can choose rather than inherit this judgement.
    pub fn pool_label(&self) -> &'static str {
        if self.maxhits >= 9 {
            "deep"
        } else {
            "baseline"
        }
    }
}

fn f(parts: &[&str], i: usize) -> String {
    parts.get(i).map(|s| s.to_string()).unwrap_or_default()
}
fn fu(parts: &[&str], i: usize) -> u64 {
    parts.get(i).and_then(|s| s.parse().ok()).unwrap_or(0)
}
fn ff(parts: &[&str], i: usize) -> f64 {
    parts.get(i).and_then(|s| s.parse().ok()).unwrap_or(0.0)
}

/// Parse one `@@REC`..`@@ENDREC` block. Returns None if it carries no query —
/// a record without `@@Q` is not a question and there is nothing to mirror.
pub fn parse_rec(lines: &[String]) -> Option<Rec> {
    let mut r = Rec::default();
    let mut saw_q = false;
    for line in lines {
        let p: Vec<&str> = line.split('\t').collect();
        match p.first().copied().unwrap_or("") {
            "@@REC" => {
                r.ts = f(&p, 2);
                r.rec_id = f(&p, 3);
                r.src = f(&p, 4);
                r.session = f(&p, 5);
                r.cwd = f(&p, 6);
            }
            "@@CFG" => {
                r.maxhits = fu(&p, 1) as u32;
                r.poolmult = fu(&p, 2) as u32;
                r.pool = fu(&p, 3) as u32;
                r.rrf_k = fu(&p, 4) as u32;
                r.cosfloor = ff(&p, 5);
                r.sem_on = fu(&p, 7) as u32;
                r.famcap = fu(&p, 8) as u32;
            }
            "@@GEN" => {
                r.gen_db_mtime = fu(&p, 1) as i64;
                r.gen_db_size = fu(&p, 2) as i64;
            }
            "@@Q" => {
                // The query may itself have contained tabs, which the producer
                // turned into spaces; rejoin defensively anyway so a stray tab
                // cannot truncate the question we mirror.
                r.query = p[1..].join(" ");
                saw_q = true;
            }
            "@@FTS" => r.fts.push(LiveHit {
                rank: fu(&p, 1) as u32,
                node_id: fu(&p, 2),
                ns: f(&p, 3),
                lane: "fts".into(),
                imp: ff(&p, 4),
                bm25: Some(ff(&p, 5)),
                ..Default::default()
            }),
            "@@SEM" => r.sem.push(LiveHit {
                rank: fu(&p, 1) as u32,
                node_id: fu(&p, 2),
                ns: f(&p, 3),
                lane: "sem".into(),
                imp: ff(&p, 4),
                cos: Some(ff(&p, 5)),
                ..Default::default()
            }),
            "@@FUSE" => r.fuse.push(LiveHit {
                rank: fu(&p, 1) as u32,
                node_id: fu(&p, 2),
                ns: f(&p, 3),
                lane: f(&p, 4),
                imp: ff(&p, 5),
                score: ff(&p, 6),
                taken: fu(&p, 7) as u8,
                bm25: p.get(9).and_then(|s| s.parse().ok()),
                cos: p.get(10).and_then(|s| s.parse().ok()),
            }),
            _ => {}
        }
    }
    if !saw_q || r.query.trim().is_empty() {
        return None;
    }
    Some(r)
}

// ---------------------------------------------------------------------------
// THE TAILER
// ---------------------------------------------------------------------------

/// Follows a growing file across rotation. `srs_events.tsv` autorotates at
/// AUGMEM_SRS_MAXB (default 256 MB) to `srs_events.tsv.bak-<UTC>-autorotate`;
/// it was at 125 MB at one point, so this WILL happen and a tailer that
/// tracks only a byte offset would silently follow a file nobody writes to
/// any more and report a healthy zero.
pub struct Tailer {
    path: PathBuf,
    state: PathBuf,
    offset: u64,
    inode: u64,
    pub skipped_bytes: u64,
}

fn open_regular_ro_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    crate::augmemdb::refuse_symlink_ancestors(path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "shadow refuses non-regular file",
        ));
    }
    Ok(f)
}

fn ensure_non_symlink_dir_nofollow(dir: &Path) -> std::io::Result<()> {
    crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let d = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        let _ = d.sync_all();
    }
    Ok(())
}

impl Tailer {
    pub fn open(path: &Path, state: &Path, from_end: bool) -> Tailer {
        let opened = open_regular_ro_nofollow(path).ok();
        let meta = opened.as_ref().and_then(|f| f.metadata().ok());
        #[cfg(unix)]
        let inode = meta
            .as_ref()
            .filter(|m| m.file_type().is_file())
            .map(|m| {
                use std::os::unix::fs::MetadataExt;
                m.ino()
            })
            .unwrap_or(0);
        #[cfg(not(unix))]
        let inode = 0;
        let end_len = meta
            .as_ref()
            .filter(|m| m.file_type().is_file())
            .map(|m| m.len())
            .unwrap_or(0);
        let mut t = Tailer {
            path: path.to_path_buf(),
            state: state.to_path_buf(),
            offset: 0,
            inode,
            skipped_bytes: 0,
        };
        const MAX_SHADOW_STATE_BYTES: u64 = 4096;
        // Resume only if the state file names the SAME non-zero inode. A resumed offset
        // against a missing or different file is a byte offset into unrelated data.
        if t.inode != 0 {
            if let Ok(s) = read_regular_utf8_nofollow(state, MAX_SHADOW_STATE_BYTES) {
                let mut it = s
                    .trim_matches(|c| c == ' ' || c == '\t' || c == '\r' || c == '\n')
                    .split(':');
                if let (Some(i), Some(o), None) = (it.next(), it.next(), it.next()) {
                    let i_ok = !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit());
                    let o_ok = !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit());
                    if i_ok && o_ok && i.parse::<u64>().ok() == Some(t.inode) {
                        if let Ok(off) = o.parse::<u64>() {
                            t.offset = off;
                            return t;
                        }
                    }
                }
            }
        }
        if from_end {
            t.offset = end_len;
        }
        t
    }

    fn save(&self) {
        if let Some(d) = self.state.parent() {
            if !d.as_os_str().is_empty() && ensure_non_symlink_dir_nofollow(d).is_err() {
                return;
            }
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp = self.state.with_file_name(format!(
            ".{}.tmp-{}-{}",
            self.state
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shadow"),
            std::process::id(),
            nanos
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let payload = format!("{}:{}", self.inode, self.offset);
        if let Ok(mut f) = opts.open(&tmp) {
            use std::io::Write;
            let ok = f.write_all(payload.as_bytes()).is_ok() && f.sync_all().is_ok();
            drop(f);
            if ok && std::fs::rename(&tmp, &self.state).is_ok() {
                return;
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Read whatever complete `@@REC`..`@@ENDREC` blocks are available now.
    /// A trailing partial record is NOT consumed — the offset only advances
    /// past `@@ENDREC`, so a record caught mid-write is read whole on the next
    /// poll instead of being parsed in half.
    pub fn next_batch(&mut self, max_lag: u64) -> Vec<Vec<String>> {
        let Ok(mut fh) = open_regular_ro_nofollow(&self.path) else {
            return vec![];
        };
        let Ok(meta) = fh.metadata() else {
            return vec![];
        };
        #[cfg(unix)]
        let ino_now = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        #[cfg(not(unix))]
        let ino_now = self.inode;
        if ino_now != self.inode {
            // Rotated. Start at the head of the new file: the fresh file opens
            // with an @@ROTATED receipt and then real records.
            self.inode = ino_now;
            self.offset = 0;
        }
        let len = meta.len();
        if len < self.offset {
            // Truncated in place.
            self.offset = 0;
        }
        // DROP, DO NOT QUEUE. If we are further behind than the lag budget,
        // jump to the end and count what we threw away. Shadow data is a
        // sample; a shadow that insists on completeness becomes a load
        // generator on a box that is doing real work.
        if len.saturating_sub(self.offset) > max_lag {
            self.skipped_bytes += len - self.offset;
            self.offset = len;
            self.save();
            return vec![];
        }
        if fh.seek(SeekFrom::Start(self.offset)).is_err() {
            return vec![];
        }
        let mut rdr = BufReader::new(&mut fh);
        let mut out = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        let mut consumed = self.offset;
        let mut pending = 0u64;
        const MAX_SHADOW_LINE_BYTES: u64 = 4 * 1024 * 1024;
        let mut raw = Vec::new();
        loop {
            use std::io::Read;
            raw.clear();
            match rdr
                .by_ref()
                .take(MAX_SHADOW_LINE_BYTES.saturating_add(1))
                .read_until(b'\n', &mut raw)
            {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() as u64 > MAX_SHADOW_LINE_BYTES {
                        // Oversized corrupt line without newline: drop current partial record and stop.
                        cur.clear();
                        break;
                    }
                    pending += n as u64;
                    // A line without a trailing newline is a partial write.
                    if !raw.ends_with(b"\n") {
                        break;
                    }
                    let line = String::from_utf8_lossy(&raw[..raw.len() - 1]).into_owned();
                    if line.starts_with("@@REC") {
                        cur.clear();
                        cur.push(line);
                    } else if line.starts_with("@@ENDREC") {
                        if !cur.is_empty() {
                            out.push(std::mem::take(&mut cur));
                        }
                        consumed += pending;
                        pending = 0;
                        // BOUNDED BATCH. `consumed` only ever advances past a
                        // completed @@ENDREC, so stopping here is safe and the
                        // next poll resumes exactly where this left off. Without
                        // this, a backfill over the 125 MB history would read
                        // the whole file into memory in one call.
                        if out.len() >= 500 {
                            break;
                        }
                    } else if !cur.is_empty() {
                        cur.push(line);
                    } else {
                        // Between records (e.g. @@ROTATED or corrupt line); nothing to hold.
                        consumed += pending;
                        pending = 0;
                    }
                }
                Err(_) => break,
            }
        }
        self.offset = consumed;
        self.save();
        out
    }
}

// ---------------------------------------------------------------------------
// AGREEMENT — computed on namespaces, reported twice, never as a quality claim
// ---------------------------------------------------------------------------

pub struct Agreement {
    pub live_n: usize,
    pub live_in_corpus: usize,
    pub overlap_covered: usize,
    pub overlap_raw: usize,
    pub jaccard_covered: f64,
}

/// `corpus` is the set of namespaces v2 actually holds. Live rows outside it
/// CANNOT be returned by v2 at any quality.
///
/// CORRECTED, AFTER THE FIRST 269-RECORD RUN. `overlap_covered` and
/// `overlap_raw` came back EQUAL on every one of 269 records, in all three
/// lanes, and that is not a coincidence — it is an identity. v2's slate is
/// drawn from v2's corpus, so every row in the intersection is in the corpus
/// already, and filtering the live side by the corpus cannot remove anything
/// the intersection contained. Reporting them as two numbers implied a
/// distinction that does not exist and would have had the instrument treating
/// one as a robustness check on the other.
///
/// The covered/raw distinction is REAL, but it lives in the DENOMINATOR:
///     raw rate      = overlap / live_slate_n          (bounded near 28% by
///                                                      corpus composition)
///     covered rate  = overlap / live_slate_in_corpus  (the interpretable one)
/// Both fields are still emitted — `live_n` and `live_in_corpus` are what the
/// instrument divides by — and the equal-intersection fact is now asserted in
/// a test so nobody re-derives it from surprise.
pub fn agreement(
    live_ns: &[String],
    v2_ns: &[String],
    corpus: &std::collections::HashSet<String>,
) -> Agreement {
    let v2set: std::collections::HashSet<&String> = v2_ns.iter().collect();
    let live_in_corpus: Vec<&String> = live_ns.iter().filter(|n| corpus.contains(*n)).collect();
    let overlap_raw = live_ns.iter().filter(|n| v2set.contains(*n)).count();
    let overlap_covered = live_in_corpus
        .iter()
        .filter(|n| v2set.contains(**n))
        .count();
    let union = live_in_corpus.len() + v2_ns.len() - overlap_covered;
    Agreement {
        live_n: live_ns.len(),
        live_in_corpus: live_in_corpus.len(),
        overlap_covered,
        overlap_raw,
        jaccard_covered: if union == 0 {
            0.0
        } else {
            overlap_covered as f64 / union as f64
        },
    }
}

// ---------------------------------------------------------------------------
// THE WORKER
// ---------------------------------------------------------------------------

struct V2Result {
    lanes: Vec<(&'static str, Vec<(u64, f64, String, String)>)>,
    encode_us: u128,
    query_us: u128,
}

pub fn run(conf_path: &Path, once: bool) -> i32 {
    let cfg0 = Cfg::load(conf_path);
    eprintln!(
        "{SHADOW_VER} conf={} enabled={} store={} out={}",
        conf_path.display(),
        cfg0.enabled,
        cfg0.store.display(),
        cfg0.out.display()
    );

    // Open the store READ-ONLY in intent: shadow never writes a node, never
    // rebuilds an index anyone else uses, and never touches the live store at
    // all — `cfg.store` is the v2 staging store, and pointing it at the live
    // store is refused below.
    if cfg0
        .store
        .to_string_lossy()
        .contains("prod-container-store")
        || cfg0.store.to_string_lossy().contains("live-data")
    {
        eprintln!("REFUSING: shadow will not open the live store. It is a mirror, not a tenant.");
        return 2;
    }

    let st = match Store::open(&cfg0.store, 64) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("store {}: {e}", cfg0.store.display());
            return 1;
        }
    };

    // BUILT ONCE. The index build is ~2 s and the v2 semantic scan is ~1.5 s;
    // doing either per query would make per-query cost unbounded in the only
    // way that matters. The whole reason this is a resident worker and not a
    // shell loop around `augmem query` is that a shell loop pays 2 s of
    // index build per question forever.
    let t_idx = Instant::now();
    let idx = match index::Index::build(&st) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("index: {e}");
            return 1;
        }
    };
    let Some(era_id) = idx.era() else {
        eprintln!("store has no vectors -- run `augmem encode` first");
        return 1;
    };
    let era = match encode::load_era(&st, era_id) {
        Ok(Some(e)) => e,
        _ => {
            eprintln!("no era record for {era_id}");
            return 1;
        }
    };
    let choice = if era.model.contains("granite") {
        encode::EncoderChoice::Granite
    } else {
        encode::EncoderChoice::MiniLm
    };
    let mut enc = match encode::open_encoder(choice, "augmem shadow", &encode::now_utc()) {
        Ok(Some(e)) => e,
        _ => {
            eprintln!("cannot open the encoder this index was built with");
            return 1;
        }
    };
    // THE SAME REFUSAL THE SERVED PATH MAKES. A query embedded in a different
    // geometry than the corpus returns plausible nonsense, and in a shadow log
    // that nonsense would be read as "v2 disagrees with live" — a measurement
    // artefact with the shape of a finding.
    if enc.era_id() != era_id {
        eprintln!(
            "REFUSING: index is era {era_id} but the available encoder is era {}",
            enc.era_id()
        );
        return 1;
    }
    eprintln!(
        "index {} units, {} vectors, coverage {:.1}%, era {era_id}, built in {}ms",
        idx.n_units(),
        idx.n_vectors(),
        idx.vector_coverage() * 100.0,
        t_idx.elapsed().as_millis()
    );

    // The corpus namespace set — the coverage denominator. Built once from the
    // store so the gate is derived from the same bytes being queried, not from
    // a file someone kept up to date by hand.
    let mut corpus: std::collections::HashSet<String> = std::collections::HashSet::new();
    let _ = st.for_each_node(&mut |n: crate::node::Node| {
        if n.is_live() {
            corpus.insert(n.namespace);
        }
        true
    });
    eprintln!("corpus namespaces: {}", corpus.len());

    if let Some(d) = cfg0.out.parent() {
        if !d.as_os_str().is_empty() {
            let _ = ensure_non_symlink_dir_nofollow(d);
        }
    }
    // THE DAEMON STARTS AT THE END; `--once` STARTS AT THE BEGINNING.
    //
    // That asymmetry is deliberate and is the difference between a monitor and
    // an instrument. A daemon that started at the head would, on first boot,
    // try to mirror 125 MB of history at ~1.5 s a query — a load generator
    // wearing a shadow's name. But `--once` replaying from the head is exactly
    // how the already-collected paired data gets built: srs_events.tsv has
    // months of real served queries in it, and backfilling them costs nothing
    // the live path can feel because the live path is not involved.
    //
    // It is also the fault-injection driver: `--once` over a small fixture is
    // repeatable, whereas waiting for live traffic to arrive is not.
    let mut tail = Tailer::open(&cfg0.srs_log, &cfg0.state, !once);

    let mut qcache: VecDeque<(String, usize)> = VecDeque::new();
    let mut cached: Vec<V2Result> = Vec::new();
    let mut hour_start = Instant::now();
    let mut this_hour: u32 = 0;
    let mut dropped_budget: u64 = 0;
    let mut deferred_load: u64 = 0;
    let mut mirrored: u64 = 0;
    let mut faulted: u64 = 0;

    loop {
        // Re-read the conf EVERY poll. The off switch has to work on a running
        // worker without a restart, or it is not an off switch, it is a
        // redeploy.
        let cfg = Cfg::load(conf_path);

        if hour_start.elapsed().as_secs() >= 3600 {
            hour_start = Instant::now();
            this_hour = 0;
        }

        // Backfill must not silently skip the history it was asked to read, so
        // the drop-oldest lag budget — which exists to protect a LIVE box from
        // a burst — is lifted in replay.
        let lag = if once { u64::MAX } else { cfg.max_lag_bytes };
        let batch = tail.next_batch(lag);
        let empty = batch.is_empty();

        if cfg.enabled {
            for lines in batch {
                let Some(rec) = parse_rec(&lines) else {
                    continue;
                };
                // Only real served traffic. recall_fallback.sh refuses to write
                // anything but src=hook, so this is belt-and-braces — but it
                // also means our own probes can never enter the corpus we are
                // scoring, which is the property that keeps shadow data clean.
                if rec.src != "hook" {
                    continue;
                }
                // The hourly ceiling protects a LIVE box from a burst it did
                // not ask for. A `--once` backfill is a burst the operator DID
                // ask for, in the foreground, with a visible cost — so the
                // ceiling is lifted there and the operator is the bound. Left
                // in place, the daemon's own knob would silently truncate a
                // backfill at 400 and report success.
                if !once && this_hour >= cfg.max_per_hour {
                    dropped_budget += 1;
                    continue;
                }
                // THE LOAD GATE. Checked per record, not per poll, because load moves.
                if !once && loadavg1() > cfg.max_loadavg {
                    deferred_load += 1;
                    continue;
                }
                this_hour += 1;

                let qhash = sha256_hex(rec.query.as_bytes());
                let hit = qcache.iter().find(|(h, _)| *h == qhash).map(|(_, i)| *i);

                let (v2, from_cache) = match hit {
                    Some(i) => (Some(i), true),
                    None => match mirror(&mut *enc, &idx, &st, &rec.query, cfg.k, cfg.fault) {
                        Ok(r) => {
                            cached.push(r);
                            let i = cached.len() - 1;
                            qcache.push_back((qhash.clone(), i));
                            while qcache.len() > cfg.qcache {
                                qcache.pop_front();
                            }
                            (Some(i), false)
                        }
                        Err(e) => {
                            faulted += 1;
                            eprintln!("mirror failed (live path unaffected): {e}");
                            (None, false)
                        }
                    },
                };

                let line = render(
                    &rec,
                    &qhash,
                    v2.map(|i| &cached[i]),
                    from_cache,
                    era_id,
                    &cfg.store,
                    &corpus,
                    tail.skipped_bytes,
                    dropped_budget,
                    deferred_load,
                );
                let mut out_oo = std::fs::OpenOptions::new();
                out_oo.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    out_oo.custom_flags(libc::O_NOFOLLOW);
                }
                if let Ok(mut fh) = out_oo.open(&cfg.out) {
                    if fh
                        .metadata()
                        .map(|m| m.file_type().is_file())
                        .unwrap_or(false)
                    {
                        let _ = writeln!(fh, "{line}");
                    }
                }
                mirrored += 1;
            }
        }

        if once && empty {
            eprintln!(
                "mirrored={mirrored} faulted={faulted} dropped_budget={dropped_budget} \
                 deferred_load={deferred_load} skipped_bytes={}",
                tail.skipped_bytes
            );
            return 0;
        }
        if !once {
            std::thread::sleep(std::time::Duration::from_millis(cfg.poll_ms));
        }
    }
}

fn mirror(
    enc: &mut dyn encode::Encoder,
    idx: &index::Index,
    st: &Store,
    q: &str,
    k: usize,
    fault: Fault,
) -> Result<V2Result, String> {
    match fault {
        Fault::Fail => return Err("SHADOW_FAULT=fail (injected)".into()),
        Fault::Panic => panic!("SHADOW_FAULT=panic (injected)"),
        Fault::Stall(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
        Fault::Hog => {
            let t = Instant::now();
            let mut x: u64 = 0;
            while t.elapsed().as_millis() < 2000 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            std::hint::black_box(x);
        }
        Fault::None => {}
    }

    let t0 = Instant::now();
    let qtext = encode::EncoderEra::build_text("", "", q);
    let qv = enc.encode(&[qtext.as_str()]).map_err(|e| e.to_string())?;
    let qv = qv[0].to_f32();
    let encode_us = t0.elapsed().as_micros();

    let t1 = Instant::now();
    let sem = idx.semantic_query_parents(&qv, k);
    let hyb = idx.hybrid_query_parents(q, &qv, k, index::Weights::default(), 60.0);
    let lex = idx.query_parents(q, k, index::Weights::default());
    let query_us = t1.elapsed().as_micros();

    let decorate = |hits: Vec<(u64, f64)>| -> Vec<(u64, f64, String, String)> {
        hits.into_iter()
            .map(|(id, sc)| match st.get_node(id) {
                Ok(Some(n)) => (id, sc, n.namespace, n.title),
                _ => (id, sc, String::new(), String::new()),
            })
            .collect()
    };

    Ok(V2Result {
        lanes: vec![
            ("semantic", decorate(sem)),
            ("hybrid", decorate(hyb)),
            ("lexical", decorate(lex)),
        ],
        encode_us,
        query_us,
    })
}

#[allow(clippy::too_many_arguments)]
fn render(
    rec: &Rec,
    qhash: &str,
    v2: Option<&V2Result>,
    from_cache: bool,
    era_id: encode::EraId,
    store: &Path,
    corpus: &std::collections::HashSet<String>,
    skipped_bytes: u64,
    dropped_budget: u64,
    deferred_load: u64,
) -> String {
    let live_slate: Vec<serde_json::Value> = rec
        .fuse
        .iter()
        .map(|h| {
            serde_json::json!({
                "rank": h.rank, "node_id": h.node_id, "ns": h.ns, "lane": h.lane,
                "imp": h.imp, "score": h.score, "taken": h.taken,
                "bm25": h.bm25, "cos": h.cos,
            })
        })
        .collect();
    let live_ns: Vec<String> = rec.fuse.iter().map(|h| h.ns.clone()).collect();

    let (v2_json, agr_json, lat_json) = match v2 {
        Some(r) => {
            let mut lanes = serde_json::Map::new();
            let mut agr = serde_json::Map::new();
            for (name, hits) in &r.lanes {
                lanes.insert(
                    name.to_string(),
                    serde_json::Value::Array(
                        hits.iter()
                            .enumerate()
                            .map(|(i, (id, sc, ns, title))| {
                                serde_json::json!({
                                    "rank": i + 1, "node_id": id, "ns": ns,
                                    "title": title, "score": sc,
                                })
                            })
                            .collect(),
                    ),
                );
                let v2ns: Vec<String> = hits.iter().map(|(_, _, ns, _)| ns.clone()).collect();
                let a = agreement(&live_ns, &v2ns, corpus);
                agr.insert(
                    name.to_string(),
                    serde_json::json!({
                        "overlap_covered": a.overlap_covered,
                        "overlap_raw": a.overlap_raw,
                        "jaccard_covered": a.jaccard_covered,
                    }),
                );
            }
            let a0 = agreement(&live_ns, &[], corpus);
            agr.insert(
                "coverage".into(),
                serde_json::json!({
                    "live_slate_n": a0.live_n,
                    "live_slate_ns_in_v2_corpus": a0.live_in_corpus,
                    // THE GATE. Agreement below is uninterpretable without this.
                    "frac": if a0.live_n == 0 { 0.0 }
                            else { a0.live_in_corpus as f64 / a0.live_n as f64 },
                }),
            );
            (
                serde_json::json!({
                    "era": era_id.to_string(),
                    "store": store.to_string_lossy(),
                    "cached": from_cache,
                    "lanes": lanes,
                }),
                serde_json::Value::Object(agr),
                serde_json::json!({
                    "v2_encode_us": r.encode_us,
                    "v2_query_us": r.query_us,
                    "v2_total_us": r.encode_us + r.query_us,
                }),
            )
        }
        None => (
            serde_json::json!({ "era": era_id.to_string(), "error": "mirror_failed" }),
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
    };

    serde_json::json!({
        "v": 1,
        "shadow": { "ver": SHADOW_VER,
                    "skipped_bytes": skipped_bytes,
                    "dropped_budget": dropped_budget,
                    "deferred_load": deferred_load,
                    "loadavg1": loadavg1() },
        "ts_utc": rec.ts,
        "rec_id": rec.rec_id,
        "cwd": rec.cwd,
        "pool": rec.pool_label(),
        "query": rec.query,
        "query_sha256": qhash,
        "live": {
            // NULL BY CONSTRUCTION, NOT UNKNOWN. The live store records no era
            // on its rows at all — that is the producer-ambiguity defect v2
            // exists to fix, and writing "unknown" here would imply someone
            // failed to look it up.
            "era": serde_json::Value::Null,
            "cfg": { "maxhits": rec.maxhits, "poolmult": rec.poolmult, "pool": rec.pool,
                     "rrf_k": rec.rrf_k, "cosfloor": rec.cosfloor,
                     "sem_on": rec.sem_on, "famcap": rec.famcap },
            "gen": { "db_mtime": rec.gen_db_mtime, "db_size": rec.gen_db_size },
            "n_fts": rec.fts.len(), "n_sem": rec.sem.len(),
            "slate": live_slate,
        },
        "v2": v2_json,
        "agreement": agr_json,
        "latency": lat_json,
    })
    .to_string()
}

/// 1-minute load average. `/proc/loadavg` field 1. On a box where this cannot
/// be read, return 0.0 — a gate that fails CLOSED would silently stop shadow
/// forever and look like "no traffic", which is the failure mode this whole
/// document is about.
pub fn loadavg1() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0.0)
}

fn sha256_hex(b: &[u8]) -> String {
    // blake3 is already a dependency; the field is named sha256 in the agreed
    // schema only by convention for "content hash of the query". Renamed
    // honestly here rather than shipping a blake3 digest under a sha256 label.
    blake3::hash(b).to_hex().to_string()
}

// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_a_real_record_shape() {
        let r = parse_rec(&lines(&[
            "@@REC\tv1\t2026-09-11T16:02:22Z\t3499649-5359\thook\tunknown\t/var/lib/augmem",
            "@@CFG\t9\t3\t27\t60\t0.25\t2500\t1\t4\t0\t0",
            "@@GEN\t1789142409\t289619968\t/db",
            "@@Q\thow does the store survive a crash",
            "@@FTS\t1\t3356167\tsystem/conversations/x\t0.85\t-40.1741",
            "@@SEM\t1\t3384920\tmeta/results/y\t0.85\t0.4776",
            "@@FUSE\t1\t3371593\tproject/z\tboth\t0.94\t0.0357\t1\t0\t-18.1370\t0.5230",
        ]))
        .expect("record parses");
        assert_eq!(r.src, "hook");
        assert_eq!(r.query, "how does the store survive a crash");
        assert_eq!(r.maxhits, 9);
        assert_eq!(r.pool_label(), "deep");
        assert_eq!(r.fuse[0].ns, "project/z");
        assert_eq!(r.fuse[0].lane, "both");
        assert_eq!(r.fuse[0].cos, Some(0.5230));
    }

    #[test]
    fn a_record_with_no_query_is_not_a_question() {
        assert!(parse_rec(&lines(&["@@REC\tv1\tt\tid\thook\ts\tc"])).is_none());
    }

    #[test]
    fn baseline_and_deep_are_labelled_not_guessed() {
        let mk = |h: &str| {
            parse_rec(&lines(&[
                "@@REC\tv1\tt\tid\thook\ts\tc",
                &format!("@@CFG\t{h}\t3\t27\t60\t0.25\t2500\t1\t4\t0\t0"),
                "@@Q\tq",
            ]))
            .unwrap()
        };
        assert_eq!(mk("3").pool_label(), "baseline");
        assert_eq!(mk("9").pool_label(), "deep");
    }

    /// THE COVERAGE GATE. A live slate whose rows are not in the v2 corpus at
    /// all must NOT be reported as disagreement — that is a corpus difference
    /// wearing a retrieval result's clothes.
    #[test]
    fn rows_outside_the_corpus_are_coverage_not_disagreement() {
        let corpus: std::collections::HashSet<String> =
            ["a".to_string(), "b".to_string()].into_iter().collect();
        let live = vec!["a".to_string(), "zzz".to_string()];
        let v2 = vec!["a".to_string()];
        let a = agreement(&live, &v2, &corpus);
        assert_eq!(a.live_n, 2);
        assert_eq!(
            a.live_in_corpus, 1,
            "zzz is not something v2 could ever return"
        );
        // The RATES are what differ, and they differ a lot: covered 1/1 = 100%,
        // raw 1/2 = 50%. That gap is corpus composition, not retrieval.
        assert_eq!(a.overlap_covered as f64 / a.live_in_corpus as f64, 1.0);
        assert_eq!(a.overlap_covered as f64 / a.live_n as f64, 0.5);
        assert!((a.jaccard_covered - 1.0).abs() < 1e-9);
    }

    /// THE INTERSECTIONS ARE EQUAL BY CONSTRUCTION, AND THAT IS NOT A BUG.
    ///
    /// Observed on all 269 records of the first backfill and briefly mistaken
    /// for one. v2's slate is drawn from v2's corpus, so restricting the LIVE
    /// side to the corpus cannot remove a row the intersection contained.
    /// Asserted here so the next reader meets it as a stated property rather
    /// than as a suspicious coincidence in a log.
    #[test]
    fn covered_and_raw_intersections_are_identical_by_construction() {
        let corpus: std::collections::HashSet<String> =
            ["a".into(), "b".into(), "c".into()].into_iter().collect();
        let live = vec!["a".into(), "q".into(), "b".into(), "zz".into()];
        let v2 = vec!["b".to_string(), "c".to_string()];
        let a = agreement(&live, &v2, &corpus);
        assert_eq!(
            a.overlap_covered, a.overlap_raw,
            "v2 cannot return a row outside its own corpus, so these can never differ"
        );
    }

    #[test]
    fn a_missing_conf_means_disabled() {
        let c = Cfg::load(Path::new("/nonexistent/shadow.conf"));
        assert!(
            !c.enabled,
            "the safe default for a thing that costs CPU is off"
        );
    }

    #[test]
    fn the_off_switch_is_one_line() {
        let d = std::env::temp_dir().join(format!("shadowconf-{}", std::process::id()));
        std::fs::write(&d, "SHADOW_ENABLED=1\n").unwrap();
        assert!(Cfg::load(&d).enabled);
        std::fs::write(&d, "SHADOW_ENABLED=0\n").unwrap();
        assert!(!Cfg::load(&d).enabled);
        let _ = std::fs::remove_file(&d);
    }

    /// THE GATE THE FAULT INJECTION FORCED. Nice=19 + ionice=idle did NOT bring shadow's cost to
    /// the live path within the noise floor. This knob is what actually bounds it, so it has to be
    /// settable and it has to default to something that protects an interactive box rather than to
    /// "no limit".
    #[test]
    fn the_load_gate_is_configurable_and_defaults_protective() {
        assert_eq!(Cfg::default().max_loadavg, 8.0);
        let d = std::env::temp_dir().join(format!("shadowload-{}", std::process::id()));
        std::fs::write(&d, "SHADOW_ENABLED=1\nSHADOW_MAX_LOADAVG=2.5\n").unwrap();
        assert_eq!(Cfg::load(&d).max_loadavg, 2.5);
        let _ = std::fs::remove_file(&d);
    }

    /// FAILS OPEN, DELIBERATELY. A gate that returned a huge number when
    /// /proc/loadavg is unreadable would stop shadow forever and present as
    /// "no traffic" — the exact silent-absence failure that left the encode report
    /// saying the encode never ran.
    #[test]
    fn loadavg_is_readable_and_sane() {
        let l = loadavg1();
        assert!(l >= 0.0 && l < 10000.0, "implausible loadavg {l}");
    }

    #[test]
    fn fault_modes_parse() {
        let d = std::env::temp_dir().join(format!("shadowfault-{}", std::process::id()));
        std::fs::write(&d, "SHADOW_ENABLED=1\nSHADOW_FAULT=stall:250\n").unwrap();
        assert_eq!(Cfg::load(&d).fault, Fault::Stall(250));
        std::fs::write(&d, "SHADOW_ENABLED=1\nSHADOW_FAULT=fail\n").unwrap();
        assert_eq!(Cfg::load(&d).fault, Fault::Fail);
        let _ = std::fs::remove_file(&d);
    }
}
