//! Read-only snapshot inventory for reviewable cleanup proposals.
//!
//!   augmem inventory --store <snapshot dir or store.mdbx> \
//!       --nav navigation.json --projects PROJECTS.json --out manifest.jsonl \
//!       [--snapshot-id ID] [--engine-rev REV] [--live-store PATH]... \
//!       [--no-conflicts]
//!
//! READ-ONLY by construction:
//!   * `--store` is mandatory (no default); the file is opened with
//!     `Store::open_native_readonly_file` (never `open_native`, which creates
//!     directories and truncates a torn tail);
//!   * the canonical store path must not equal / sit under any configured live
//!     store: the built-in default the system default data directory, the
//!     colon-separated env `SUBSTRATE_LIVE_STORES`, and every `--live-store`;
//!   * a SHARED flock must be obtainable on the store file (a running writer
//!     holds the exclusive one); the shared lock is HELD for the whole scan so
//!     no writer can start under us;
//!   * `--out` must not exist and must not be inside the
//!     store directory.
//!
//! DETERMINISTIC: no clock, no randomness, no HashMap iteration in output.
//! Same store bytes + same registry bytes + same flags => byte-identical file.
//! Output schema = MC-manifest-rules.md (header line, then candidate lines;
//! class order C1, C2, DUP, HOLD, LEAVE; ascending node id inside a class;
//! keys in the fixed order of the MC sample). `DUP` is an additive class for
//! rule R8 (exact-duplicate groups); consumers that only know C1/C2/HOLD/LEAVE
//! can ignore it. C1 (the fixed coordination pair) is not inferable from a
//! snapshot and is never emitted here.
//!
//! Divergence from R8, deliberate: R8 lets a group with exactly one locked
//! member keep that member as keeper. The SD apply boundary now refuses a
//! locked node on EITHER side of a supersede, so any group touching a lock is
//! emitted report-only (`report_only_locked_group`, mutating=false).

use crate::node::Node;
use crate::scoped::{self, ScopeKey};
use crate::store::Store;
use crate::supersede::{node_locked, ns_lock_covering, ns_locks};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const DEFAULT_LIVE_STORES: &[&str] = &[
    "/var/lib/augmem/memory.store",
    "/var/lib/augmem/staging/canonical-store",
    "/var/lib/augmem/data/canonical",
];
const GENERATIONS: &[&str] = &[
    "nav-population-run-1",
    "nav-population-run-2",
    "nav-population-run-3",
    "deploy-gate-removal",
];
/// R1: paths that are LIVE (service / data / build) and must not be "corrected".
const LIVE_ALLOWLIST: &[&str] = &[
    "/var/lib/augmem/deploy/",
    "/var/lib/augmem/base/",
    "/var/lib/augmem/staging/",
    "/var/lib/augmem/service-units/",
    "/var/lib/augmem/data/nav-inventory.json",
];
const PROTECTED_NS: &[&str] = &["rules", "system", "owner"];
const REVERT_HINT: &str = "POST /drift/revert {audit_id from apply reply} (restores state,superseded_by,valid_to,invalidate_reason,reach*); then reindex";
const NO_MUTATION: &str = "n/a (no mutation)";
const GLOBAL_GATES: &[&str] = &[
    "G-READ:full node read incl. organization/owner_space/acl",
    "G-LOCK:no node/namespace lock covers old OR new (check node + every ancestor ns prefix)",
    "G-ORG:organization(old)==organization(new)",
    "G-ACL:owner_space,acl_read,acl_write equal old/new",
    "G-NS:namespace(old)==namespace(new), allow_cross_namespace=false",
    "G-LIVE:old and new live and unsuperseded",
    "G-ACTOR:named actor + model in SUBSTRATE_DRIFT_MODELS prefix list, or user:*",
    "G-REINDEX:reindex then served-lane re-probe is the acceptance, not the API reply",
];

// ------------------------------------------------------------ ordered JSON

/// Minimal ordered JSON value (serde_json's Value sorts keys; the manifest
/// schema has a fixed, non-alphabetical key order).
#[derive(Clone, Debug)]
pub enum J {
    Null,
    Bool(bool),
    U(u64),
    I(i64),
    S(String),
    A(Vec<J>),
    O(Vec<(&'static str, J)>),
}

impl J {
    pub fn s(x: impl Into<String>) -> J {
        J::S(x.into())
    }
    pub fn strs(v: &[String]) -> J {
        J::A(v.iter().map(|x| J::S(x.clone())).collect())
    }
    pub fn write(&self, out: &mut String) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::U(n) => out.push_str(&n.to_string()),
            J::I(n) => out.push_str(&n.to_string()),
            J::S(s) => out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())),
            J::A(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    x.write(out);
                }
                out.push(']');
            }
            J::O(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()));
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------- options

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub store: PathBuf,
    pub nav: PathBuf,
    pub projects: PathBuf,
    pub out: PathBuf,
    pub snapshot_id: Option<String>,
    pub engine_rev: Option<String>,
    pub live_stores: Vec<PathBuf>,
    pub no_conflicts: bool,
    pub overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub lines: usize,
    pub manifest_blake3: String,
}

pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let (mut store, mut nav, mut projects, mut out) = (None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].clone();
        let need = |j: usize| -> Result<String, String> {
            args.get(j)
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "--store" => {
                store = Some(PathBuf::from(need(i + 1)?));
                i += 1;
            }
            "--nav" => {
                nav = Some(PathBuf::from(need(i + 1)?));
                i += 1;
            }
            "--projects" => {
                projects = Some(PathBuf::from(need(i + 1)?));
                i += 1;
            }
            "--out" => {
                out = Some(PathBuf::from(need(i + 1)?));
                i += 1;
            }
            "--snapshot-id" => {
                o.snapshot_id = Some(need(i + 1)?);
                i += 1;
            }
            "--engine-rev" => {
                o.engine_rev = Some(need(i + 1)?);
                i += 1;
            }
            "--live-store" => {
                o.live_stores.push(PathBuf::from(need(i + 1)?));
                i += 1;
            }
            "--no-conflicts" => o.no_conflicts = true,
            "--overwrite" => {
                return Err("overwriting is unsupported; choose a new output path".into())
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    o.store = store.ok_or_else(|| {
        "--store is required (no default: the default store is the LIVE store)".to_owned()
    })?;
    o.nav = nav.ok_or_else(|| "--nav is required".to_owned())?;
    o.projects = projects.ok_or_else(|| "--projects is required".to_owned())?;
    o.out = out.ok_or_else(|| "--out is required".to_owned())?;
    Ok(o)
}

/// CLI entry. `args` excludes the subcommand. Exit codes: 0 ok, 1 runtime error,
/// 2 usage or safety refusal.
pub fn run(args: &[String]) -> i32 {
    let o = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("inventory: {e}\nusage: augmem inventory --store SNAPSHOT --nav navigation.json --projects PROJECTS.json --out manifest.jsonl [--snapshot-id ID] [--engine-rev REV] [--live-store PATH]... [--no-conflicts]");
            return 2;
        }
    };
    match run_inventory(&o) {
        Ok(r) => {
            println!(
                "{{\"manifest_lines\":{},\"manifest_blake3\":\"{}\"}}",
                r.lines, r.manifest_blake3
            );
            0
        }
        Err(e) => {
            eprintln!("inventory: {e}");
            if e.starts_with("refusing") {
                2
            } else {
                1
            }
        }
    }
}

// ---------------------------------------------------------------- safety

fn refuse_symlink_ancestors(p: &Path) -> Result<(), String> {
    let mut cursor = PathBuf::new();
    for comp in p.components() {
        cursor.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(m)
                if m.file_type().is_symlink()
                    && !crate::augmemdb::is_macos_system_root_symlink(&cursor) =>
            {
                return Err(format!(
                    "refusing symlink ancestor component {}",
                    cursor.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("cannot stat {}: {e}", cursor.display())),
        }
    }
    Ok(())
}

/// `--store` may name the snapshot directory (containing `store.mdbx`) or the
/// file itself. Returns the canonical file path.
pub fn resolve_store_file(p: &Path) -> Result<PathBuf, String> {
    refuse_symlink_ancestors(p)?;
    let p_meta = std::fs::symlink_metadata(p)
        .map_err(|e| format!("cannot stat store path {}: {e}", p.display()))?;
    if p_meta.file_type().is_symlink() {
        return Err(format!("refusing symlink store path {}", p.display()));
    }
    let f = if p_meta.file_type().is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(p)
                .map_err(|e| format!("cannot open store dir {}: {e}", p.display()))?;
        }
        p.join("store.mdbx")
    } else if p_meta.file_type().is_file() {
        p.to_path_buf()
    } else {
        return Err(format!(
            "{} is not a regular file or directory",
            p.display()
        ));
    };
    let f_meta = std::fs::symlink_metadata(&f)
        .map_err(|e| format!("cannot stat store file {}: {e}", f.display()))?;
    if f_meta.file_type().is_symlink() || !f_meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular store file {}",
            f.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let fd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&f)
            .map_err(|e| format!("cannot open store file {}: {e}", f.display()))?;
        if !fd
            .metadata()
            .map_err(|e| format!("cannot stat opened store file {}: {e}", f.display()))?
            .file_type()
            .is_file()
        {
            return Err(format!("{} is not a regular file", f.display()));
        }
    }
    let c = std::fs::canonicalize(&f)
        .map_err(|e| format!("cannot resolve store file {}: {e}", f.display()))?;
    if !c.is_file() {
        return Err(format!("{} is not a regular file", c.display()));
    }
    Ok(c)
}

pub fn live_store_list(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = DEFAULT_LIVE_STORES.iter().map(PathBuf::from).collect();
    if let Ok(s) = std::env::var("SUBSTRATE_LIVE_STORES") {
        v.extend(s.split(':').filter(|x| !x.is_empty()).map(PathBuf::from));
    }
    v.extend(extra.iter().cloned());
    v
}

/// Refuse a store file equal to, or inside, any configured live store.
pub fn refuse_live(file: &Path, live: &[PathBuf]) -> Result<(), String> {
    for l in live {
        let lc = std::fs::canonicalize(l).unwrap_or_else(|_| l.clone());
        if file == lc.as_path() || file == lc.join("store.mdbx").as_path() || file.starts_with(&lc)
        {
            return Err(format!("refusing live store path {}", l.display()));
        }
    }
    Ok(())
}

/// Shared flock on the store file. A running writer holds the exclusive one
/// (`AugmemDb::open`), so failure means "writer present". The returned handle
/// must be kept alive for the whole scan.
pub fn hold_shared_lock(file: &Path) -> Result<std::fs::File, String> {
    refuse_symlink_ancestors(file)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(file)
        .map_err(|e| format!("cannot open {}: {e}", file.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", file.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular file {}", file.display()));
    }
    match f.try_lock_shared() {
        Ok(()) => Ok(f),
        Err(_) => Err(format!(
            "refusing {}: the writer lock is held (or the lock check failed); inventory only runs on a quiescent snapshot",
            file.display()
        )),
    }
}

// --------------------------------------------------------------- registry

struct NavEntry {
    project_id: String,
    dir: Option<String>,
    git: Option<String>,
}

struct Registry {
    nav_by_id: BTreeMap<String, NavEntry>,
    nav_key_to_id: BTreeMap<String, String>,
    aliases: BTreeMap<String, String>,
    /// project id -> normalised previous_locations paths
    stale_by_project: BTreeMap<String, Vec<String>>,
    /// (path, project id) for every project, longest path first
    all_stale: Vec<(String, String)>,
}

fn norm_path(p: &str) -> String {
    let mut p = p.trim();
    while let Some(s) = p.strip_suffix("/.") {
        p = s;
    }
    p.trim_end_matches('/').to_owned()
}

fn jstr(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(str::to_owned)
}

fn load_registry(nav: &Value, projects: &Value) -> Registry {
    let mut r = Registry {
        nav_by_id: BTreeMap::new(),
        nav_key_to_id: BTreeMap::new(),
        aliases: BTreeMap::new(),
        stale_by_project: BTreeMap::new(),
        all_stale: Vec::new(),
    };
    if let Some(o) = nav.get("projects").and_then(|x| x.as_object()) {
        for (key, v) in o {
            let pid = jstr(v, "project_id").unwrap_or_else(|| key.clone());
            r.nav_key_to_id.insert(key.clone(), pid.clone());
            r.nav_by_id.insert(
                pid.clone(),
                NavEntry {
                    project_id: pid,
                    dir: jstr(v, "working_directory").or_else(|| jstr(v, "root")),
                    git: jstr(v, "git"),
                },
            );
        }
    }
    if let Some(o) = nav.get("aliases").and_then(|x| x.as_object()) {
        for (k, v) in o {
            if let Some(s) = v.as_str() {
                r.aliases.insert(k.clone(), s.to_owned());
            }
        }
    }
    if let Some(a) = projects.get("projects").and_then(|x| x.as_array()) {
        for p in a {
            let Some(id) = jstr(p, "id") else { continue };
            if let Some(pl) = p.get("previous_locations").and_then(|x| x.as_array()) {
                for l in pl {
                    if let Some(path) = jstr(l, "path") {
                        let n = norm_path(&path);
                        if n.len() > 1 {
                            r.stale_by_project
                                .entry(id.clone())
                                .or_default()
                                .push(n.clone());
                            r.all_stale.push((n, id.clone()));
                        }
                    }
                }
            }
        }
    }
    for v in r.stale_by_project.values_mut() {
        v.sort();
        v.dedup();
    }
    r.all_stale
        .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.cmp(b)));
    r.all_stale.dedup();
    r
}

impl Registry {
    fn resolve(&self, slug: &str) -> Option<&NavEntry> {
        let v = self.aliases.get(slug)?;
        self.nav_by_id.get(v).or_else(|| {
            self.nav_key_to_id
                .get(v)
                .and_then(|id| self.nav_by_id.get(id))
        })
    }
}

/// `tok` occurs in `hay` and is not merely the prefix of a longer path
/// component (`.../augmentation-ai` must not match `.../augmentation-ai-x`).
fn find_token(hay: &str, tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    let step = tok.chars().next().map_or(1, |c| c.len_utf8());
    let mut from = 0;
    while from <= hay.len() {
        let Some(i) = hay[from..].find(tok) else {
            return false;
        };
        let end = from + i + tok.len();
        let ok = match hay[end..].chars().next() {
            None => true,
            Some(c) => !(c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        };
        if ok {
            return true;
        }
        from += i + step;
    }
    false
}

fn allowlisted(path: &str) -> bool {
    LIVE_ALLOWLIST.iter().any(|a| {
        let a = a.trim_end_matches('/');
        path == a || path.starts_with(&format!("{a}/"))
    })
}

fn nav_slug(ns: &str) -> Option<&str> {
    let rest = ns.strip_prefix("project/")?.strip_suffix("/navigation")?;
    let first = rest.chars().next()?;
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return None;
    }
    if rest
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-')
    {
        Some(rest)
    } else {
        None
    }
}

fn ns_under(ns: &str, prefix: &str) -> bool {
    ns == prefix
        || (ns.len() > prefix.len()
            && ns.starts_with(prefix)
            && ns.as_bytes()[prefix.len()] == b'/')
}

fn record_class(n: &Node) -> Option<&'static str> {
    if n.actor.starts_with("participant:") {
        return Some("conversation_capture");
    }
    let ns = n.namespace.as_str();
    if ns_under(ns, "files/card") || ns_under(ns, "files/chunk") {
        return Some("file_index_record");
    }
    if ns_under(ns, "infra/map") {
        return Some("infra_map_record");
    }
    if ns_under(ns, "wiki") {
        return Some("wiki_ingest_record");
    }
    let parts: Vec<&str> = ns.split('/').collect();
    if parts.len() == 3 && parts[0] == "project" && parts[2] == "charter" {
        return Some("dated_charter");
    }
    None
}

/// R1 hard exclusions (lock state is supplied by the caller).
fn exclusion(n: &Node, locked: bool) -> Option<&'static str> {
    if locked {
        return Some("locked");
    }
    if PROTECTED_NS.iter().any(|p| ns_under(&n.namespace, p)) {
        return Some("protected_namespace");
    }
    if n.source.as_deref().is_some_and(|s| s.starts_with("owner:")) {
        return Some("owner_source");
    }
    if n.reach == crate::node::Reach::Withheld {
        return Some("withheld");
    }
    if n.is_chunk() {
        return Some("chunk");
    }
    if n.block.is_some() {
        return Some("core_block");
    }
    record_class(n)
}

// ------------------------------------------------------------------ locks

#[derive(Clone, Debug, PartialEq, Eq)]
enum LockState {
    Unlocked,
    Node,
    Ns(String),
}

impl LockState {
    fn is_locked(&self) -> bool {
        !matches!(self, LockState::Unlocked)
    }
    fn label(&self, id: u64) -> String {
        match self {
            LockState::Unlocked => "unlocked".into(),
            LockState::Node => format!("locked:node:{id}"),
            LockState::Ns(p) => format!("locked:ns:{p}"),
        }
    }
}

fn lock_state(store: &Store, nsl: &[String], id: u64, ns: &str) -> LockState {
    if let Some(p) = ns_lock_covering(nsl, ns) {
        return LockState::Ns(p.clone());
    }
    if node_locked(store, id) {
        return LockState::Node;
    }
    LockState::Unlocked
}

// ------------------------------------------------------------------- scan

/// Provenance + scope captured from a node (no second read needed).
#[derive(Clone)]
struct NodeMeta {
    actor: String,
    source: String,
    created_at: i64,
    namespace: String,
    class: String,
    scope: ScopeKey,
}

fn class_str(n: &Node) -> String {
    serde_json::to_value(n.class)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn meta_of(n: &Node) -> NodeMeta {
    NodeMeta {
        actor: n.actor.clone(),
        source: n.source.clone().unwrap_or_default(),
        created_at: n.created_at,
        namespace: n.namespace.clone(),
        class: class_str(n),
        scope: scoped::scope_key(n),
    }
}

fn content_hex(n: &Node) -> String {
    blake3::hash(n.content.as_bytes()).to_hex().to_string()
}

struct NavHit {
    id: u64,
    slug: String,
    source: String,
    token: String,
    content_blake3: String,
    excl_static: Option<&'static str>,
    meta: NodeMeta,
}

/// Light record kept for EVERY duplicate candidate; the full node is re-read
/// only for groups of two or more.
struct DupRec {
    id: u64,
    identity: [u8; 32],
}

struct DupGroup {
    first: DupRec,
    rest: Vec<DupRec>,
}

struct ConflictRec {
    id: u64,
    tokens: Vec<(String, String)>,
}

fn group_digest(n: &Node) -> [u8; 32] {
    // R8 group key + the engine's validity rule (never group across validity windows).
    let nav = serde_json::to_value(&n.project_navigation).unwrap_or(Value::Null);
    let k = scoped::scope_key(n);
    let v = serde_json::json!([
        k.namespace,
        content_hex(n),
        k.organization,
        scoped::canon_string(&nav),
        k.owner_space,
        k.acl_read,
        k.acl_write,
        class_str(n),
        n.valid_from,
        n.valid_to
    ]);
    *blake3::hash(v.to_string().as_bytes()).as_bytes()
}

fn dup_candidate(n: &Node) -> bool {
    n.is_live()
        && n.superseded_by.is_none()
        && !n.is_chunk()
        && n.block.is_none()
        && n.reach != crate::node::Reach::Withheld
        && !PROTECTED_NS.iter().any(|p| ns_under(&n.namespace, p))
        && !n.source.as_deref().is_some_and(|s| s.starts_with("owner:"))
        && record_class(n).is_none()
}

#[derive(Default)]
struct Scan {
    scanned: u64,
    live: u64,
    nav: BTreeMap<String, Vec<NavHit>>,
    dups: HashMap<[u8; 32], DupGroup>,
    conflicts: Vec<ConflictRec>,
}

fn scan_store(store: &Store, reg: &Registry, conflicts: bool) -> Result<Scan, String> {
    let mut sc = Scan::default();
    store
        .for_each_node_strict(&mut |n| {
            sc.scanned += 1;
            if !(n.is_live() && n.superseded_by.is_none()) {
                return true;
            }
            sc.live += 1;
            // A: navigation families
            if let Some(slug) = nav_slug(&n.namespace) {
                let src = n.source.clone().unwrap_or_default();
                if GENERATIONS.contains(&src.as_str()) {
                    let mut toks: Vec<String> = Vec::new();
                    if let Some(e) = reg.resolve(slug) {
                        if let Some(v) = reg.stale_by_project.get(&e.project_id) {
                            toks.extend(v.iter().cloned());
                        }
                    }
                    toks.push(format!("/var/lib/augmem/lab/projects/{slug}"));
                    toks.push(format!("http://127.0.0.1:3000/owner/{slug}"));
                    toks.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
                    toks.dedup();
                    let nav_json = serde_json::to_string(&n.project_navigation).unwrap_or_default();
                    let hit = toks
                        .iter()
                        .find(|t| find_token(&n.content, t) || find_token(&nav_json, t));
                    if let Some(t) = hit {
                        sc.nav.entry(n.namespace.clone()).or_default().push(NavHit {
                            id: n.id,
                            slug: slug.to_owned(),
                            source: src,
                            token: t.clone(),
                            content_blake3: content_hex(&n),
                            excl_static: exclusion(&n, false),
                            meta: meta_of(&n),
                        });
                        return true;
                    }
                }
            }
            // B: exact-duplicate candidates (R8)
            if dup_candidate(&n) {
                let d = group_digest(&n);
                let rec = DupRec {
                    id: n.id,
                    identity: scoped::semantic_identity(&n),
                };
                match sc.dups.get_mut(&d) {
                    Some(g) => g.rest.push(rec),
                    None => {
                        sc.dups.insert(
                            d,
                            DupGroup {
                                first: rec,
                                rest: Vec::new(),
                            },
                        );
                    }
                }
            }
            // C: legacy-path conflicts outside navigation families
            if conflicts
                && (n.content.contains("/var/lib/augmem/") || n.content.contains("127.0.0.1:3000"))
            {
                let mut toks: Vec<(String, String)> = Vec::new();
                for (p, pid) in &reg.all_stale {
                    if find_token(&n.content, p) {
                        toks.push((p.clone(), pid.clone()));
                        if toks.len() >= 8 {
                            break;
                        }
                    }
                }
                if !toks.is_empty() {
                    sc.conflicts.push(ConflictRec {
                        id: n.id,
                        tokens: toks,
                    });
                }
            }
            true
        })
        .map_err(|e| e.to_string())?;
    Ok(sc)
}

// ----------------------------------------------------------------- lines

struct Line {
    rank: u8,
    class: &'static str,
    node_id: u64,
    action: &'static str,
    repl_ref: Option<String>,
    /// (is_first_of_family, slug, namespace) for the C2 bind text
    bind: Option<(bool, String, String)>,
    evidence: J,
    scope: ScopeKey,
    lock_label: String,
    reversible_by: String,
    mutating: bool,
    batch: String,
}

fn provenance(m: &NodeMeta) -> J {
    J::O(vec![
        ("actor", J::s(m.actor.clone())),
        ("source", J::s(m.source.clone())),
        ("recorded_at_unix", J::I(m.created_at)),
        ("namespace", J::s(m.namespace.clone())),
        ("class", J::s(m.class.clone())),
    ])
}

fn acl_namespace(s: &ScopeKey) -> J {
    J::O(vec![
        ("namespace", J::s(s.namespace.clone())),
        (
            "organization",
            J::s(if s.organization.is_empty() {
                "unscoped".to_owned()
            } else {
                s.organization.clone()
            }),
        ),
        ("owner_space", J::s(s.owner_space.clone())),
        ("acl_read", J::strs(&s.acl_read)),
        ("acl_write", J::strs(&s.acl_write)),
        ("cross_namespace", J::Bool(false)),
    ])
}

fn render(l: &Line, seq: usize, first_seq: &BTreeMap<String, usize>) -> String {
    let mut f: Vec<(&'static str, J)> = vec![
        ("record", J::s("candidate")),
        ("seq", J::U(seq as u64)),
        ("class", J::s(l.class)),
        ("node_id", J::U(l.node_id)),
        ("action", J::s(l.action)),
        (
            "replacement_id_or_new_text_ref",
            l.repl_ref.clone().map_or(J::Null, J::S),
        ),
    ];
    if let Some((first, slug, ns)) = &l.bind {
        let txt = if *first {
            format!("store-assigned after save; same ns {ns}")
        } else {
            format!(
                "same new node as seq {}",
                first_seq.get(slug).copied().unwrap_or(0)
            )
        };
        f.push(("replacement_id_bind", J::S(txt)));
    }
    f.push(("evidence", l.evidence.clone()));
    f.push(("acl_namespace", acl_namespace(&l.scope)));
    f.push(("lock_state", J::s(l.lock_label.clone())));
    f.push(("reversible_by", J::s(l.reversible_by.clone())));
    f.push(("mutating", J::Bool(l.mutating)));
    f.push(("batch", J::s(l.batch.clone())));
    let mut out = String::new();
    J::O(f).write(&mut out);
    out
}

fn leave_line(id: u64, why: &'static str, m: &NodeMeta, ls: &LockState) -> Line {
    Line {
        rank: 4,
        class: "LEAVE",
        node_id: id,
        action: "leave_excluded",
        repl_ref: None,
        bind: None,
        evidence: J::O(vec![("reason", J::s(why)), ("provenance", provenance(m))]),
        scope: m.scope.clone(),
        lock_label: ls.label(id),
        reversible_by: NO_MUTATION.into(),
        mutating: false,
        batch: "P0".into(),
    }
}

// ------------------------------------------------------------- the build

fn build_lines(store: &Store, reg: &Registry, sc: Scan) -> Vec<Line> {
    let nsl = ns_locks(store);
    let mut lines: Vec<Line> = Vec::new();
    let mut claimed: BTreeSet<u64> = BTreeSet::new();

    // ---- C2 / HOLD (navigation families); LEAVE for R1 exclusions
    for (ns, members) in &sc.nav {
        let mut members: Vec<&NavHit> = members.iter().collect();
        members.sort_by_key(|m| m.id);
        let entry = members.first().and_then(|m| reg.resolve(&m.slug));
        let mut kept: Vec<(&NavHit, LockState)> = Vec::new();
        for m in members.iter().copied() {
            claimed.insert(m.id);
            let ls = lock_state(store, &nsl, m.id, &m.meta.namespace);
            let excl = if ls.is_locked() {
                Some("locked")
            } else {
                m.excl_static
            };
            match (entry, excl) {
                (_, Some(why)) => lines.push(leave_line(m.id, why, &m.meta, &ls)),
                (None, None) => lines.push(Line {
                    rank: 3,
                    class: "HOLD",
                    node_id: m.id,
                    action: "hold_unmapped",
                    repl_ref: None,
                    bind: None,
                    evidence: J::O(vec![
                        ("slug", J::s(m.slug.clone())),
                        (
                            "reason",
                            J::s("slug absent from navigation.json aliases; mapping must be visible, never invented"),
                        ),
                        ("legacy_path", J::s(m.token.clone())),
                        ("generation", J::s(m.source.clone())),
                        ("provenance", provenance(&m.meta)),
                    ]),
                    scope: m.meta.scope.clone(),
                    lock_label: ls.label(m.id),
                    reversible_by: NO_MUTATION.into(),
                    mutating: false,
                    batch: "P0".into(),
                }),
                (Some(_), None) => kept.push((m, ls)),
            }
        }
        let Some(entry) = entry else { continue };
        let newest = kept.iter().map(|(m, _)| (m.meta.created_at, m.id)).max();
        for (i, (m, ls)) in kept.iter().enumerate() {
            let slug = m.slug.clone();
            lines.push(Line {
                rank: 1,
                class: "C2",
                node_id: m.id,
                action: "supersede_with_new",
                repl_ref: Some(format!("NEWTEXT:NT-NAV-{slug}")),
                bind: Some((i == 0, slug.clone(), ns.clone())),
                evidence: J::O(vec![
                    ("slug", J::s(slug.clone())),
                    ("generation", J::s(m.source.clone())),
                    ("projects_json_id", J::s(entry.project_id.clone())),
                    ("legacy_path", J::s(m.token.clone())),
                    ("canonical_dir", entry.dir.clone().map_or(J::Null, J::S)),
                    ("canonical_git", entry.git.clone().map_or(J::Null, J::S)),
                    ("content_blake3", J::s(m.content_blake3.clone())),
                    (
                        "newest_member_id",
                        newest.map_or(J::Null, |(_, id)| J::U(id)),
                    ),
                    ("provenance", provenance(&m.meta)),
                ]),
                scope: m.meta.scope.clone(),
                lock_label: ls.label(m.id),
                reversible_by: REVERT_HINT.into(),
                mutating: true,
                batch: format!("P1-{slug}"),
            });
        }
    }

    // ---- DUP (exact-duplicate groups, rule R8 + engine validity rule)
    let mut groups: Vec<([u8; 32], Vec<DupRec>)> = sc
        .dups
        .into_iter()
        .filter(|(_, g)| !g.rest.is_empty())
        .map(|(d, g)| {
            let mut v = vec![g.first];
            v.extend(g.rest);
            v.sort_by_key(|r| r.id);
            (d, v)
        })
        .collect();
    groups.sort_by_key(|(_, v)| v[0].id);
    for (digest, recs) in groups {
        let recs: Vec<DupRec> = recs
            .into_iter()
            .filter(|r| !claimed.contains(&r.id))
            .collect();
        if recs.len() < 2 {
            continue;
        }
        let mut nodes: Vec<(u64, NodeMeta, String, LockState)> = Vec::new();
        for r in &recs {
            claimed.insert(r.id);
            let Ok(Some(n)) = store.get_node(r.id) else {
                continue;
            };
            let ls = lock_state(store, &nsl, r.id, &n.namespace);
            nodes.push((r.id, meta_of(&n), content_hex(&n), ls));
        }
        if nodes.len() < 2 {
            continue;
        }
        let locked_ids: Vec<u64> = nodes
            .iter()
            .filter(|x| x.3.is_locked())
            .map(|x| x.0)
            .collect();
        let exact = recs.iter().all(|r| r.identity == recs[0].identity);
        let tag = hex(&digest)[..8].to_owned();
        let keeper = nodes[0].0;
        for (id, meta, chash, ls) in &nodes {
            let base = |extra: Vec<(&'static str, J)>| -> J {
                let mut e = vec![
                    ("group", J::s(tag.clone())),
                    ("group_size", J::U(nodes.len() as u64)),
                    ("keeper_id", J::U(keeper)),
                    ("identity_exact", J::Bool(exact)),
                    ("content_blake3", J::s(chash.clone())),
                ];
                e.extend(extra);
                e.push(("provenance", provenance(meta)));
                J::O(e)
            };
            if !locked_ids.is_empty() {
                // report-only: the apply boundary refuses a locked node on either side
                let ev = base(vec![
                    ("reason", J::s("leave_locked_group")),
                    (
                        "locked_ids",
                        J::A(locked_ids.iter().map(|x| J::U(*x)).collect()),
                    ),
                ]);
                lines.push(Line {
                    rank: 2,
                    class: "DUP",
                    node_id: *id,
                    action: "report_only_locked_group",
                    repl_ref: None,
                    bind: None,
                    evidence: ev,
                    scope: meta.scope.clone(),
                    lock_label: ls.label(*id),
                    reversible_by: NO_MUTATION.into(),
                    mutating: false,
                    batch: "P0".into(),
                });
                continue;
            }
            let (action, rref, mutating): (&'static str, Option<String>, bool) = if *id == keeper {
                ("keep_survivor", None, false)
            } else if exact {
                (
                    "supersede_into_keeper",
                    Some(format!("node:{keeper}")),
                    true,
                )
            } else {
                (
                    "report_only_near_exact",
                    Some(format!("node:{keeper}")),
                    false,
                )
            };
            lines.push(Line {
                rank: 2,
                class: "DUP",
                node_id: *id,
                action,
                repl_ref: rref,
                bind: None,
                evidence: base(vec![]),
                scope: meta.scope.clone(),
                lock_label: ls.label(*id),
                reversible_by: if mutating {
                    REVERT_HINT.into()
                } else {
                    NO_MUTATION.into()
                },
                mutating,
                batch: if mutating {
                    format!("D1-{tag}")
                } else {
                    "P0".into()
                },
            });
        }
    }

    // ---- legacy-path conflicts outside navigation families / duplicate groups
    let mut conf = sc.conflicts;
    conf.sort_by_key(|c| c.id);
    for c in conf.into_iter().filter(|c| !claimed.contains(&c.id)) {
        let Ok(Some(n)) = store.get_node(c.id) else {
            continue;
        };
        let ls = lock_state(store, &nsl, c.id, &n.namespace);
        let meta = meta_of(&n);
        let live_only = c.tokens.iter().all(|(p, _)| allowlisted(p));
        let static_excl = exclusion(&n, false);
        let (rank, class, action, why): (u8, &'static str, &'static str, Option<&'static str>) =
            if ls.is_locked() {
                (4, "LEAVE", "leave_excluded", Some("locked"))
            } else if let Some(w) = static_excl {
                (4, "LEAVE", "leave_excluded", Some(w))
            } else if live_only {
                (
                    4,
                    "LEAVE",
                    "leave_live_path_allowlist",
                    Some("live_path_allowlist"),
                )
            } else {
                (3, "HOLD", "hold_conflict_review", None)
            };
        let mut ev = vec![
            (
                "matched_paths",
                J::A(c.tokens.iter().map(|(p, _)| J::s(p.clone())).collect()),
            ),
            (
                "projects_json_ids",
                J::A(c.tokens.iter().map(|(_, id)| J::s(id.clone())).collect()),
            ),
        ];
        if let Some(w) = why {
            ev.push(("reason", J::s(w)));
        }
        ev.push(("provenance", provenance(&meta)));
        lines.push(Line {
            rank,
            class,
            node_id: c.id,
            action,
            repl_ref: None,
            bind: None,
            evidence: J::O(ev),
            scope: meta.scope.clone(),
            lock_label: ls.label(c.id),
            reversible_by: NO_MUTATION.into(),
            mutating: false,
            batch: "P0".into(),
        });
    }

    lines.sort_by_key(|a| (a.rank, a.node_id));
    lines
}

/// Pure over an open store: returns the complete manifest text.
pub fn build_manifest(
    store: &Store,
    nav_bytes: &[u8],
    projects_bytes: &[u8],
    snapshot_id: Option<&str>,
    engine_rev: Option<&str>,
    conflicts: bool,
) -> Result<String, String> {
    let nav: Value =
        serde_json::from_slice(nav_bytes).map_err(|e| format!("navigation.json: {e}"))?;
    let projects: Value =
        serde_json::from_slice(projects_bytes).map_err(|e| format!("PROJECTS.json: {e}"))?;
    let reg = load_registry(&nav, &projects);
    let stamp = store.change_stamp().map_err(|e| e.to_string())?;
    let sc = scan_store(store, &reg, conflicts)?;
    let (scanned, live) = (sc.scanned, sc.live);
    let lines = build_lines(store, &reg, sc);

    let mut first_seq: BTreeMap<String, usize> = BTreeMap::new();
    for (i, l) in lines.iter().enumerate() {
        if let Some((true, slug, _)) = &l.bind {
            first_seq.insert(slug.clone(), i + 1);
        }
    }
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    for l in &lines {
        *counts.entry(l.class).or_insert(0) += 1;
    }
    let count_j = |k: &'static str| (k, J::U(counts.get(k).copied().unwrap_or(0)));
    let sid = snapshot_id
        .map(str::to_owned)
        .unwrap_or_else(|| format!("stamp-{stamp}"));
    let header = J::O(vec![
        ("record", J::s("header")),
        ("manifest", J::s("MC-manifest")),
        ("version", J::U(2)),
        ("mode", J::s("DRY_RUN")),
        ("generator", J::s("augmem inventory (SD)")),
        (
            "note",
            J::s(
                "no memory mutated; read-only snapshot scan; apply is a separate human-gated stage",
            ),
        ),
        (
            "sources",
            J::O(vec![
                (
                    "projects_json_blake3",
                    J::s(blake3::hash(projects_bytes).to_hex().to_string()),
                ),
                ("projects_json_bytes", J::U(projects_bytes.len() as u64)),
                (
                    "navigation_json_blake3",
                    J::s(blake3::hash(nav_bytes).to_hex().to_string()),
                ),
                ("navigation_json_bytes", J::U(nav_bytes.len() as u64)),
            ]),
        ),
        (
            "snapshot",
            J::O(vec![
                ("snapshot_id", J::s(sid)),
                ("change_stamp", J::U(stamp)),
                ("rows_scanned", J::U(scanned)),
                ("live_unsuperseded", J::U(live)),
                ("engine_source", J::s(engine_rev.unwrap_or("unknown"))),
            ]),
        ),
        (
            "classes",
            J::A(
                ["C1", "C2", "DUP", "HOLD", "LEAVE"]
                    .iter()
                    .map(|c| J::s(*c))
                    .collect(),
            ),
        ),
        (
            "counts",
            J::O(vec![
                count_j("C2"),
                count_j("DUP"),
                count_j("HOLD"),
                count_j("LEAVE"),
            ]),
        ),
        (
            "global_gates",
            J::A(GLOBAL_GATES.iter().map(|g| J::s(*g)).collect()),
        ),
        ("skip_header_when_consuming", J::Bool(true)),
    ]);
    let mut out = String::new();
    header.write(&mut out);
    out.push('\n');
    for (i, l) in lines.iter().enumerate() {
        out.push_str(&render(l, i + 1, &first_seq));
        out.push('\n');
    }
    Ok(out)
}

/// Bounded `O_NOFOLLOW | O_NONBLOCK` regular-file byte reader (AUGMEM-W29-03).
pub fn read_regular_bytes_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    refuse_symlink_ancestors(path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{}: exceeds {} byte cap",
            path.display(),
            max_bytes
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{}: exceeds {} byte cap",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

/// Whole pipeline: safety checks, read-only open, scan, write `--out`.
pub fn run_inventory(o: &Options) -> Result<Report, String> {
    const MAX_INVENTORY_INPUT_BYTES: u64 = 64 * 1024 * 1024;
    let file = resolve_store_file(&o.store)?;
    refuse_live(&file, &live_store_list(&o.live_stores))?;
    let store_dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
    match std::fs::symlink_metadata(&o.out) {
        Ok(_) => {
            return Err(format!(
                "refusing to overwrite {}; choose a new output path",
                o.out.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", o.out.display())),
    }
    let out_parent_raw = o
        .out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    refuse_symlink_ancestors(out_parent_raw)?;
    let out_parent_meta = std::fs::symlink_metadata(out_parent_raw)
        .map_err(|e| format!("--out directory {}: {e}", out_parent_raw.display()))?;
    if out_parent_meta.file_type().is_symlink() || !out_parent_meta.file_type().is_dir() {
        return Err(format!(
            "refusing symlink or non-directory --out parent: {}",
            out_parent_raw.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(out_parent_raw)
            .map_err(|e| format!("open --out directory {}: {e}", out_parent_raw.display()))?;
    }
    let out_parent =
        std::fs::canonicalize(out_parent_raw).map_err(|e| format!("--out directory: {e}"))?;
    if out_parent.starts_with(&store_dir) {
        return Err("refusing: --out is inside the store directory".into());
    }
    let nav_bytes = read_regular_bytes_nofollow(&o.nav, MAX_INVENTORY_INPUT_BYTES)?;
    let projects_bytes = read_regular_bytes_nofollow(&o.projects, MAX_INVENTORY_INPUT_BYTES)?;
    let _writer_barrier = hold_shared_lock(&file)?;
    let store = Store::open_native_readonly_file(&file)
        .map_err(|e| format!("read-only open failed: {e}"))?;
    scoped::validate_lock_tables(&store).map_err(|e| e.to_string())?;
    let text = build_manifest(
        &store,
        &nav_bytes,
        &projects_bytes,
        o.snapshot_id.as_deref(),
        o.engine_rev.as_deref(),
        !o.no_conflicts,
    )?;
    let file_name = o
        .out
        .file_name()
        .ok_or_else(|| "--out needs a file name".to_owned())?;
    use std::io::Write;
    let mut out_opts = std::fs::OpenOptions::new();
    out_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        out_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut output = out_opts
        .open(out_parent.join(file_name))
        .map_err(|e| format!("create {}: {e}", o.out.display()))?;
    if !output
        .metadata()
        .map_err(|e| format!("stat {}: {e}", o.out.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "refusing non-regular --out file: {}",
            o.out.display()
        ));
    }
    output
        .write_all(text.as_bytes())
        .and_then(|_| output.sync_all())
        .map_err(|e| format!("write {}: {e}", o.out.display()))?;
    let mut dir_opts = std::fs::OpenOptions::new();
    dir_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        dir_opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    }
    dir_opts
        .open(&out_parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("sync output directory: {e}"))?;
    Ok(Report {
        lines: text.lines().count(),
        manifest_blake3: blake3::hash(text.as_bytes()).to_hex().to_string(),
    })
}
