//! ScriptedTool trait, registry, context (jailed input reads), guards, errors. (scripted-tools tool.rs; the hx jail/schema calls are replaced by
//! tools/jail.rs and st_ops::validate.)
//! A tool is PURE: run(args) -> JSON. No network, no clock, no environment; the only I/O is reading declared input
//! paths through the hx path jail. Randomness is seeded (see rng.rs).
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Every safety rule has a switch. Production code only ever gets `Guards::default()` (all ON);
/// the `testing` feature adds `off()` so a negative control can prove the matching test FAILS when its guard is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Guard {
    /// arguments are validated against the tool schema (unknown / mistyped / missing fields refused)
    Schema,
    /// input paths must resolve inside the read roots (hx jail), deny-listed names refused
    Jail,
    /// the rank column must be a non-negative integer (catches 'col 3 is rank, not label' and header rows)
    StrictRank,
    /// unpaired / duplicate keys are an error unless `strict:false`
    Pairing,
    /// pairing is by (set,item) key, never by row position
    KeyPairing,
    /// `control:"swap_labels"` is honoured (shuffled-label negative control)
    Control,
    /// input size cap
    SizeCap,
    /// numeric parameter ranges (alpha, power, sd, n, B, lengths)
    Range,
}

#[derive(Debug, Clone)]
pub struct Guards {
    off: Vec<Guard>,
}
impl Default for Guards {
    fn default() -> Guards {
        Guards { off: vec![] }
    }
}
impl Guards {
    pub fn on(&self, g: Guard) -> bool {
        !self.off.contains(&g)
    }
    #[cfg(test)]
    pub fn off(list: &[Guard]) -> Guards {
        Guards { off: list.to_vec() }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ToolError {
    /// schema refused the arguments (list of messages)
    Schema(Vec<String>),
    /// the input data does not have the declared shape
    Input(String),
    /// path jail refused
    Jail(String),
    Io(String),
}
impl ToolError {
    pub fn code(&self) -> &'static str {
        match self {
            ToolError::Schema(_) => "schema",
            ToolError::Input(_) => "input",
            ToolError::Jail(_) => "jail",
            ToolError::Io(_) => "io",
        }
    }
    pub fn detail(&self) -> String {
        match self {
            ToolError::Schema(v) => v.join("; "),
            ToolError::Input(s) | ToolError::Jail(s) | ToolError::Io(s) => s.clone(),
        }
    }
    pub fn to_json(&self) -> Value {
        json!({"ok": false, "error": {"code": self.code(), "detail": self.detail()}})
    }
}
impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Execution context: the read roots (jail) and the guards.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub roots: Vec<PathBuf>,
    pub cwd: PathBuf,
    pub guards: Guards,
    pub deny: Vec<String>,
    /// per-input byte cap (guard SizeCap)
    pub max_input: u64,
    /// what `read_text` actually read (path, sha256, bytes): the receipt binds the INPUT FILE, not just the argument naming it
    pub reads: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
}
impl Ctx {
    pub fn new(roots: &[PathBuf]) -> Ctx {
        let cwd = roots.first().cloned().unwrap_or_else(|| PathBuf::from("/"));
        Ctx {
            roots: roots.to_vec(),
            cwd,
            guards: Guards::default(),
            max_input: MAX_INPUT_BYTES,
            reads: Default::default(),
            deny: crate::scripted_tools::tools::jail::DEFAULT_DENY_NAMES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }
    pub fn with_guards(mut self, g: Guards) -> Ctx {
        self.guards = g;
        self
    }
    /// Read one declared input file through the path jail. The ONLY file access a tool has.
    pub fn read_text(&self, path: &str) -> Result<String, ToolError> {
        use crate::scripted_tools::tools::jail;
        let jail_on = self.guards.on(Guard::Jail);
        let (real, root_real) =
            jail::resolve_in(path, &self.roots, &self.cwd, jail_on).map_err(jail_err)?;
        if jail_on {
            jail::check_denied(&real, &root_real, &self.deny).map_err(jail_err)?;
        }
        let (f, size) = jail::open_read(&real, &root_real, jail_on).map_err(jail_err)?;
        if self.guards.on(Guard::SizeCap) && size > self.max_input {
            return Err(ToolError::Input(format!(
                "input larger than {} bytes",
                self.max_input
            )));
        }
        let cap = if self.guards.on(Guard::SizeCap) {
            self.max_input
        } else {
            u64::MAX
        };
        let text = jail::read_capped(f, cap).map_err(jail_err)?;
        if let Ok(mut r) = self.reads.lock() {
            r.push(json!({"path": crate::scripted_tools::st_ops::clip(path, 120), "sha256": crate::scripted_tools::st_ops::sha_hex(text.as_bytes()), "bytes": text.len()}));
        }
        Ok(text)
    }
    /// An input given EITHER as `<key>_path` (jailed file) OR `<key>_text` (inline). Exactly one is required.
    pub fn text_input(&self, args: &Value, key: &str) -> Result<String, ToolError> {
        let p = args.get(format!("{}_path", key));
        let t = args.get(format!("{}_text", key));
        match (p, t) {
            (Some(p), None) => self.read_text(
                p.as_str()
                    .ok_or_else(|| ToolError::Input(format!("{}_path must be a string", key)))?,
            ),
            (None, Some(t)) => Ok(t
                .as_str()
                .ok_or_else(|| ToolError::Input(format!("{}_text must be a string", key)))?
                .to_string()),
            (Some(_), Some(_)) => Err(ToolError::Input(format!(
                "give {0}_path or {0}_text, not both",
                key
            ))),
            (None, None) => Err(ToolError::Input(format!(
                "missing input: {0}_path or {0}_text",
                key
            ))),
        }
    }
}
fn jail_err(e: crate::scripted_tools::tools::jail::JailErr) -> ToolError {
    use crate::scripted_tools::tools::jail::JailErr;
    match e {
        JailErr::Policy(c, d) => ToolError::Jail(format!("{}: {}", c, d)),
        JailErr::NotFound => ToolError::Io("no such file".into()),
        JailErr::Runtime(d) => ToolError::Io(d),
    }
}

#[derive(Debug, Clone)]
pub struct OracleInfo {
    /// what this tool is checked against
    pub kind: &'static str, // "engine-binary" | "python-reference"
    pub reference: &'static str,
}

pub trait ScriptedTool: Send + Sync {
    fn name(&self) -> &'static str;
    fn about(&self) -> &'static str;
    /// JSON-schema-subset (st_ops::validate, the hx subset) for the arguments object.
    fn schema(&self) -> Value;
    fn oracle(&self) -> OracleInfo;
    /// Core computation on schema-valid args. Pure + deterministic.
    fn compute(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError>;
    /// Validate (guard Schema) then compute.
    fn run(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        if ctx.guards.on(Guard::Schema) {
            if let Err(e) = crate::scripted_tools::st_ops::validate(&self.schema(), args) {
                return Err(ToolError::Schema(vec![e]));
            }
        }
        self.compute(args, ctx)
    }
}

pub struct Registry {
    tools: BTreeMap<&'static str, Box<dyn ScriptedTool>>,
}
impl Registry {
    pub fn standard() -> Registry {
        let mut r = Registry {
            tools: BTreeMap::new(),
        };
        for v in crate::scripted_tools::tools::all_tools() {
            r.tools.insert(v.name(), v);
        }
        r
    }
    pub fn get(&self, name: &str) -> Option<&dyn ScriptedTool> {
        let name = if name == "kev_verdict" {
            "calibrated_verdict"
        } else if name == "wave_hardener" {
            "wave_guard"
        } else {
            name
        };
        self.tools.get(name).map(|b| b.as_ref())
    }
    pub fn names(&self) -> Vec<&'static str> {
        self.tools.keys().copied().collect()
    }
    pub fn run(&self, name: &str, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        match self.get(name) {
            Some(v) => v.run(args, ctx),
            None => Err(ToolError::Input(format!("unknown tool {}", name))),
        }
    }
    /// Machine-readable description of every tool (name, about, schema, oracle).
    pub fn describe(&self) -> Value {
        let mut m = Map::new();
        for (n, v) in &self.tools {
            let o = v.oracle();
            m.insert(n.to_string(), json!({"about": v.about(), "schema": v.schema(), "oracle": {"kind": o.kind, "reference": o.reference}}));
        }
        Value::Object(m)
    }
}

// ---- shared small helpers -------------------------------------------------------------------------------------

pub fn arg_f64(args: &Value, k: &str, default: f64) -> f64 {
    args.get(k).and_then(Value::as_f64).unwrap_or(default)
}
pub fn arg_u64(args: &Value, k: &str, default: u64) -> u64 {
    args.get(k).and_then(Value::as_u64).unwrap_or(default)
}
pub fn arg_bool(args: &Value, k: &str, default: bool) -> bool {
    args.get(k).and_then(Value::as_bool).unwrap_or(default)
}
pub fn arg_str<'a>(args: &'a Value, k: &str) -> Option<&'a str> {
    args.get(k).and_then(Value::as_str)
}
