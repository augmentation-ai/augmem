//! KaLM-Reranker-V1-Nano (T5Gemma2 encoder-decoder cross-encoder), native candle, CPU.
//!
//! Score = logit("yes") - logit("no") at the last decoder position, where
//!   encoder input  = the document (service path: `<bos>` + doc tokens, doc cut to 1500 chars, 384 tokens)
//!   decoder input  = `build_decoder_text(query)` (system instruction + instruct + query, chat-template turn).
//! Mirrors HF `modeling_t5gemma2.py` (transformers 5.18) exactly:
//!   * embeddings scaled by sqrt(hidden); eoi token (256000) replaced by `eoi_embedding`;
//!   * RMSNorm x*rsqrt(mean(x^2)+eps)*(1+w); q_norm/k_norm per head; GQA 4 q heads / 1 kv head; scale 256^-0.5;
//!   * RoPE: sliding layers theta 1e4, full layers theta 1e6 with linear factor 8 (inv_freq / 8);
//!   * encoder: bidirectional; sliding layers keep kv in [q-255, q+256] (window 512, non-causal split);
//!   * decoder: merged attention = [causal self (sliding: q-kv < 512) | full cross to encoder]; cross keys get
//!     k_norm but NO rope; same q/k/v/o weights;
//!   * sandwich norms (pre/post attn, pre/post ffn), gelu-tanh gated MLP; tied lm head.
//! Speed: the encoder's linear layers run on all documents packed into one matrix (no padding), attention per
//! document; only the yes/no direction of the lm head is computed (one dot product, not a 262k-vocab matmul).
use anyhow::{anyhow, bail, Context, Result};
use candle_core::quantized::{GgmlDType, QMatMul, QTensor};
use candle_core::{DType, Device, Module, Tensor, D};
use candle_nn::VarBuilder;
use std::path::{Path, PathBuf};
use tokenizers::Tokenizer;

pub const DEFAULT_INSTRUCTION: &str = "Given a query, retrieve documents that answer the query.";
pub const DEFAULT_SYSTEM_INSTRUCTION: &str = "Judge whether the Document meets the requirements based on the Query and the Instruct provided. Note that the answer can only be \"yes\" or \"no\".";

/// Weight precision for the linear layers (embeddings stay bf16 on disk values; norms f32).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    F32,
    F16,
    Q8,
}
impl Precision {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "f32" | "fp32" => Self::F32,
            "f16" | "fp16" => Self::F16,
            "q8" | "int8" | "q8_0" => Self::Q8,
            _ => bail!("unknown precision {s:?} (f32|f16|q8)"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct KalmConfig {
    pub hidden: usize,
    pub inter: usize,
    pub n_layers: usize,
    pub n_heads: usize,
    pub n_kv: usize,
    pub head_dim: usize,
    pub eps: f64,
    pub sliding_window: usize,
    pub layer_full: Vec<bool>,
    pub theta_sliding: f64,
    pub theta_full: f64,
    pub full_linear_factor: f64,
    pub query_pre_attn_scalar: f64,
    pub eoi: u32,
}

impl KalmConfig {
    pub fn from_hf(p: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(p).with_context(|| format!("config missing: {p:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&s).with_context(|| format!("bad config {p:?}"))?;
        let d = &v["decoder"];
        let e = &v["encoder"]["text_config"];
        let get = |x: &serde_json::Value, k: &str| -> Result<u64> {
            x[k].as_u64()
                .ok_or_else(|| anyhow!("config key {k} missing"))
        };
        // the port assumes encoder text tower == decoder shape (true for this checkpoint); refuse otherwise
        for k in [
            "hidden_size",
            "intermediate_size",
            "num_hidden_layers",
            "num_attention_heads",
            "num_key_value_heads",
            "head_dim",
            "sliding_window",
        ] {
            if get(d, k)? != get(e, k)? {
                bail!("encoder/decoder {k} differ: unsupported");
            }
        }
        let lt: Vec<bool> = d["layer_types"]
            .as_array()
            .ok_or_else(|| anyhow!("layer_types missing"))?
            .iter()
            .map(|x| x.as_str() == Some("full_attention"))
            .collect();
        let rp = &d["rope_parameters"];
        let full = &rp["full_attention"];
        let factor = if full["rope_type"].as_str() == Some("linear") {
            full["factor"].as_f64().unwrap_or(1.0)
        } else {
            1.0
        };
        if d["final_logit_softcapping"].as_f64().is_some()
            || d["attn_logit_softcapping"].as_f64().is_some()
        {
            bail!("softcapping not supported by this port");
        }
        Ok(Self {
            hidden: get(d, "hidden_size")? as usize,
            inter: get(d, "intermediate_size")? as usize,
            n_layers: get(d, "num_hidden_layers")? as usize,
            n_heads: get(d, "num_attention_heads")? as usize,
            n_kv: get(d, "num_key_value_heads")? as usize,
            head_dim: get(d, "head_dim")? as usize,
            eps: d["rms_norm_eps"].as_f64().unwrap_or(1e-6),
            sliding_window: get(d, "sliding_window")? as usize,
            layer_full: lt,
            theta_sliding: rp["sliding_attention"]["rope_theta"]
                .as_f64()
                .unwrap_or(10000.0),
            theta_full: full["rope_theta"].as_f64().unwrap_or(1e6),
            full_linear_factor: factor,
            query_pre_attn_scalar: d["query_pre_attn_scalar"].as_f64().unwrap_or(256.0),
            eoi: v["eoi_token_index"].as_u64().unwrap_or(256000) as u32,
        })
    }
}

enum Lin {
    Mm(QMatMul),
    Q8(crate::fastops::Q8Lin),
}
impl Lin {
    fn load(vb: &VarBuilder, name: &str, prec: Precision) -> Result<Self> {
        let w = vb.get_unchecked(&format!("{name}.weight"))?; // (out, in) f32
        Ok(match prec {
            Precision::F32 => Self::Mm(QMatMul::Tensor(w)),
            Precision::F16 => Self::Mm(QMatMul::TensorF16(w.to_dtype(DType::F16)?)),
            // KALM_Q8_CANDLE=1 keeps candle's single-threaded QMatMul (the baseline row)
            Precision::Q8
                if std::env::var("KALM_Q8_CANDLE")
                    .map(|s| s == "1")
                    .unwrap_or(false) =>
            {
                Self::Mm(QMatMul::from_qtensor(QTensor::quantize(
                    &w,
                    GgmlDType::Q8_0,
                )?)?)
            }
            Precision::Q8 => Self::Q8(crate::fastops::Q8Lin::new(&w)?),
        })
    }
    /// x: (T, in) contiguous -> (T, out)
    fn fwd(&self, x: &Tensor) -> Result<Tensor> {
        match self {
            Self::Mm(q) => Ok(q.forward(x)?),
            Self::Q8(q) => q.fwd(x),
        }
    }
}

/// KALM_PROFILE=1: per-stage wall-time accumulators (encoder / decoder), printed by `profile_report()`. Off by default;
/// the off path is one relaxed atomic load. Pure measurement, never changes arithmetic.
pub static PROF: [std::sync::atomic::AtomicU64; 12] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 12];
pub const PROF_NAMES: [&str; 12] = [
    "enc.norm_qkv",
    "enc.attn",
    "enc.o_proj",
    "enc.mlp",
    "enc.other",
    "dec.norm_qkv+crosskv",
    "dec.attn",
    "dec.o_proj",
    "dec.mlp",
    "dec.other",
    "embed",
    "final",
];
fn prof_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("KALM_PROFILE")
            .map(|s| s == "1")
            .unwrap_or(false)
    })
}
macro_rules! prof {
    ($slot:expr, $e:expr) => {{
        if prof_on() {
            let t0 = std::time::Instant::now();
            let r = $e;
            PROF[$slot].fetch_add(
                t0.elapsed().as_nanos() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
            r
        } else {
            $e
        }
    }};
}
pub fn profile_report() -> Vec<(&'static str, f64)> {
    (0..12)
        .map(|i| {
            (
                PROF_NAMES[i],
                PROF[i].swap(0, std::sync::atomic::Ordering::Relaxed) as f64 / 1e6,
            )
        })
        .collect()
}

/// Distinct id sequences in first-seen order, and for every input row the index of its distinct sequence.
fn dedupe_ids(docs: &[Vec<u32>]) -> (Vec<Vec<u32>>, Vec<usize>) {
    let mut first: std::collections::HashMap<&[u32], usize> =
        std::collections::HashMap::with_capacity(docs.len());
    let mut uniq: Vec<Vec<u32>> = Vec::with_capacity(docs.len());
    let mut map: Vec<usize> = Vec::with_capacity(docs.len());
    for d in docs {
        let j = *first.entry(d.as_slice()).or_insert_with(|| {
            uniq.push(d.clone());
            uniq.len() - 1
        });
        map.push(j);
    }
    (uniq, map)
}

/// KALM_DEDUP=0 disables within-pool duplicate collapsing (A/B and rollback).
fn dedup_on() -> bool {
    std::env::var("KALM_DEDUP")
        .map(|s| s != "0")
        .unwrap_or(true)
}

/// Compile-time fingerprint of this crate's encoder-relevant source, dependency pins and toolchain (build.rs).
pub const ENCODER_FINGERPRINT: &str = env!("KALM_ENCODER_FINGERPRINT");
/// Sources + pins only (no toolchain); exposed so tests can recompute it from disk.
pub const SOURCE_FINGERPRINT: &str = env!("KALM_SRC_FINGERPRINT");
/// "name version checksum;..." of the candle/gemm/rayon pins this crate was built against.
pub const BUILD_LOCK_PINS: &str = env!("KALM_LOCK_PINS");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimeOutcome {
    Encoded,
    AlreadyCached,
    Skipped,
    NoDiskCache,
}

/// Runtime CPU features that select gemm micro-kernels (same bits are only promised per kernel family).
pub fn cpu_features() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        format!(
            "avx2={} fma={} avx512f={} f16c={}",
            is_x86_feature_detected!("avx2"),
            is_x86_feature_detected!("fma"),
            is_x86_feature_detected!("avx512f"),
            is_x86_feature_detected!("f16c")
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        std::env::consts::ARCH.to_string()
    }
}

/// Pure recipe function (no executable, no clock, no path of the engine): testable without a model.
pub fn encoder_recipe_for(
    model_dir: &Path,
    precision: Precision,
    fused: bool,
    threads: &str,
    fingerprint: &str,
    cpu: &str,
) -> Result<[u8; 32]> {
    use std::io::Read;
    let mut h = blake3::Hasher::new();
    h.update(format!("kalm-encoder-ssd-v2:{precision:?}:fused={fused}:threads={threads}:cpu={cpu}:build={fingerprint}").as_bytes());
    for name in ["model.safetensors", "config.json", "tokenizer.json"] {
        let mut f = std::fs::File::open(model_dir.join(name))?;
        let mut buf = vec![0u8; 1024 * 1024];
        h.update(name.as_bytes());
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
    }
    Ok(*h.finalize().as_bytes())
}

/// KALM_FUSED=0 restores the baseline single-threaded path (fused gelu*mul off, per-doc attention serial).
fn fused() -> bool {
    std::env::var("KALM_FUSED")
        .map(|s| s != "0")
        .unwrap_or(true)
}

/// RMSNorm with the Gemma (1 + w) convention; alpha precomputed.
struct Norm {
    alpha: Tensor,
    eps: f32,
}
impl Norm {
    fn load(vb: &VarBuilder, name: &str, eps: f64) -> Result<Self> {
        let w = vb.get_unchecked(&format!("{name}.weight"))?;
        Ok(Self {
            alpha: (w + 1.0)?,
            eps: eps as f32,
        })
    }
    fn fwd(&self, x: &Tensor) -> Result<Tensor> {
        Ok(candle_nn::ops::rms_norm(
            &x.contiguous()?,
            &self.alpha,
            self.eps,
        )?)
    }
}

struct Layer {
    q: Lin,
    k: Lin,
    v: Lin,
    o: Lin,
    q_norm: Norm,
    k_norm: Norm,
    gate: Lin,
    up: Lin,
    down: Lin,
    pre_attn: Norm,
    post_attn: Norm,
    pre_ff: Norm,
    post_ff: Norm,
    full: bool,
}
impl Layer {
    fn load(
        vb: &VarBuilder,
        p: &str,
        cfg: &KalmConfig,
        full: bool,
        prec: Precision,
    ) -> Result<Self> {
        Ok(Self {
            q: Lin::load(vb, &format!("{p}.self_attn.q_proj"), prec)?,
            k: Lin::load(vb, &format!("{p}.self_attn.k_proj"), prec)?,
            v: Lin::load(vb, &format!("{p}.self_attn.v_proj"), prec)?,
            o: Lin::load(vb, &format!("{p}.self_attn.o_proj"), prec)?,
            q_norm: Norm::load(vb, &format!("{p}.self_attn.q_norm"), cfg.eps)?,
            k_norm: Norm::load(vb, &format!("{p}.self_attn.k_norm"), cfg.eps)?,
            gate: Lin::load(vb, &format!("{p}.mlp.gate_proj"), prec)?,
            up: Lin::load(vb, &format!("{p}.mlp.up_proj"), prec)?,
            down: Lin::load(vb, &format!("{p}.mlp.down_proj"), prec)?,
            pre_attn: Norm::load(vb, &format!("{p}.pre_self_attn_layernorm"), cfg.eps)?,
            post_attn: Norm::load(vb, &format!("{p}.post_self_attn_layernorm"), cfg.eps)?,
            pre_ff: Norm::load(vb, &format!("{p}.pre_feedforward_layernorm"), cfg.eps)?,
            post_ff: Norm::load(vb, &format!("{p}.post_feedforward_layernorm"), cfg.eps)?,
            full,
        })
    }
    fn mlp(&self, x: &Tensor) -> Result<Tensor> {
        let h = self.pre_ff.fwd(x)?;
        let g = self.gate.fwd(&h)?;
        let u = self.up.fwd(&h)?;
        // gelu_pytorch_tanh(g) * u; the fused op is rayon-parallel (candle's gelu is single-threaded)
        let gu = if fused() {
            crate::fastops::gelu_mul(&g, &u)?
        } else {
            (g.gelu()? * u)?
        };
        let y = self.down.fwd(&gu)?;
        self.post_ff.fwd(&y)
    }
}

struct Rope {
    cos_s: Tensor,
    sin_s: Tensor,
    cos_f: Tensor,
    sin_f: Tensor,
}
impl Rope {
    fn new(cfg: &KalmConfig, max_pos: usize) -> Result<Self> {
        let mk = |theta: f64, factor: f64| -> Result<(Tensor, Tensor)> {
            let half = cfg.head_dim / 2;
            // torch: inv_freq = 1/(base ** (arange(0,d,2,float)/d)) in f32, linear: inv_freq / factor
            let inv: Vec<f32> = (0..half)
                .map(|i| {
                    let e = (2 * i) as f32 / cfg.head_dim as f32;
                    (1.0f32 / (theta as f32).powf(e)) / factor as f32
                })
                .collect();
            let mut c = Vec::with_capacity(max_pos * half);
            let mut s = Vec::with_capacity(max_pos * half);
            for p in 0..max_pos {
                for f in &inv {
                    let a = p as f32 * f;
                    c.push(a.cos());
                    s.push(a.sin());
                }
            }
            Ok((
                Tensor::from_vec(c, (max_pos, half), &Device::Cpu)?,
                Tensor::from_vec(s, (max_pos, half), &Device::Cpu)?,
            ))
        };
        let (cos_s, sin_s) = mk(cfg.theta_sliding, 1.0)?;
        let (cos_f, sin_f) = mk(cfg.theta_full, cfg.full_linear_factor)?;
        Ok(Self {
            cos_s,
            sin_s,
            cos_f,
            sin_f,
        })
    }
    /// x: (1, h, L, d) contiguous
    fn apply(&self, x: &Tensor, full: bool) -> Result<Tensor> {
        let l = x.dim(2)?;
        let (c, s) = if full {
            (&self.cos_f, &self.sin_f)
        } else {
            (&self.cos_s, &self.sin_s)
        };
        if l > c.dim(0)? {
            bail!("sequence {l} longer than rope table {}", c.dim(0)?);
        }
        Ok(candle_nn::rotary_emb::rope(
            x,
            &c.narrow(0, 0, l)?,
            &s.narrow(0, 0, l)?,
        )?)
    }
}

pub struct Kalm {
    cfg: KalmConfig,
    /// Optional encoder-output cache: the encoder sees only the document, so its output is query-independent.
    cache: Option<std::sync::Mutex<EncCache>>,
    disk_cache: Option<crate::disk_cache::DiskCache>,
    model_dir: PathBuf,
    embed: Tensor, // (vocab, hidden) bf16
    eoi_emb: Tensor,
    embed_scale: f64,
    enc: Vec<Layer>,
    dec: Vec<Layer>,
    enc_norm: Norm,
    dec_norm: Norm,
    yes_minus_no: Tensor, // (hidden,) f32 = E[yes] - E[no]
    rope: Rope,
    tok: Tokenizer,
    pub yes_id: u32,
    pub no_id: u32,
    pub doc_chars: usize,
    pub doc_max_tokens: usize,
    pub query_max_tokens: usize,
    pub precision: Precision,
    /// KALM2N seat mode: dedicated rayon pool (set_threads) and a lock so one pool forward runs at a time.
    pool: Option<rayon::ThreadPool>,
    fwd_lock: std::sync::Mutex<()>,
}

/// Packed encoder output for a set of documents.
struct EncOut {
    h: Tensor, // (T, hidden)
    segs: Vec<(usize, usize)>,
}

/// FIFO cache of per-document encoder outputs, keyed by the exact token ids (no false hits: ids compared on hit).
pub struct EncCache {
    cap: usize,
    map: std::collections::HashMap<u64, (Vec<u32>, Tensor)>,
    order: std::collections::VecDeque<u64>,
    pub hits: u64,
    pub misses: u64,
    /// KALM2N: keys pinned by `Kalm::warm` (a fixed doc side, e.g. Resident's self corpus); never evicted, not in `order`.
    pinned: std::collections::HashSet<u64>,
}
impl EncCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            map: Default::default(),
            order: Default::default(),
            hits: 0,
            misses: 0,
            pinned: Default::default(),
        }
    }
    fn put_pinned(&mut self, ids: &[u32], t: Tensor) {
        let k = Self::key(ids);
        if self.map.insert(k, (ids.to_vec(), t)).is_none() || !self.pinned.contains(&k) {
            self.order.retain(|x| *x != k);
        }
        self.pinned.insert(k);
    }
    pub fn pinned_len(&self) -> usize {
        self.pinned.len()
    }
    fn key(ids: &[u32]) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        ids.hash(&mut h);
        h.finish()
    }
    fn get(&mut self, ids: &[u32]) -> Option<Tensor> {
        match self.map.get(&Self::key(ids)) {
            Some((k, t)) if k == ids => {
                self.hits += 1;
                Some(t.clone())
            }
            _ => {
                self.misses += 1;
                None
            }
        }
    }
    fn put(&mut self, ids: &[u32], t: Tensor) {
        if self.cap == 0 {
            return;
        }
        let k = Self::key(ids);
        if self.pinned.contains(&k) {
            return;
        }
        if self.map.insert(k, (ids.to_vec(), t)).is_none() {
            self.order.push_back(k);
        }
        while self.map.len() - self.pinned.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
    }
}

fn sdpa(
    q: &Tensor,
    k: &Tensor,
    v: &Tensor,
    mask: Option<&Tensor>,
    scale: f64,
    n_heads: usize,
) -> Result<Tensor> {
    // q: (1, H, Lq, d); k, v: (1, 1, Lk, d) (single kv head) -> out (Lq, H*d)
    let (_, h, lq, d) = q.dims4()?;
    let lk = k.dim(2)?;
    let q2 = q.reshape((h * lq, d))?; // heads stacked along rows
    let k2 = k.reshape((lk, d))?;
    let v2 = v.reshape((lk, d))?;
    let mut s = (q2.matmul(&k2.t()?)? * scale)?; // (H*Lq, Lk)
    if let Some(m) = mask {
        s = s
            .reshape((h, lq, lk))?
            .broadcast_add(m)?
            .reshape((h * lq, lk))?;
    }
    let p = candle_nn::ops::softmax_last_dim(&s)?;
    let o = p.matmul(&v2)?; // (H*Lq, d)
    let _ = n_heads;
    Ok(o.reshape((h, lq, d))?
        .transpose(0, 1)?
        .reshape((lq, h * d))?)
}

const NEG: f32 = f32::NEG_INFINITY;

fn enc_mask(l: usize, window: usize) -> Result<Option<Tensor>> {
    // non-causal sliding: left = (w+1)/2, right = w/2 + 1; keep (0<=dist<left) | (dist<0 & -dist<right)
    let left = ((window + 1) / 2) as i64;
    let right = (window / 2 + 1) as i64;
    if (l as i64) <= left.min(right) {
        return Ok(None);
    }
    let mut m = vec![0f32; l * l];
    for qi in 0..l as i64 {
        for ki in 0..l as i64 {
            let dist = qi - ki;
            let keep = (dist >= 0 && dist < left) || (dist < 0 && -dist < right);
            if !keep {
                m[(qi * l as i64 + ki) as usize] = NEG;
            }
        }
    }
    Ok(Some(Tensor::from_vec(m, (l, l), &Device::Cpu)?))
}

fn dec_mask(d: usize, lk_cross: usize, window: Option<usize>) -> Result<Tensor> {
    // [causal (optionally sliding: q-kv < window) | zeros for cross]
    let w = d + lk_cross;
    let mut m = vec![0f32; d * w];
    for qi in 0..d {
        for ki in 0..d {
            let keep = ki <= qi && window.map_or(true, |win| qi - ki < win);
            if !keep {
                m[qi * w + ki] = NEG;
            }
        }
    }
    Ok(Tensor::from_vec(m, (d, w), &Device::Cpu)?)
}

/// Cooperative deadline: do not interrupt tensor kernels or release admission
/// while work is executing. Cancel only at safe boundaries; partial scores never escape.
fn check_deadline(deadline: Option<std::time::Instant>) -> Result<()> {
    if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
        bail!("cancelled: request deadline during KaLM scoring");
    }
    Ok(())
}

impl Kalm {
    pub fn default_dir() -> PathBuf {
        models::util::models_root().join("kalm-reranker-v1-nano")
    }

    pub fn load(dir: &Path, precision: Precision) -> Result<Self> {
        let wpath = dir.join("model.safetensors");
        models::util::check_weights(&wpath)?;
        let cfg = KalmConfig::from_hf(&dir.join("config.json"))?;
        let mut tok = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| anyhow!("tokenizer: {e}"))?;
        tok.with_truncation(None).map_err(|e| anyhow!("{e}"))?;
        tok.with_padding(None);
        let dev = Device::Cpu;
        let vb = unsafe { VarBuilder::from_mmaped_safetensors(&[&wpath], DType::F32, &dev)? };
        let vb16 = unsafe { VarBuilder::from_mmaped_safetensors(&[&wpath], DType::BF16, &dev)? };
        let embed = vb16.get_unchecked("model.encoder.embed_tokens.weight")?;
        let eoi_emb = vb.get_unchecked("model.encoder.embed_tokens.eoi_embedding")?;
        let (vocab, hid) = embed.dims2()?;
        if hid != cfg.hidden {
            bail!("embed hidden {hid} != config {}", cfg.hidden);
        }
        let mut enc = Vec::with_capacity(cfg.n_layers);
        let mut dec = Vec::with_capacity(cfg.n_layers);
        for i in 0..cfg.n_layers {
            let full = cfg.layer_full[i];
            enc.push(Layer::load(
                &vb,
                &format!("model.encoder.layers.{i}"),
                &cfg,
                full,
                precision,
            )?);
            dec.push(Layer::load(
                &vb,
                &format!("model.decoder.layers.{i}"),
                &cfg,
                full,
                precision,
            )?);
        }
        let enc_norm = Norm::load(&vb, "model.encoder.norm", cfg.eps)?;
        let dec_norm = Norm::load(&vb, "model.decoder.norm", cfg.eps)?;
        let id1 = |s: &str| -> Result<u32> {
            let e = tok.encode(s, false).map_err(|e| anyhow!("{e}"))?;
            match e.get_ids() {
                [x] => Ok(*x),
                ids => bail!("answer {s:?} must be one token, got {ids:?}"),
            }
        };
        let yes_id = id1("yes")?;
        let no_id = id1("no")?;
        if yes_id as usize >= vocab || no_id as usize >= vocab {
            bail!("yes/no id out of vocab");
        }
        // tied lm head: logits = h @ E^T => margin = h . (E[yes] - E[no])
        let ey = embed.get(yes_id as usize)?.to_dtype(DType::F32)?;
        let en = embed.get(no_id as usize)?.to_dtype(DType::F32)?;
        let yes_minus_no = (ey - en)?;
        let rope = Rope::new(&cfg, 2048)?;
        let embed_scale = (cfg.hidden as f64).sqrt();
        Ok(Self {
            cfg,
            cache: None,
            disk_cache: None,
            model_dir: dir.to_path_buf(),
            embed,
            eoi_emb,
            embed_scale,
            enc,
            dec,
            enc_norm,
            dec_norm,
            yes_minus_no,
            rope,
            tok,
            yes_id,
            no_id,
            doc_chars: 1500,
            doc_max_tokens: std::env::var("KALM_DOC_TOKENS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(384),
            query_max_tokens: 512,
            precision,
            pool: None,
            fwd_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn load_default(precision: Precision) -> Result<Self> {
        Self::load(&Self::default_dir(), precision)
    }

    // ------------------------------------------------------------------ tokenization (HF parity)
    /// Document ids as the live service builds them: first `doc_chars` code points, `<bos>` + tokens, 384 max.
    pub fn doc_ids(&self, doc: &str) -> Result<Vec<u32>> {
        let cut: String = doc.chars().take(self.doc_chars).collect();
        let e = self
            .tok
            .encode(cut.as_str(), true)
            .map_err(|e| anyhow!("{e}"))?;
        let mut ids = e.get_ids().to_vec();
        ids.truncate(self.doc_max_tokens);
        Ok(ids)
    }

    /// `build_decoder_text` from kalm_reranker_utils.py.
    pub fn decoder_text(&self, query: &str) -> Result<String> {
        let e = self.tok.encode(query, false).map_err(|e| anyhow!("{e}"))?;
        let mut ids = e.get_ids().to_vec();
        ids.truncate(self.query_max_tokens);
        let q = self.tok.decode(&ids, false).map_err(|e| anyhow!("{e}"))?;
        Ok(format!(
            "<bos><start_of_turn>user\n{DEFAULT_SYSTEM_INSTRUCTION}\n\n<Instruct>: {DEFAULT_INSTRUCTION}\n<Query>: {q}<end_of_turn>\n<start_of_turn>model\n\n\n\n"
        ))
    }

    pub fn query_ids(&self, query: &str) -> Result<Vec<u32>> {
        let t = self.decoder_text(query)?;
        let e = self
            .tok
            .encode(t.as_str(), false)
            .map_err(|e| anyhow!("{e}"))?;
        Ok(e.get_ids().to_vec())
    }

    // ------------------------------------------------------------------ forward
    fn embed(&self, ids: &[u32]) -> Result<Tensor> {
        let t = Tensor::from_slice(ids, ids.len(), &Device::Cpu)?;
        let mut x = (self.embed.index_select(&t, 0)?.to_dtype(DType::F32)? * self.embed_scale)?;
        if ids.contains(&self.cfg.eoi) {
            let rows: Vec<Tensor> = ids
                .iter()
                .enumerate()
                .map(|(i, &id)| {
                    if id == self.cfg.eoi {
                        self.eoi_emb.unsqueeze(0)
                    } else {
                        x.narrow(0, i, 1)
                    }
                })
                .collect::<candle_core::Result<_>>()?;
            x = Tensor::cat(&rows, 0)?;
        }
        Ok(x)
    }

    fn heads(&self, x: &Tensor, n: usize) -> Result<Tensor> {
        // (L, n*d) -> (1, n, L, d) contiguous
        let l = x.dim(0)?;
        Ok(x.reshape((1, l, n, self.cfg.head_dim))?
            .transpose(1, 2)?
            .contiguous()?)
    }

    fn encode_docs(&self, docs: &[Vec<u32>]) -> Result<EncOut> {
        self.encode_docs_deadline(docs, None)
    }

    fn encode_docs_deadline(
        &self,
        docs: &[Vec<u32>],
        deadline: Option<std::time::Instant>,
    ) -> Result<EncOut> {
        check_deadline(deadline)?;
        let cfg = &self.cfg;
        let mut segs = Vec::with_capacity(docs.len());
        let mut all = Vec::new();
        for d in docs {
            if d.is_empty() {
                bail!("empty document ids");
            }
            segs.push((all.len(), d.len()));
            all.extend_from_slice(d);
        }
        let masks: Vec<Option<Tensor>> = segs
            .iter()
            .map(|&(_, l)| enc_mask(l, cfg.sliding_window))
            .collect::<Result<_>>()?;
        let scale = cfg.query_pre_attn_scalar.powf(-0.5);
        let mut h = self.embed(&all)?;
        for layer in &self.enc {
            check_deadline(deadline)?;
            let (q, k, v) = prof!(0, {
                let x = layer.pre_attn.fwd(&h)?;
                (layer.q.fwd(&x)?, layer.k.fwd(&x)?, layer.v.fwd(&x)?)
            });
            let one = |si: usize| -> Result<Tensor> {
                check_deadline(deadline)?;
                let (s, l) = segs[si];
                let qh = layer
                    .q_norm
                    .fwd(&self.heads(&q.narrow(0, s, l)?, cfg.n_heads)?)?;
                let kh = layer
                    .k_norm
                    .fwd(&self.heads(&k.narrow(0, s, l)?, cfg.n_kv)?)?;
                let vh = self.heads(&v.narrow(0, s, l)?, cfg.n_kv)?;
                let qh = self.rope.apply(&qh, layer.full)?;
                let kh = self.rope.apply(&kh, layer.full)?;
                let m = if layer.full { None } else { masks[si].as_ref() };
                sdpa(&qh, &kh, &vh, m, scale, cfg.n_heads)
            };
            let a = prof!(1, {
                let mut outs: Vec<Tensor> = if fused() {
                    use rayon::prelude::*;
                    (0..segs.len())
                        .into_par_iter()
                        .map(one)
                        .collect::<Result<_>>()?
                } else {
                    (0..segs.len()).map(one).collect::<Result<_>>()?
                };
                if outs.len() == 1 {
                    outs.pop().unwrap()
                } else {
                    Tensor::cat(&outs, 0)?
                }
            });
            let a = prof!(2, layer.post_attn.fwd(&layer.o.fwd(&a)?)?);
            h = prof!(4, (h + a)?);
            let mo = prof!(3, layer.mlp(&h)?);
            h = prof!(4, (&h + mo)?);
        }
        check_deadline(deadline)?;
        Ok(EncOut {
            h: self.enc_norm.fwd(&h)?,
            segs,
        })
    }

    /// Decoder over the same query ids for every document; returns yes-no margins.
    fn decode_margins(
        &self,
        qids: &[u32],
        enc: &EncOut,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<f32>> {
        check_deadline(deadline)?;
        let cfg = &self.cfg;
        let n = enc.segs.len();
        let d = qids.len();
        if d == 0 {
            bail!("empty decoder ids");
        }
        let scale = cfg.query_pre_attn_scalar.powf(-0.5);
        let mut rep = Vec::with_capacity(n * d);
        for _ in 0..n {
            rep.extend_from_slice(qids);
        }
        let mut h = self.embed(&rep)?; // (n*d, hidden)
                                       // masks per distinct encoder length (full vs sliding self part)
        let mut mask_full = Vec::with_capacity(n);
        let mut mask_slide = Vec::with_capacity(n);
        for &(_, l) in &enc.segs {
            mask_full.push(dec_mask(d, l, None)?);
            mask_slide.push(dec_mask(d, l, Some(cfg.sliding_window))?);
        }
        let n_layers = self.dec.len();
        for (li, layer) in self.dec.iter().enumerate() {
            check_deadline(deadline)?;
            let (q, k, v, ck, cv) = prof!(5, {
                let x = layer.pre_attn.fwd(&h)?;
                let (q, k, v) = (layer.q.fwd(&x)?, layer.k.fwd(&x)?, layer.v.fwd(&x)?);
                // cross keys/values from the (shared-weight) projections
                (q, k, v, layer.k.fwd(&enc.h)?, layer.v.fwd(&enc.h)?)
            });
            let one = |bi: usize| -> Result<Tensor> {
                check_deadline(deadline)?;
                let (s, l) = enc.segs[bi];
                let qh = layer
                    .q_norm
                    .fwd(&self.heads(&q.narrow(0, bi * d, d)?, cfg.n_heads)?)?;
                let kh = layer
                    .k_norm
                    .fwd(&self.heads(&k.narrow(0, bi * d, d)?, cfg.n_kv)?)?;
                let vh = self.heads(&v.narrow(0, bi * d, d)?, cfg.n_kv)?;
                let qh = self.rope.apply(&qh, layer.full)?;
                let kh = self.rope.apply(&kh, layer.full)?;
                let ckh = layer
                    .k_norm
                    .fwd(&self.heads(&ck.narrow(0, s, l)?, cfg.n_kv)?)?;
                let cvh = self.heads(&cv.narrow(0, s, l)?, cfg.n_kv)?;
                let kk = Tensor::cat(&[&kh, &ckh], 2)?;
                let vv = Tensor::cat(&[&vh, &cvh], 2)?;
                let m = if layer.full {
                    &mask_full[bi]
                } else {
                    &mask_slide[bi]
                };
                sdpa(&qh, &kk, &vv, Some(m), scale, cfg.n_heads)
            };
            let a = prof!(6, {
                let mut outs: Vec<Tensor> = if fused() {
                    use rayon::prelude::*;
                    (0..n).into_par_iter().map(one).collect::<Result<_>>()?
                } else {
                    (0..n).map(one).collect::<Result<_>>()?
                };
                if outs.len() == 1 {
                    outs.pop().unwrap()
                } else {
                    Tensor::cat(&outs, 0)?
                }
            });
            let a = prof!(7, layer.post_attn.fwd(&layer.o.fwd(&a)?)?);
            h = prof!(9, (h + a)?);
            if li + 1 == n_layers {
                // only the last position of each document matters for the score
                let idx: Vec<u32> = (0..n).map(|b| (b * d + d - 1) as u32).collect();
                h = h.index_select(&Tensor::from_vec(idx, n, &Device::Cpu)?, 0)?;
            }
            let mo = prof!(8, layer.mlp(&h)?);
            h = prof!(9, (&h + mo)?);
        }
        check_deadline(deadline)?;
        let h = self.dec_norm.fwd(&h)?; // (n, hidden)
        let m = h.broadcast_mul(&self.yes_minus_no)?.sum(D::Minus1)?;
        Ok(m.to_vec1::<f32>()?)
    }

    /// Margins for pre-tokenized inputs (parity tests feed oracle ids directly).
    pub fn margins_ids(&self, qids: &[u32], docs: &[Vec<u32>]) -> Result<Vec<f32>> {
        self.margins_ids_deadline(qids, docs, None)
    }

    pub fn margins_ids_deadline(
        &self,
        qids: &[u32],
        docs: &[Vec<u32>],
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<f32>> {
        check_deadline(deadline)?;
        if docs.is_empty() {
            return Ok(vec![]);
        }
        // RERANK-SPEED: a pool can hold the same document twice (identical first-1500-char prefix -> identical
        // token ids; measured 3-6 of 32 in the abstention pools). The score is a pure function of (query ids, doc ids),
        // so score each distinct id sequence once and copy. Exact ties for repeats, same as the Python service's.
        // KALM_DEDUP=0 restores scoring every row.
        if dedup_on() && docs.len() > 1 {
            let (uniq, map) = dedupe_ids(docs);
            if uniq.len() < docs.len() {
                let m = self.margins_ids_unique(qids, &uniq, deadline)?;
                return Ok(map.iter().map(|&j| m[j]).collect());
            }
        }
        self.margins_ids_unique(qids, docs, deadline)
    }

    fn margins_ids_unique(
        &self,
        qids: &[u32],
        docs: &[Vec<u32>],
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<f32>> {
        let Some(cache) = &self.cache else {
            let enc = self.encode_docs_deadline(docs, deadline)?;
            return self.decode_margins(qids, &enc, deadline);
        };
        // encoder output depends on the document only: reuse cached rows, encode the misses in one packed pass
        let mut got: Vec<Option<Tensor>> = {
            let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
            docs.iter().map(|d| c.get(d)).collect()
        };
        if let Some(disk) = &self.disk_cache {
            for (i, ids) in docs.iter().enumerate() {
                check_deadline(deadline)?;
                if got[i].is_none() {
                    if let Some(t) = disk.get(ids) {
                        cache
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .put(ids, t.clone());
                        got[i] = Some(t);
                    }
                }
            }
        }
        let miss: Vec<usize> = (0..docs.len()).filter(|&i| got[i].is_none()).collect();
        if !miss.is_empty() {
            let md: Vec<Vec<u32>> = miss.iter().map(|&i| docs[i].clone()).collect();
            let e = self.encode_docs_deadline(&md, deadline)?;
            let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
            for (j, &i) in miss.iter().enumerate() {
                check_deadline(deadline)?;
                let (s, l) = e.segs[j];
                let t = e.h.narrow(0, s, l)?.contiguous()?;
                if let Some(disk) = &self.disk_cache {
                    let _ = disk.put(&docs[i], &t);
                }
                c.put(&docs[i], t.clone());
                got[i] = Some(t);
            }
        }
        let mut segs = Vec::with_capacity(docs.len());
        let mut off = 0;
        let parts: Vec<Tensor> = got.into_iter().map(|t| t.unwrap()).collect();
        for t in &parts {
            let l = t.dim(0)?;
            segs.push((off, l));
            off += l;
        }
        let enc = EncOut {
            h: Tensor::cat(&parts, 0)?,
            segs,
        };
        self.decode_margins(qids, &enc, deadline)
    }

    /// Opt-in, exact SSD tier. The recipe captures only what determines encoder output bits: weights/config/tokenizer
    /// bytes, precision, fused, threads, the CPU's matmul-relevant features, and a compile-time fingerprint of this
    /// crate's own sources plus the candle/gemm pins (build.rs). It does NOT hash the running executable, so engine
    /// deploys that leave this crate untouched keep the cache. Corruption or any recipe mismatch is a miss.
    pub fn set_disk_cache(&mut self, root: &Path, max_bytes: u64) -> Result<()> {
        let recipe = self.encoder_recipe()?;
        let disk = crate::disk_cache::DiskCache::open(root, recipe, self.cfg.hidden, max_bytes)?;
        if self.cache.is_none() {
            self.set_cache(128);
        }
        self.disk_cache = Some(disk);
        Ok(())
    }
    /// The SSD-cache recipe this model instance would use (see `set_disk_cache`).
    pub fn encoder_recipe(&self) -> Result<[u8; 32]> {
        encoder_recipe_for(
            &self.model_dir,
            self.precision,
            fused(),
            &std::env::var("KALM_THREADS").unwrap_or_default(),
            ENCODER_FINGERPRINT,
            &cpu_features(),
        )
    }
    /// Warmer primitive: encode ONE document and store it in the SSD tier only (never the RAM FIFO, so live-hot
    /// entries are not evicted). Same arithmetic as the miss path of `margins_ids_unique`; nothing else changes.
    pub fn prime_doc(
        &self,
        text: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<PrimeOutcome> {
        let Some(disk) = &self.disk_cache else {
            return Ok(PrimeOutcome::NoDiskCache);
        };
        let ids = self.doc_ids(text)?;
        if ids.is_empty() {
            return Ok(PrimeOutcome::Skipped);
        }
        if disk.contains(&ids) {
            return Ok(PrimeOutcome::AlreadyCached);
        }
        let e = self.encode_docs_deadline(std::slice::from_ref(&ids), deadline)?;
        let (s, l) = e.segs[0];
        let t = e.h.narrow(0, s, l)?.contiguous()?;
        disk.put(&ids, &t)?;
        Ok(PrimeOutcome::Encoded)
    }
    pub fn disk_cache_stats(&self) -> Option<[u64; 3]> {
        self.disk_cache.as_ref().map(|c| c.stats())
    }
    pub fn disable_disk_cache(&mut self) {
        self.disk_cache = None;
    }

    /// Enable (cap > 0) or disable (0) the encoder-output cache. ~0.9 MB per 384-token document (f32).
    pub fn set_cache(&mut self, cap: usize) {
        self.cache = if cap > 0 {
            Some(std::sync::Mutex::new(EncCache::new(cap)))
        } else {
            None
        };
    }
    /// (hits, misses) of the encoder cache, if enabled.
    pub fn cache_stats(&self) -> Option<(u64, u64)> {
        self.cache.as_ref().map(|c| {
            let c = c.lock().unwrap_or_else(|p| p.into_inner());
            (c.hits, c.misses)
        })
    }

    /// Yes-no margins for one query against a pool of documents (the service contract).
    pub fn score_pool(&self, query: &str, docs: &[&str]) -> Result<Vec<f32>> {
        self.score_pool_deadline(query, docs, None)
    }

    /// A deadline preserves full-batch arithmetic when it completes. Expiry
    /// returns an error, never a prefix of scores or a partially ranked result.
    pub fn score_pool_deadline(
        &self,
        query: &str,
        docs: &[&str],
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<f32>> {
        check_deadline(deadline)?;
        let qids = self.query_ids(query)?;
        let dids: Vec<Vec<u32>> = docs
            .iter()
            .map(|d| {
                check_deadline(deadline)?;
                self.doc_ids(d)
            })
            .collect::<Result<_>>()?;
        self.margins_ids_deadline(&qids, &dids, deadline)
    }

    pub fn config(&self) -> &KalmConfig {
        &self.cfg
    }

    // ------------------------------------------------------------------ KALM2N: seat mode (in-process M command)
    /// Run scoring inside a dedicated rayon pool of `n` threads (0 = use the global pool / RAYON_NUM_THREADS).
    pub fn set_threads(&mut self, n: usize) -> Result<()> {
        self.pool = if n == 0 {
            None
        } else {
            Some(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(n)
                    .thread_name(|i| format!("kalm-{i}"))
                    .build()
                    .map_err(|e| anyhow!("{e}"))?,
            )
        };
        Ok(())
    }

    fn in_pool<T: Send>(&self, f: impl FnOnce() -> T + Send) -> T {
        match &self.pool {
            Some(p) => p.install(f),
            None => f(),
        }
    }

    /// Precompute and PIN the encoder state of a fixed document side (Resident's self corpus), so those docs are
    /// never re-encoded and never evicted. Docs get the same seat cut as `score_margins` (1200 chars). Enables a
    /// cache (cap 4096 non-pinned entries) when none is set. Returns the number of docs newly encoded.
    pub fn warm(&self, docs: &[&str]) -> Result<usize> {
        if self.cache.is_none() {
            bail!("warm: no encoder cache (call set_cache first)");
        }
        let ids: Vec<Vec<u32>> = docs
            .iter()
            .map(|d| self.doc_ids(&seat_cut(d)))
            .collect::<Result<_>>()?;
        let mut todo: Vec<Vec<u32>> = vec![];
        {
            let c = self
                .cache
                .as_ref()
                .unwrap()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut seen = std::collections::HashSet::new();
            for d in &ids {
                let k = EncCache::key(d);
                let have = c.pinned.contains(&k) && c.map.contains_key(&k);
                if !have && seen.insert(k) {
                    todo.push(d.clone());
                }
            }
        }
        for chunk in todo.chunks(8) {
            let _g = self.fwd_lock.lock().unwrap_or_else(|p| p.into_inner()); // per chunk: live scoring interleaves
            let e = self.in_pool(|| self.encode_docs(chunk))?;
            let mut c = self
                .cache
                .as_ref()
                .unwrap()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for (j, d) in chunk.iter().enumerate() {
                let (s, l) = e.segs[j];
                let t = e.h.narrow(0, s, l)?.contiguous()?;
                c.put_pinned(d, t);
            }
        }
        Ok(todo.len())
    }

    /// Number of pinned (warmed) encoder entries.
    pub fn pinned_docs(&self) -> usize {
        self.cache
            .as_ref()
            .map(|c| c.lock().unwrap_or_else(|p| p.into_inner()).pinned_len())
            .unwrap_or(0)
    }

    /// The raw yes-no margins the ALIVE3 python seat (`kalm_seat.py`, `M` command) returns, in input order:
    /// each doc cut to 1200 chars (KALM_M_CHARS), at most `SEAT_CAP` docs (extra docs are an error, like the
    /// resident's own POOL_CAP check, so the caller never gets fewer margins than docs), one forward per call.
    pub fn score_margins(&self, query: &str, docs: &[&str]) -> Result<Vec<f32>> {
        if docs.len() > SEAT_CAP {
            bail!("score_margins: {} docs > cap {SEAT_CAP}", docs.len());
        }
        if docs.is_empty() {
            return Ok(vec![]);
        }
        let _g = self.fwd_lock.lock().unwrap_or_else(|p| p.into_inner());
        let cut: Vec<String> = docs.iter().map(|d| seat_cut(d)).collect();
        let refs: Vec<&str> = cut.iter().map(|s| s.as_str()).collect();
        let m = self.in_pool(|| self.score_pool(query, &refs))?;
        if m.len() != docs.len() || m.iter().any(|x| !x.is_finite()) {
            bail!(
                "score_margins: bad output ({} of {}, finite={})",
                m.len(),
                docs.len(),
                m.iter().all(|x| x.is_finite())
            );
        }
        Ok(m)
    }
}

/// KALM_M_CAP default of the seat.
pub const SEAT_CAP: usize = 48;
/// KALM_M_CHARS default of the seat (code points), applied before the model's own 1500-char / 384-token cut.
pub const SEAT_CHARS: usize = 1200;

fn seat_cut(d: &str) -> String {
    d.chars().take(SEAT_CHARS).collect()
}

impl models::seat::Score for Kalm {
    fn score(&self, query: &str, passage: &str) -> Result<f32> {
        Ok(self.score_pool(query, &[passage])?[0])
    }
}

// ---------------------------------------------------------------------- serving policy
const STOP: &[&str] = &[
    "the", "a", "an", "of", "on", "in", "to", "for", "and", "or", "is", "are", "was", "were",
    "what", "who", "when", "where", "which", "how", "does", "did", "do",
];

fn ascii_alnum_tokens(s: &str) -> Vec<String> {
    // python: re.findall(r"[a-z0-9]+", s.lower()) (ascii class; lower() first)
    let low = s.to_lowercase();
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in low.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// VERBATIM-KEEP: the doc covers 100% of the query's content tokens.
pub fn verbatim_keep(q: &str, text: &str) -> bool {
    let qt: Vec<String> = ascii_alnum_tokens(q)
        .into_iter()
        .filter(|t| t.len() > 1 && !STOP.contains(&t.as_str()))
        .collect();
    if qt.is_empty() {
        return false;
    }
    let dt: std::collections::HashSet<String> = ascii_alnum_tokens(text).into_iter().collect();
    qt.iter().all(|t| dt.contains(t))
}

/// Kalm order with the margin guard: pool index 0 keeps rank 1 unless the best challenger beats it by > t.
pub fn guarded_order(margins: &[f32], guard_t: f32) -> Vec<usize> {
    let n = margins.len();
    let mut order: Vec<usize> = (0..n).collect();
    // python sorted() is stable: ties keep pool order. GATE-3 root cause: the Python service chunks
    // docs in pairs and pads per chunk, so its f32 margins carry last-bit noise; the twin sets'
    // disagreements were EXACT ties in Python (bit-identical, e.g. S079 0000d1c0 == 0000d1c0) vs
    // 1-ulp-apart in Rust, flipping adjacent rank-1/2 docs. Fix: treat differences within ~2 ulp
    // (relative) as ties, so the stable sort keeps pool order exactly like Python.
    order.sort_by(|&a, &b| {
        let (ma, mb) = (margins[a], margins[b]);
        let scale = ma.abs().max(mb.abs()).max(1.0);
        let eps = scale * 4.8e-7; // ~2 ulp at this magnitude
        let d = mb - ma; // descending
        if d.abs() <= eps {
            std::cmp::Ordering::Equal
        } else {
            d.partial_cmp(&0.0).unwrap_or(std::cmp::Ordering::Equal)
        }
    });
    if guard_t >= 0.0
        && !order.is_empty()
        && order[0] != 0
        && (margins[order[0]] - margins[0]) <= guard_t
    {
        let rest: Vec<usize> = order.into_iter().filter(|&i| i != 0).collect();
        order = std::iter::once(0).chain(rest).collect();
    }
    order
}

#[cfg(test)]
mod rerank_speed_tests {
    use super::*;

    #[test]
    fn dedupe_ids_collapses_only_identical_sequences_and_keeps_first_seen_order() {
        let docs = vec![
            vec![2, 3],
            vec![1],
            vec![2, 3],
            vec![2],
            vec![1],
            vec![2, 3, 4],
        ];
        let (u, m) = dedupe_ids(&docs);
        assert_eq!(u, vec![vec![2, 3], vec![1], vec![2], vec![2, 3, 4]]);
        assert_eq!(m, vec![0, 1, 0, 2, 1, 3]);
        assert!(m.iter().zip(&docs).all(|(&j, d)| &u[j] == d));
        let (u, m) = dedupe_ids(&[vec![5], vec![6]]);
        assert_eq!((u.len(), m), (2, vec![0, 1]));
    }

    /// Real-model proof (needs the installed KaLM weights): a pool with repeated documents scores every repeat to the
    /// identical bits, and the dedup path agrees with scoring every row (within the engine's 2-ulp tie tolerance)
    /// and yields the same guarded order. Run explicitly: cargo test --release -- --ignored dedup_real_model
    #[test]
    #[ignore = "requires installed KaLM weights; explicit lab run"]
    fn dedup_real_model_is_exact_for_repeats_and_order_preserving() {
        let mut k = Kalm::load_default(Precision::F32).expect("weights");
        k.doc_max_tokens = 384;
        let q = "What is the current Resident isolation policy?";
        let long =
            "Durable jobs retain their immutable owner ID after a bot is renamed. ".repeat(12);
        let base = [
            "Resident runs in an isolated store separate from the canonical memory database.",
            "The garden receives afternoon sunlight and the roses flower in summer.",
            long.as_str(),
            "Resident is isolated; it never trains on the live canonical store.",
        ];
        let docs: Vec<&str> = vec![
            base[0], base[1], base[0], base[2], base[3], base[1], base[0],
        ];
        let qids = k.query_ids(q).unwrap();
        let dids: Vec<Vec<u32>> = docs.iter().map(|d| k.doc_ids(d).unwrap()).collect();
        let dedup = k
            .margins_ids_unique(&qids, &dedupe_ids(&dids).0, None)
            .unwrap();
        let via_wrapper = k.margins_ids_deadline(&qids, &dids, None).unwrap();
        let full = k.margins_ids_unique(&qids, &dids, None).unwrap();
        assert_eq!(via_wrapper[0].to_bits(), via_wrapper[2].to_bits());
        assert_eq!(via_wrapper[0].to_bits(), via_wrapper[6].to_bits());
        assert_eq!(via_wrapper[1].to_bits(), via_wrapper[5].to_bits());
        assert_eq!(dedup.len(), 4);
        for (i, m) in via_wrapper.iter().enumerate() {
            assert!(
                (m - full[i]).abs() <= 1e-4 * m.abs().max(1.0),
                "row {i}: {m} vs {}",
                full[i]
            );
        }
        assert_eq!(
            guarded_order(&via_wrapper, -1.0),
            guarded_order(&full, -1.0)
        );
    }
}

#[cfg(test)]
mod recipe_tests {
    use super::*;
    mod fp {
        include!("../build_fingerprint.rs");
    }
    use std::fs;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "kalm-recipe-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn model_dir() -> PathBuf {
        let p = tmp("model");
        fs::write(p.join("model.safetensors"), b"weights-bytes").unwrap();
        fs::write(p.join("config.json"), b"{}").unwrap();
        fs::write(p.join("tokenizer.json"), b"tok").unwrap();
        p
    }
    const LOCK:&str="[[package]]\nname = \"candle-core\"\nversion = \"0.11.0\"\nchecksum = \"aaa\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nchecksum = \"s1\"\n\n[[package]]\nname = \"gemm-f32\"\nversion = \"0.18.0\"\nchecksum = \"g1\"\n";
    /// A stand-in kalm crate directory (sources + manifests) at a caller-chosen path.
    fn crate_dir(tag: &str, kalm_rs: &str, lock: &str) -> PathBuf {
        let p = tmp(tag);
        fs::create_dir_all(p.join("src/bin")).unwrap();
        fs::write(p.join("src/kalm.rs"), kalm_rs).unwrap();
        fs::write(p.join("src/lib.rs"), "pub mod kalm;").unwrap();
        fs::write(
            p.join("Cargo.toml"),
            "[package]\nname=\"x\"\n[dependencies]\ncandle-core = \"0.11.0\"\nserde = \"1\"\n",
        )
        .unwrap();
        fs::write(p.join("Cargo.lock"), lock).unwrap();
        p
    }
    fn recipe_with(fpr: &str) -> [u8; 32] {
        let m = model_dir();
        let r = encoder_recipe_for(&m, Precision::F32, true, "8", fpr, "avx2=true").unwrap();
        fs::remove_dir_all(m).unwrap();
        r
    }

    #[test]
    fn built_in_fingerprint_matches_a_fresh_computation_from_this_crates_files() {
        let extra = std::env::var("KALM_RECIPE_LOCK")
            .ok()
            .and_then(|p| fs::read_to_string(p).ok());
        let (src, pins) =
            fp::source_fingerprint(Path::new(env!("CARGO_MANIFEST_DIR")), extra.as_deref())
                .unwrap();
        assert_eq!(src, SOURCE_FINGERPRINT, "build.rs fingerprint is stale");
        assert_eq!(pins.join(";"), BUILD_LOCK_PINS);
        assert!(
            BUILD_LOCK_PINS.contains("candle-core "),
            "candle pin missing: {BUILD_LOCK_PINS}"
        );
        assert_eq!(ENCODER_FINGERPRINT.len(), 64);
    }

    #[test]
    fn two_engine_builds_with_identical_kalm_sources_share_one_recipe() {
        // "Build A" and "build B" are the same kalm sources in different directories, as two engine deploys would be:
        // different absolute path, unrelated lock churn (serde), a stray backup file and an unrelated bin/ file.
        let a = crate_dir("buildA", "pub fn enc(){}", LOCK);
        let b = crate_dir(
            "buildB",
            "pub fn enc(){}",
            &LOCK.replace("\"1.0.1\"", "\"1.0.9\"").replace("s1", "s9"),
        );
        fs::write(b.join("src/kalm.rs.bak"), "junk").unwrap();
        fs::write(b.join("src/bin/other.rs"), "fn main(){}").unwrap();
        let (fa, _) = fp::source_fingerprint(&a, None).unwrap();
        let (fb, _) = fp::source_fingerprint(&b, None).unwrap();
        assert_eq!(fa, fb);
        assert_eq!(recipe_with(&fa), recipe_with(&fb));
    }

    #[test]
    fn changed_kalm_source_or_candle_pin_changes_the_recipe() {
        let a = crate_dir("base", "pub fn enc(){}", LOCK);
        let (fa, _) = fp::source_fingerprint(&a, None).unwrap();
        let c = crate_dir("srcchg", "pub fn enc(){ }", LOCK);
        let (fc, _) = fp::source_fingerprint(&c, None).unwrap();
        assert_ne!(fa, fc);
        assert_ne!(recipe_with(&fa), recipe_with(&fc));
        let d = crate_dir(
            "pinchg",
            "pub fn enc(){}",
            &LOCK.replace("\"0.11.0\"", "\"0.11.1\""),
        );
        let (fd, _) = fp::source_fingerprint(&d, None).unwrap();
        assert_ne!(fa, fd);
        assert_ne!(recipe_with(&fa), recipe_with(&fd));
        let g = crate_dir("gemmchg", "pub fn enc(){}", &LOCK.replace("g1", "g2"));
        let (fg, _) = fp::source_fingerprint(&g, None).unwrap();
        assert_ne!(fa, fg);
        let (fe, _) = fp::source_fingerprint(
            &a,
            Some("[[package]]\nname = \"candle-nn\"\nversion = \"0.11.9\"\nchecksum = \"z\"\n"),
        )
        .unwrap();
        assert_ne!(fa, fe);
    }

    #[test]
    fn recipe_still_tracks_weights_config_tokenizer_precision_fused_threads_and_cpu() {
        let m = model_dir();
        let base = encoder_recipe_for(&m, Precision::F32, true, "8", "fp", "avx2").unwrap();
        assert_eq!(
            base,
            encoder_recipe_for(&m, Precision::F32, true, "8", "fp", "avx2").unwrap()
        );
        for other in [
            encoder_recipe_for(&m, Precision::F16, true, "8", "fp", "avx2").unwrap(),
            encoder_recipe_for(&m, Precision::F32, false, "8", "fp", "avx2").unwrap(),
            encoder_recipe_for(&m, Precision::F32, true, "4", "fp", "avx2").unwrap(),
            encoder_recipe_for(&m, Precision::F32, true, "8", "fp", "avx512").unwrap(),
        ] {
            assert_ne!(base, other);
        }
        for f in ["model.safetensors", "config.json", "tokenizer.json"] {
            let old = fs::read(m.join(f)).unwrap();
            fs::write(m.join(f), [old.clone(), b"!".to_vec()].concat()).unwrap();
            assert_ne!(
                base,
                encoder_recipe_for(&m, Precision::F32, true, "8", "fp", "avx2").unwrap(),
                "{f}"
            );
            fs::write(m.join(f), old).unwrap();
        }
        assert_eq!(
            base,
            encoder_recipe_for(&m, Precision::F32, true, "8", "fp", "avx2").unwrap()
        );
        fs::remove_dir_all(m).unwrap();
    }
}

#[cfg(test)]
mod prime_tests {
    use super::*;

    /// Real-model proof (needs the installed KaLM weights): documents primed one at a time into the SSD tier by the
    /// warmer give margins bit-identical to a cache-less cold score, the scoring pass then runs NO encoder forward
    /// (every document is an SSD hit), and the same recipe is reused after a restart. Run: cargo test --release -- --ignored prime_
    #[test]
    #[ignore = "requires installed KaLM weights; explicit lab run"]
    fn prime_doc_real_model_is_bit_identical_to_cold_scoring() {
        let q = "What is the current Resident isolation policy?";
        let long =
            "Durable jobs retain their immutable owner ID after a bot is renamed. ".repeat(12);
        let docs: Vec<&str> = vec![
            "Resident runs in an isolated store separate from the canonical memory database.",
            "The garden receives afternoon sunlight and the roses flower in summer.",
            long.as_str(),
            "Resident is isolated; it never trains on the live canonical store.",
        ];
        let mut cold = Kalm::load_default(Precision::F32).expect("weights");
        cold.doc_max_tokens = 384;
        let want = cold.score_pool(q, &docs).unwrap();

        let dir = std::env::temp_dir().join(format!("kalm-prime-{}", std::process::id()));
        let mut k = Kalm::load_default(Precision::F32).expect("weights");
        k.doc_max_tokens = 384;
        k.set_disk_cache(&dir, 64 * 1024 * 1024).unwrap();
        for d in &docs {
            assert_eq!(k.prime_doc(d, None).unwrap(), PrimeOutcome::Encoded);
        }
        for d in &docs {
            assert_eq!(k.prime_doc(d, None).unwrap(), PrimeOutcome::AlreadyCached);
        }
        assert_eq!(k.disk_cache_stats().unwrap()[2], docs.len() as u64);
        assert_eq!(
            k.cache_stats().unwrap().1,
            0,
            "priming must not touch the RAM FIFO"
        );
        drop(k);

        // "restart": fresh model, fresh RAM cache, same recipe -> every document served from the primed SSD tier
        let mut k2 = Kalm::load_default(Precision::F32).expect("weights");
        k2.doc_max_tokens = 384;
        k2.set_disk_cache(&dir, 64 * 1024 * 1024).unwrap();
        let got = k2.score_pool(q, &docs).unwrap();
        assert_eq!(
            got.iter().map(|x| x.to_bits()).collect::<Vec<_>>(),
            want.iter().map(|x| x.to_bits()).collect::<Vec<_>>()
        );
        let st = k2.disk_cache_stats().unwrap();
        assert_eq!(
            (st[0], st[1], st[2]),
            (docs.len() as u64, 0, 0),
            "all hits, no encode, no new writes"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
