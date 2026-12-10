//! Quantized GGUF decoder for `general.architecture` in {llama, qwen2}: MiniCPM5-1B (llama arch with
//! key_length=128 != n_embd/n_head, which candle's quantized_llama does NOT support), the Qwen2.5-Coder
//! seats and the Qwen2.5 eureka seats. CPU, greedy, deterministic. KV cache, GQA, RMSNorm, SwiGLU,
//! rope (interleaved for llama, NeoX for qwen2), optional q/k/v bias.
use crate::seat::Generate;
use crate::util::check_weights;
use anyhow::{anyhow, bail, Context, Result};
use candle_core::quantized::gguf_file;
use candle_core::quantized::{QMatMul, QTensor};
use candle_core::{DType, Device, IndexOp, Module, Tensor};
use candle_nn::ops::softmax_last_dim;
use std::path::Path;
use tokenizers::models::bpe::BPE;
use tokenizers::pre_tokenizers::byte_level::ByteLevel;
use tokenizers::pre_tokenizers::sequence::Sequence as PreSeq;
use tokenizers::pre_tokenizers::split::{Split, SplitPattern};
use tokenizers::{AddedToken, Tokenizer};

struct Rms {
    w: Tensor,
    eps: f32,
}
impl Rms {
    fn fwd(&self, x: &Tensor) -> Result<Tensor> {
        Ok(candle_nn::ops::rms_norm(
            &x.contiguous()?,
            &self.w,
            self.eps,
        )?)
    }
}

struct Layer {
    wq: QMatMul,
    wk: QMatMul,
    wv: QMatMul,
    bq: Option<Tensor>,
    bk: Option<Tensor>,
    bv: Option<Tensor>,
    wo: QMatMul,
    attn_norm: Rms,
    gate: QMatMul,
    up: QMatMul,
    down: QMatMul,
    ffn_norm: Rms,
    kv: Option<(Tensor, Tensor)>,
}

pub struct GgufModel {
    pub arch: String,
    emb: Tensor,
    layers: Vec<Layer>,
    norm: Rms,
    out: QMatMul,
    cos: Tensor,
    sin: Tensor,
    n_head: usize,
    n_kv: usize,
    head_dim: usize,
    neox: bool,
    dev: Device,
    pub n_vocab: usize,
    pub eos: Vec<u32>,
    pub n_ctx: usize,
    pub file_bytes: u64,
    pos: usize,
}

fn md<'a>(c: &'a gguf_file::Content, k: &str) -> Result<&'a gguf_file::Value> {
    c.metadata
        .get(k)
        .ok_or_else(|| anyhow!("GGUF metadata key missing: {k}"))
}

impl GgufModel {
    pub fn load(path: &Path) -> Result<Self> {
        let file_bytes = check_weights(path)?;
        let dev = Device::Cpu;
        let mut f = std::fs::File::open(path)?;
        let c =
            gguf_file::Content::read(&mut f).with_context(|| format!("GGUF parse {:?}", path))?;
        let arch = md(&c, "general.architecture")?.to_string()?.clone();
        if arch != "llama" && arch != "qwen2" {
            bail!("unsupported GGUF architecture {arch}");
        }
        let g = |k: &str| md(&c, &format!("{arch}.{k}"));
        let n_head = g("attention.head_count")?.to_u32()? as usize;
        let n_kv = g("attention.head_count_kv")?.to_u32()? as usize;
        let n_layer = g("block_count")?.to_u32()? as usize;
        let n_embd = g("embedding_length")?.to_u32()? as usize;
        let n_ctx = g("context_length")?.to_u32()? as usize;
        let head_dim = g("attention.key_length")
            .and_then(|v| Ok(v.to_u32()? as usize))
            .unwrap_or(n_embd / n_head);
        let rope_dim = g("rope.dimension_count")
            .and_then(|v| Ok(v.to_u32()? as usize))
            .unwrap_or(head_dim);
        if rope_dim != head_dim {
            bail!("partial rope ({rope_dim} of {head_dim}) not supported");
        }
        let eps = g("attention.layer_norm_rms_epsilon")?.to_f32()?;
        let base = g("rope.freq_base")
            .and_then(|v| Ok(v.to_f32()?))
            .unwrap_or(10000.0);
        let neox = arch == "qwen2";
        let half = head_dim / 2;
        let theta: Vec<f32> = (0..half)
            .map(|i| 1.0 / base.powf(2.0 * i as f32 / head_dim as f32))
            .collect();
        let max_pos = n_ctx.min(8192);
        let theta = Tensor::new(theta.as_slice(), &dev)?;
        let idx = Tensor::arange(0u32, max_pos as u32, &dev)?
            .to_dtype(DType::F32)?
            .reshape((max_pos, 1))?;
        let fr = idx.matmul(&theta.reshape((1, half))?)?;
        let (cos, sin) = (fr.cos()?, fr.sin()?);
        let t = |n: &str, f: &mut std::fs::File| -> Result<QTensor> { Ok(c.tensor(f, n, &dev)?) };
        // debug switch (parity forensics only): run every matmul in f32 on dequantised weights
        let f32mode = std::env::var("MODELS_RS_F32").is_ok();
        let qm = |q: QTensor| -> Result<QMatMul> {
            if f32mode {
                Ok(QMatMul::Tensor(q.dequantize(&Device::Cpu)?))
            } else {
                Ok(QMatMul::from_qtensor(q)?)
            }
        };
        let emb_q = t("token_embd.weight", &mut f)?;
        let n_vocab = emb_q.shape().dims()[0];
        let emb = emb_q.dequantize(&dev)?;
        let out = match c.tensor_infos.contains_key("output.weight") {
            true => qm(t("output.weight", &mut f)?)?,
            false => qm(t("token_embd.weight", &mut f)?)?,
        };
        let norm = Rms {
            w: t("output_norm.weight", &mut f)?.dequantize(&dev)?,
            eps,
        };
        let mut layers = vec![];
        for i in 0..n_layer {
            let p = format!("blk.{i}");
            let bias = |n: &str, f: &mut std::fs::File| -> Result<Option<Tensor>> {
                let key = format!("{p}.{n}");
                if c.tensor_infos.contains_key(&key) {
                    Ok(Some(c.tensor(f, &key, &dev)?.dequantize(&dev)?))
                } else {
                    Ok(None)
                }
            };
            layers.push(Layer {
                wq: qm(t(&format!("{p}.attn_q.weight"), &mut f)?)?,
                wk: qm(t(&format!("{p}.attn_k.weight"), &mut f)?)?,
                wv: qm(t(&format!("{p}.attn_v.weight"), &mut f)?)?,
                bq: bias("attn_q.bias", &mut f)?,
                bk: bias("attn_k.bias", &mut f)?,
                bv: bias("attn_v.bias", &mut f)?,
                wo: qm(t(&format!("{p}.attn_output.weight"), &mut f)?)?,
                attn_norm: Rms {
                    w: t(&format!("{p}.attn_norm.weight"), &mut f)?.dequantize(&dev)?,
                    eps,
                },
                gate: qm(t(&format!("{p}.ffn_gate.weight"), &mut f)?)?,
                up: qm(t(&format!("{p}.ffn_up.weight"), &mut f)?)?,
                down: qm(t(&format!("{p}.ffn_down.weight"), &mut f)?)?,
                ffn_norm: Rms {
                    w: t(&format!("{p}.ffn_norm.weight"), &mut f)?.dequantize(&dev)?,
                    eps,
                },
                kv: None,
            });
        }
        let mut eos = vec![];
        if let Ok(v) = md(&c, "tokenizer.ggml.eos_token_id") {
            eos.push(v.to_u32()?);
        }
        Ok(Self {
            arch,
            emb,
            layers,
            norm,
            out,
            cos,
            sin,
            n_head,
            n_kv,
            head_dim,
            neox,
            dev,
            n_vocab,
            eos,
            n_ctx,
            file_bytes,
            pos: 0,
        })
    }

    pub fn reset(&mut self) {
        for l in self.layers.iter_mut() {
            l.kv = None;
        }
        self.pos = 0;
    }

    fn rope(&self, x: &Tensor, pos: usize) -> Result<Tensor> {
        let s = x.dim(2)?;
        let cos = self.cos.narrow(0, pos, s)?;
        let sin = self.sin.narrow(0, pos, s)?;
        let x = x.contiguous()?;
        Ok(if self.neox {
            candle_nn::rotary_emb::rope(&x, &cos, &sin)?
        } else {
            candle_nn::rotary_emb::rope_i(&x, &cos, &sin)?
        })
    }

    /// Feed `tokens` at the current position; returns logits for the LAST fed token (vocab,).
    pub fn forward(&mut self, tokens: &[u32]) -> Result<Vec<f32>> {
        let mut all = self.forward_all(tokens, true)?;
        Ok(all.pop().unwrap())
    }

    /// Feed `tokens`; returns logits for every fed position (or only the last when `last_only`).
    pub fn forward_all(&mut self, tokens: &[u32], last_only: bool) -> Result<Vec<Vec<f32>>> {
        let s = tokens.len();
        if s == 0 {
            bail!("empty input");
        }
        if self.pos + s > self.cos.dim(0)? {
            bail!(
                "context overflow: {} + {} > {}",
                self.pos,
                s,
                self.cos.dim(0)?
            );
        }
        let ids = Tensor::from_slice(tokens, s, &self.dev)?;
        let mut x = self.emb.index_select(&ids, 0)?.unsqueeze(0)?; // (1,s,E)
        let pos = self.pos;
        let mask = if s > 1 {
            let m: Vec<f32> = (0..s)
                .flat_map(|i| {
                    (0..pos + s).map(move |j| if j > pos + i { f32::NEG_INFINITY } else { 0.0 })
                })
                .collect();
            Some(Tensor::from_vec(m, (1, 1, s, pos + s), &self.dev)?)
        } else {
            None
        };
        let (nh, nkv, hd) = (self.n_head, self.n_kv, self.head_dim);
        for li in 0..self.layers.len() {
            let h = self.layers[li].attn_norm.fwd(&x)?;
            let l = &self.layers[li];
            let mut q = l.wq.forward(&h)?;
            let mut k = l.wk.forward(&h)?;
            let mut v = l.wv.forward(&h)?;
            if let Some(b) = &l.bq {
                q = q.broadcast_add(b)?;
            }
            if let Some(b) = &l.bk {
                k = k.broadcast_add(b)?;
            }
            if let Some(b) = &l.bv {
                v = v.broadcast_add(b)?;
            }
            let q = q.reshape((1, s, nh, hd))?.transpose(1, 2)?;
            let k = k.reshape((1, s, nkv, hd))?.transpose(1, 2)?;
            let v = v.reshape((1, s, nkv, hd))?.transpose(1, 2)?.contiguous()?;
            let q = self.rope(&q, pos)?;
            let k = self.rope(&k, pos)?;
            let l = &mut self.layers[li];
            let (k, v) = match &l.kv {
                None => (k.contiguous()?, v),
                Some((pk, pv)) => (
                    Tensor::cat(&[pk, &k.contiguous()?], 2)?,
                    Tensor::cat(&[pv, &v], 2)?,
                ),
            };
            l.kv = Some((k.clone(), v.clone()));
            let rep = nh / nkv;
            let (k, v) = if rep > 1 {
                (repeat_kv(&k, rep)?, repeat_kv(&v, rep)?)
            } else {
                (k, v)
            };
            let mut att =
                (q.contiguous()?.matmul(&k.transpose(2, 3)?.contiguous()?)? / (hd as f64).sqrt())?;
            if let Some(m) = &mask {
                att = att.broadcast_add(m)?;
            }
            let att = softmax_last_dim(&att)?;
            let y = att
                .matmul(&v.contiguous()?)?
                .transpose(1, 2)?
                .reshape((1, s, nh * hd))?;
            let y = l.wo.forward(&y)?;
            x = (x + y)?;
            let h = l.ffn_norm.fwd(&x)?;
            let gate = candle_nn::ops::silu(&l.gate.forward(&h)?)?;
            let y = l.down.forward(&(gate * l.up.forward(&h)?)?)?;
            x = (x + y)?;
        }
        self.pos += s;
        let h = if last_only {
            x.i((0, s - 1))?.unsqueeze(0)?
        } else {
            x.i(0)?
        }; // (n,E)
        let h = self.norm.fwd(&h)?;
        let lg = self.out.forward(&h)?.to_dtype(DType::F32)?;
        Ok(lg.to_vec2::<f32>()?)
    }
}

fn repeat_kv(x: &Tensor, n: usize) -> Result<Tensor> {
    let (b, h, s, d) = x.dims4()?;
    Ok(x.unsqueeze(2)?
        .expand((b, h, n, s, d))?
        .reshape((b, h * n, s, d))?)
}

pub fn argmax(v: &[f32]) -> u32 {
    let mut bi = 0usize;
    let mut bv = f32::NEG_INFINITY;
    for (i, &x) in v.iter().enumerate() {
        if x > bv {
            bv = x;
            bi = i;
        }
    }
    bi as u32
}

impl Generate for GgufModel {
    fn generate(&mut self, prompt_ids: &[u32], max_new: usize) -> Result<Vec<u32>> {
        self.reset();
        let mut lg = self.forward(prompt_ids)?;
        let mut out = vec![];
        for _ in 0..max_new {
            let t = argmax(&lg);
            if self.eos.contains(&t) {
                break;
            }
            out.push(t);
            lg = self.forward(&[t])?;
        }
        Ok(out)
    }
}

/// Build a HF `Tokenizer` straight from the GGUF vocab + merges (no tokenizer.json needed).
/// `pre` selects the pre-tokenizer regex: "qwen2" or "llama-bpe" (llama3 style).
pub fn tokenizer_from_gguf(path: &Path) -> Result<Tokenizer> {
    tokenizer_from_gguf_with(path, true)
}

/// `parse_control=true`: control tokens (type 3, e.g. <|im_start|>, /think) are matched inside text like HF
/// added-special tokens (chat use). `false`: only user-defined tokens (type 4) are, which is what
/// llama.cpp's plain-text tokenizer (perplexity / parse_special=false) does.
pub fn tokenizer_from_gguf_with(path: &Path, parse_control: bool) -> Result<Tokenizer> {
    let mut f = std::fs::File::open(path)?;
    let c = gguf_file::Content::read(&mut f)?;
    let toks = match md(&c, "tokenizer.ggml.tokens")? {
        gguf_file::Value::Array(a) => a
            .iter()
            .map(|v| v.to_string().cloned())
            .collect::<std::result::Result<Vec<_>, _>>()?,
        _ => bail!("tokens not array"),
    };
    let types: Vec<i32> = match md(&c, "tokenizer.ggml.token_type") {
        Ok(gguf_file::Value::Array(a)) => a.iter().map(|v| v.to_i32().unwrap_or(1)).collect(),
        _ => vec![1; toks.len()],
    };
    let merges: Vec<(String, String)> = match md(&c, "tokenizer.ggml.merges")? {
        gguf_file::Value::Array(a) => a
            .iter()
            .filter_map(|v| v.to_string().ok())
            .filter_map(|s| {
                s.split_once(' ')
                    .map(|(x, y)| (x.to_string(), y.to_string()))
            })
            .collect(),
        _ => bail!("merges not array"),
    };
    let pre = md(&c, "tokenizer.ggml.pre")
        .and_then(|v| Ok(v.to_string()?.clone()))
        .unwrap_or_default();
    let vocab: ahash::AHashMap<String, u32> = toks
        .iter()
        .enumerate()
        .map(|(i, t)| (t.clone(), i as u32))
        .collect();
    let bpe = BPE::builder()
        .vocab_and_merges(vocab, merges)
        .build()
        .map_err(|e| anyhow!("{}", e))?;
    let mut tk = Tokenizer::new(bpe);
    let re = match pre.as_str() {
        "qwen2" => {
            r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+"
        }
        _ => {
            r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+"
        }
    };
    let split = Split::new(
        SplitPattern::Regex(re.to_string()),
        tokenizers::SplitDelimiterBehavior::Isolated,
        false,
    )
    .map_err(|e| anyhow!("{}", e))?;
    tk.with_pre_tokenizer(Some(PreSeq::new(vec![
        split.into(),
        ByteLevel::new(false, false, false).into(),
    ])));
    tk.with_decoder(Some(tokenizers::decoders::byte_level::ByteLevel::default()));
    // control / user-defined tokens (type 3 / 4) must match whole
    let specials: Vec<AddedToken> = toks
        .iter()
        .zip(types.iter())
        .filter(|(_, &ty)| (parse_control && ty == 3) || ty == 4)
        .map(|(t, &ty)| AddedToken::from(t.clone(), ty == 3))
        .collect();
    // tokenizers 0.23 takes owned AddedToken values and returns a Result.
    tk.add_special_tokens(specials.iter().filter(|a| a.special).cloned())
        .map_err(|e| anyhow!("add special tokens: {e}"))?;
    tk.add_tokens(specials.iter().filter(|a| !a.special).cloned())
        .map_err(|e| anyhow!("add tokens: {e}"))?;
    Ok(tk)
}
