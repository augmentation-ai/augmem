//! localagent-tiny-30m-byte : byte-level GQA decoder (10 layers, d=512, 8 heads / 2 kv, SwiGLU 1408,
//! interleaved RoPE, no qk-norm, tied embeddings, norm_eps 1e-5) + the shipped heads
//! (51-way tool head, 5-way route head, dense two-tower selector with precomputed tool matrix,
//! pointer head). Ported from the upstream PyTorch source (MIT; see THIRD_PARTY_NOTICES.md), parity vs the shipped model.onnx.
use crate::gguf::argmax;
use crate::seat::{ToolCall, ToolCallOut};
use crate::util::check_weights;
use anyhow::{anyhow, bail, Context, Result};
use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use serde_json::Value;
use std::path::Path;

pub const USER: &str = "<|user|>";
pub const ASSISTANT: &str = "<|assistant|>";

struct Blk {
    an: Tensor,
    q: Tensor,
    k: Tensor,
    v: Tensor,
    o: Tensor,
    fnrm: Tensor,
    gate: Tensor,
    up: Tensor,
    down: Tensor,
}

pub struct LocalAgent {
    emb: Tensor,
    blocks: Vec<Blk>,
    norm: Tensor,
    cos: Tensor,
    sin: Tensor,
    dev: Device,
    nh: usize,
    nkv: usize,
    hd: usize,
    eps: f32,
    // heads
    tool_w: Tensor,
    tool_b: Tensor,
    pub classes: Vec<String>,
    route_w: Tensor,
    route_b: Tensor,
    pub routes: Vec<String>,
    q_w: Tensor,
    q_b: Tensor,
    tool_matrix: Tensor,
    pub tool_names: Vec<String>,
    arg_emb: Tensor,
    start_w: Tensor,
    end_w: Tensor,
    pub ptr_args: Vec<String>,
    pub max_seq: usize,
}

fn mat(v: &Value, dev: &Device) -> Result<Tensor> {
    let rows = v.as_array().ok_or_else(|| anyhow!("not a matrix"))?;
    let r = rows.len();
    let mut flat = vec![];
    let mut c = 0;
    for row in rows {
        let a = row.as_array().ok_or_else(|| anyhow!("row"))?;
        c = a.len();
        flat.extend(a.iter().map(|x| x.as_f64().unwrap() as f32));
    }
    Ok(Tensor::from_vec(flat, (r, c), dev)?)
}
fn vecf(v: &Value, dev: &Device) -> Result<Tensor> {
    let a: Vec<f32> = v
        .as_array()
        .ok_or_else(|| anyhow!("not a vec"))?
        .iter()
        .map(|x| x.as_f64().unwrap() as f32)
        .collect();
    let n = a.len();
    Ok(Tensor::from_vec(a, n, dev)?)
}
fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn rms(x: &Tensor, w: &Tensor, eps: f32) -> Result<Tensor> {
    Ok(candle_nn::ops::rms_norm(&x.contiguous()?, w, eps)?)
}

impl LocalAgent {
    pub fn load(dir: &Path) -> Result<Self> {
        let w = dir.join("model.safetensors");
        check_weights(&w)?;
        let cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("config.json")).context("config.json")?,
        )?;
        let g = |k: &str| cfg[k].as_u64().ok_or_else(|| anyhow!("config key {k}"));
        let (d, nl, nh, nkv, ffn) = (
            g("d_model")? as usize,
            g("n_layers")? as usize,
            g("n_heads")? as usize,
            g("n_kv_heads")? as usize,
            g("ffn_hidden")? as usize,
        );
        if cfg["qk_norm"].as_bool().unwrap_or(false)
            || g("n_loops")? != 1
            || cfg["layer_types"].as_array().is_some()
        {
            bail!("only the plain dense config (no qk_norm / loops / conv layers) is ported");
        }
        let hd = d / nh;
        let theta = cfg["rope_theta"].as_f64().unwrap_or(10000.0) as f32;
        let eps = cfg["norm_eps"].as_f64().unwrap_or(1e-5) as f32;
        let max_seq = g("max_seq_len")? as usize;
        let dev = Device::Cpu;
        let vb = unsafe { VarBuilder::from_mmaped_safetensors(&[&w], DType::F32, &dev)? };
        let emb = vb.get((256, d), "embed.weight")?;
        let norm = vb.get(d, "norm.weight")?;
        let mut blocks = vec![];
        for i in 0..nl {
            let b = vb.pp(format!("blocks.{i}"));
            blocks.push(Blk {
                an: b.get(d, "attn_norm.weight")?,
                q: b.get((nh * hd, d), "attn.q.weight")?,
                k: b.get((nkv * hd, d), "attn.k.weight")?,
                v: b.get((nkv * hd, d), "attn.v.weight")?,
                o: b.get((d, nh * hd), "attn.o.weight")?,
                fnrm: b.get(d, "ffn_norm.weight")?,
                gate: b.get((ffn, d), "ffn.gate.weight")?,
                up: b.get((ffn, d), "ffn.up.weight")?,
                down: b.get((d, ffn), "ffn.down.weight")?,
            });
        }
        let half = hd / 2;
        let th: Vec<f32> = (0..half)
            .map(|i| 1.0 / theta.powf(2.0 * i as f32 / hd as f32))
            .collect();
        let th = Tensor::new(th.as_slice(), &dev)?.reshape((1, half))?;
        let pos = Tensor::arange(0u32, max_seq as u32, &dev)?
            .to_dtype(DType::F32)?
            .reshape((max_seq, 1))?;
        let fr = pos.matmul(&th)?;
        let heads: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("heads.json")).context("heads.json")?,
        )?;
        let disp: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("dispatch_heads.json"))
                .context("dispatch_heads.json")?,
        )?;
        let th_ = &heads["tool_head"];
        let rh = &disp["route_head"];
        let ds = &disp["dense_selector"];
        let ph = &heads["pointer_head"];
        Ok(Self {
            emb,
            blocks,
            norm,
            cos: fr.cos()?,
            sin: fr.sin()?,
            dev: dev.clone(),
            nh,
            nkv,
            hd,
            eps,
            tool_w: mat(&th_["weight"], &dev)?,
            tool_b: vecf(&th_["bias"], &dev)?,
            classes: strs(&th_["classes"]),
            route_w: mat(&rh["weight"], &dev)?,
            route_b: vecf(&rh["bias"], &dev)?,
            routes: strs(&rh["routes"]),
            q_w: mat(&ds["q_proj_weight"], &dev)?,
            q_b: vecf(&ds["q_proj_bias"], &dev)?,
            tool_matrix: mat(&ds["tool_matrix"], &dev)?,
            tool_names: strs(&ds["tool_names"]),
            arg_emb: mat(&ph["arg_emb"], &dev)?,
            start_w: mat(&ph["start_W"], &dev)?,
            end_w: mat(&ph["end_W"], &dev)?,
            ptr_args: strs(&ph["args"]),
            max_seq,
        })
    }

    pub fn load_default() -> Result<Self> {
        Self::load(&crate::util::models_root().join("localagent-tiny-30m-byte"))
    }

    pub fn frame(prompt: &str) -> Vec<u32> {
        format!("{USER}{prompt}{ASSISTANT}")
            .bytes()
            .map(|b| b as u32)
            .collect()
    }

    fn rope(&self, x: &Tensor) -> Result<Tensor> {
        let s = x.dim(2)?;
        let cos = self.cos.narrow(0, 0, s)?;
        let sin = self.sin.narrow(0, 0, s)?;
        Ok(candle_nn::rotary_emb::rope_i(&x.contiguous()?, &cos, &sin)?)
    }

    /// Full-sequence causal forward. Returns (post-final-norm features (T,d), logits of last position (256)).
    pub fn forward(&self, ids: &[u32]) -> Result<(Tensor, Vec<f32>)> {
        let t = ids.len();
        if t == 0 || t > self.max_seq {
            bail!("sequence length {} outside 1..={}", t, self.max_seq);
        }
        let it = Tensor::from_slice(ids, t, &self.dev)?;
        let mut x = self.emb.index_select(&it, 0)?.unsqueeze(0)?;
        let mask: Vec<f32> = (0..t)
            .flat_map(|i| (0..t).map(move |j| if j > i { f32::NEG_INFINITY } else { 0.0 }))
            .collect();
        let mask = Tensor::from_vec(mask, (1, 1, t, t), &self.dev)?;
        let (nh, nkv, hd) = (self.nh, self.nkv, self.hd);
        for b in &self.blocks {
            let h = rms(&x, &b.an, self.eps)?;
            let q = h
                .broadcast_matmul(&b.q.t()?)?
                .reshape((1, t, nh, hd))?
                .transpose(1, 2)?;
            let k = h
                .broadcast_matmul(&b.k.t()?)?
                .reshape((1, t, nkv, hd))?
                .transpose(1, 2)?;
            let v = h
                .broadcast_matmul(&b.v.t()?)?
                .reshape((1, t, nkv, hd))?
                .transpose(1, 2)?;
            let (q, k) = (self.rope(&q)?, self.rope(&k)?);
            let rep = nh / nkv;
            let rk = |z: &Tensor| -> Result<Tensor> {
                Ok(z.unsqueeze(2)?
                    .expand((1, nkv, rep, t, hd))?
                    .reshape((1, nh, t, hd))?
                    .contiguous()?)
            };
            let (k, v) = (rk(&k)?, rk(&v)?);
            let att =
                (q.contiguous()?.matmul(&k.transpose(2, 3)?.contiguous()?)? / (hd as f64).sqrt())?;
            let att = candle_nn::ops::softmax_last_dim(&att.broadcast_add(&mask)?)?;
            let y = att.matmul(&v)?.transpose(1, 2)?.reshape((1, t, nh * hd))?;
            x = (x + y.broadcast_matmul(&b.o.t()?)?)?;
            let h = rms(&x, &b.fnrm, self.eps)?;
            let g = candle_nn::ops::silu(&h.broadcast_matmul(&b.gate.t()?)?)?;
            let u = h.broadcast_matmul(&b.up.t()?)?;
            x = (x + (g * u)?.broadcast_matmul(&b.down.t()?)?)?;
        }
        let feats = rms(&x, &self.norm, self.eps)?.squeeze(0)?; // (T,d)
        let last = feats.narrow(0, t - 1, 1)?;
        let lg = last
            .matmul(&self.emb.t()?)?
            .flatten_all()?
            .to_vec1::<f32>()?;
        Ok((feats, lg))
    }

    fn last_feat(feats: &Tensor) -> Result<Tensor> {
        let t = feats.dim(0)?;
        Ok(feats.narrow(0, t - 1, 1)?.squeeze(0)?)
    }

    fn lin(x: &Tensor, w: &Tensor, b: &Tensor) -> Result<Vec<f32>> {
        Ok(x.unsqueeze(0)?
            .matmul(&w.t()?)?
            .squeeze(0)?
            .broadcast_add(b)?
            .to_vec1::<f32>()?)
    }

    pub fn tool_class(&self, feats: &Tensor) -> Result<usize> {
        Ok(argmax(&Self::lin(
            &Self::last_feat(feats)?,
            &self.tool_w,
            &self.tool_b,
        )?) as usize)
    }
    pub fn route(&self, feats: &Tensor) -> Result<usize> {
        Ok(argmax(&Self::lin(
            &Self::last_feat(feats)?,
            &self.route_w,
            &self.route_b,
        )?) as usize)
    }
    /// dense two-tower selector scores (cosine) over the 50 shipped tools
    pub fn selector_scores(&self, feats: &Tensor) -> Result<Vec<f32>> {
        let q = Self::lin(&Self::last_feat(feats)?, &self.q_w, &self.q_b)?;
        let n: f32 = q.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
        let qn = Tensor::from_vec(
            q.iter().map(|x| x / n).collect::<Vec<_>>(),
            q.len(),
            &self.dev,
        )?;
        Ok(self
            .tool_matrix
            .matmul(&qn.unsqueeze(1)?)?
            .flatten_all()?
            .to_vec1::<f32>()?)
    }
    /// pointer head: (start, end) token span (inclusive) for argument `arg`
    pub fn pointer_span(&self, feats: &Tensor, arg: &str) -> Result<(usize, usize)> {
        let ai = self
            .ptr_args
            .iter()
            .position(|a| a == arg)
            .ok_or_else(|| anyhow!("unknown pointer arg {arg}"))?;
        let q = self.arg_emb.narrow(0, ai, 1)?.squeeze(0)?;
        let sv = self.start_w.matmul(&q.unsqueeze(1)?)?; // (d,1)
        let ev = self.end_w.matmul(&q.unsqueeze(1)?)?;
        let s: Vec<f32> = feats.matmul(&sv)?.flatten_all()?.to_vec1()?;
        let mut e: Vec<f32> = feats.matmul(&ev)?.flatten_all()?.to_vec1()?;
        let st = argmax(&s) as usize;
        for x in e.iter_mut().take(st) {
            *x = -1e9;
        }
        Ok((st, argmax(&e) as usize))
    }

    /// Greedy byte generation (no cache; the model is 28M params). Stops at byte 0.
    pub fn generate_bytes(&self, ids: &[u32], max_new: usize) -> Result<Vec<u32>> {
        let mut cur = ids.to_vec();
        let mut out = vec![];
        for _ in 0..max_new {
            if cur.len() >= self.max_seq {
                break;
            }
            let (_, lg) = self.forward(&cur)?;
            let t = argmax(&lg);
            if t == 0 {
                break;
            }
            out.push(t);
            cur.push(t);
        }
        Ok(out)
    }
}

impl ToolCall for LocalAgent {
    /// route -> dense selector picks the tool -> pointer head copies the `query`-style argument span
    fn call(&mut self, prompt: &str) -> Result<ToolCallOut> {
        let ids = Self::frame(prompt);
        let (feats, _) = self.forward(&ids)?;
        let sc = self.selector_scores(&feats)?;
        let tool = self.tool_names[argmax(&sc) as usize].clone();
        let (s, e) = self.pointer_span(&feats, "query")?;
        let bytes: Vec<u8> = ids[s..=e.min(ids.len() - 1)]
            .iter()
            .map(|&b| b as u8)
            .collect();
        Ok(ToolCallOut {
            tool,
            args: String::from_utf8_lossy(&bytes).to_string(),
        })
    }
}
