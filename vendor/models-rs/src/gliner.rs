//! GLiNER small v2.1 : DeBERTa-v3-small backbone (candle debertav2) + projection + biLSTM + span head,
//! ported from gliner 0.2.29 (Apache-2.0, see THIRD_PARTY_NOTICES.md; span_mode=markerV0, subtoken_pooling=first, max_width=12, hidden=512).
//!
//! Pipeline (inference, batch of 1):
//!   words = regex \w+(?:[-_]\w+)*|\S   ;   prompt = [ENT] label_1 [ENT] label_2 ... [SEP]
//!   subword-tokenize (prompt + words) as pre-tokenized input, take first-subtoken of each word
//!   token_embeds = projection(deberta(ids)) ; prompts = embeds at [ENT] ; words = embeds at word starts
//!   words -> biLSTM -> span_rep(start/end MLPs, relu, out MLP) ; scores = span_rep . prompt_rep_layer(prompts)
//!   prob = sigmoid(score) > threshold ; greedy flat (non-overlapping) decode.
use crate::rerank::{load_deberta_config, load_tokenizer};
use crate::seat::{EntitySpan, Spans};
use crate::util::{check_weights, sigmoid};
use anyhow::{anyhow, bail, Context, Result};
use candle_core::{DType, Device, Tensor};
use candle_nn::{Linear, Module, VarBuilder};
use candle_transformers::models::debertav2::DebertaV2Model;
use std::path::Path;
use tokenizers::Tokenizer;

pub const MAX_WIDTH: usize = 12;
pub const MAX_WORDS: usize = 384;

struct Mlp {
    a: Linear,
    b: Linear,
}
impl Mlp {
    fn load(vb: VarBuilder, i: usize, mid: usize, o: usize) -> Result<Self> {
        Ok(Self {
            a: candle_nn::linear(i, mid, vb.pp("0"))?,
            b: candle_nn::linear(mid, o, vb.pp("3"))?,
        })
    }
    fn fwd(&self, x: &Tensor) -> Result<Tensor> {
        Ok(self.b.forward(&self.a.forward(x)?.relu()?)?)
    }
}

struct LstmDir {
    w_ih: Tensor,   // (4H, in)
    b: Vec<f32>,    // b_ih + b_hh
    w_hh: Vec<f32>, // (4H, H) row-major
}

pub struct Gliner {
    bb: DebertaV2Model,
    proj: Linear,
    fwd: LstmDir,
    bwd: LstmDir,
    start: Mlp,
    end: Mlp,
    out: Mlp,
    prompt: Mlp,
    tok: Tokenizer,
    dev: Device,
    ent_id: u32,
    pub hidden: usize,
}

pub struct Prepared {
    pub words: Vec<String>,
    pub starts: Vec<usize>,
    pub ends: Vec<usize>,
    pub ids: Vec<u32>,
    pub words_mask: Vec<usize>,
}

pub fn split_words(text: &str) -> Vec<(String, usize, usize)> {
    // \w+(?:[-_]\w+)*|\S (python re, unicode); '_' is already \w so `[-_]` only adds '-'
    let re = regex::Regex::new(r"\w+(?:[-_]\w+)*|\S").unwrap();
    re.find_iter(text)
        .map(|m| (m.as_str().to_string(), m.start(), m.end()))
        .collect()
}

fn lstm_dir(vb: &VarBuilder, suffix: &str, dev: &Device) -> Result<LstmDir> {
    let w_ih = vb.get((1024, 512), &format!("weight_ih_l0{}", suffix))?;
    let w_hh = vb.get((1024, 256), &format!("weight_hh_l0{}", suffix))?;
    let b_ih = vb.get(1024, &format!("bias_ih_l0{}", suffix))?;
    let b_hh = vb.get(1024, &format!("bias_hh_l0{}", suffix))?;
    let b = (b_ih + b_hh)?.to_vec1::<f32>()?;
    let _ = dev;
    Ok(LstmDir {
        w_ih,
        b,
        w_hh: w_hh.flatten_all()?.to_vec1::<f32>()?,
    })
}

impl LstmDir {
    /// x: (W, 512) -> (W, 256). `rev` runs the sequence backwards (output stays in position order).
    fn run(&self, x: &Tensor, rev: bool) -> Result<Vec<f32>> {
        let w = x.dim(0)?;
        let h = 256usize;
        let pre = x.matmul(&self.w_ih.t()?)?.to_vec2::<f32>()?; // (W, 1024)
        let mut out = vec![0f32; w * h];
        let mut hs = vec![0f32; h];
        let mut cs = vec![0f32; h];
        let mut g = vec![0f32; 4 * h];
        for step in 0..w {
            let t = if rev { w - 1 - step } else { step };
            for r in 0..4 * h {
                let row = &self.w_hh[r * h..(r + 1) * h];
                let mut acc = pre[t][r] + self.b[r];
                for k in 0..h {
                    acc += row[k] * hs[k];
                }
                g[r] = acc;
            }
            for k in 0..h {
                let i = sigmoid(g[k]);
                let f = sigmoid(g[h + k]);
                let gg = g[2 * h + k].tanh();
                let o = sigmoid(g[3 * h + k]);
                cs[k] = f * cs[k] + i * gg;
                hs[k] = o * cs[k].tanh();
            }
            out[t * h..(t + 1) * h].copy_from_slice(&hs);
        }
        Ok(out)
    }
}

impl Gliner {
    /// weights = pytorch_model.bin ; config = deberta config with the model's vocab (128004) ; tokenizer.json
    pub fn load(weights: &Path, config: &Path, tokenizer: &Path) -> Result<Self> {
        check_weights(weights)?;
        let cfg = load_deberta_config(config)?;
        let dev = Device::Cpu;
        let vb = VarBuilder::from_pth(weights, DType::F32, &dev)
            .with_context(|| format!("gliner weights {:?}", weights))?;
        let bb = DebertaV2Model::load(vb.pp("token_rep_layer.bert_layer.model"), &cfg)
            .context("gliner backbone")?;
        let proj = candle_nn::linear(cfg.hidden_size, 512, vb.pp("token_rep_layer.projection"))?;
        let rnn = vb.pp("rnn.lstm");
        let fwd = lstm_dir(&rnn, "", &dev)?;
        let bwd = lstm_dir(&rnn, "_reverse", &dev)?;
        let sp = vb.pp("span_rep_layer.span_rep_layer");
        let start = Mlp::load(sp.pp("project_start"), 512, 2048, 512)?;
        let end = Mlp::load(sp.pp("project_end"), 512, 2048, 512)?;
        let out = Mlp::load(sp.pp("out_project"), 1024, 2048, 512)?;
        let prompt = Mlp::load(vb.pp("prompt_rep_layer"), 512, 2048, 512)?;
        let tok = load_tokenizer(tokenizer, 512)?;
        let ent_id = tok
            .token_to_id("<<ENT>>")
            .ok_or_else(|| anyhow!("<<ENT>> missing from tokenizer"))?;
        Ok(Self {
            bb,
            proj,
            fwd,
            bwd,
            start,
            end,
            out,
            prompt,
            tok,
            dev,
            ent_id,
            hidden: 512,
        })
    }

    pub fn load_default() -> Result<Self> {
        let root = crate::util::models_root().join("gliner-small-v2.1");
        let cr = crate::util::crate_root().join("configs/gliner");
        Self::load(
            &root.join("pytorch_model.bin"),
            &cr.join("config.json"),
            &cr.join("tokenizer.json"),
        )
    }

    pub fn prepare(&self, text: &str, labels: &[String]) -> Result<Prepared> {
        let mut sw = split_words(text);
        sw.truncate(MAX_WORDS);
        let words: Vec<String> = sw.iter().map(|x| x.0.clone()).collect();
        let mut prompt: Vec<String> = vec![];
        for l in labels {
            prompt.push("<<ENT>>".into());
            if !l.is_empty() {
                prompt.push(l.clone());
            }
        }
        prompt.push("<<SEP>>".into());
        let plen = prompt.len();
        let mut all: Vec<&str> = prompt.iter().map(|s| s.as_str()).collect();
        all.extend(words.iter().map(|s| s.as_str()));
        let enc = self.tok.encode(all, true).map_err(|e| anyhow!("{}", e))?;
        let wids = enc.get_word_ids();
        let mut mask = vec![];
        let mut prev: Option<u32> = None;
        let mut seen = 0usize;
        for wid in wids.iter() {
            match wid {
                None => mask.push(0),
                Some(w) => {
                    let first = prev != Some(*w);
                    if first {
                        seen += 1;
                    }
                    if seen <= plen || !first {
                        mask.push(0)
                    } else {
                        mask.push(seen - plen)
                    }
                }
            }
            prev = *wid;
        }
        Ok(Prepared {
            words,
            starts: sw.iter().map(|x| x.1).collect(),
            ends: sw.iter().map(|x| x.2).collect(),
            ids: enc.get_ids().to_vec(),
            words_mask: mask,
        })
    }

    /// Raw span logits as a flat Vec laid out [word][width][label], plus (W, labels).
    pub fn logits(&self, text: &str, labels: &[String]) -> Result<(Vec<f32>, usize, usize)> {
        if labels.is_empty() {
            bail!("no labels");
        }
        let p = self.prepare(text, labels)?;
        let w = p.words.len();
        if w == 0 {
            return Ok((vec![], 0, labels.len()));
        }
        let n = p.ids.len();
        let input = Tensor::from_slice(&p.ids, (1, n), &self.dev)?;
        let mask = Tensor::ones((1, n), DType::I64, &self.dev)?;
        let tt = Tensor::zeros((1, n), DType::U32, &self.dev)?;
        let h = self.bb.forward(&input, Some(tt), Some(mask))?;
        let h = self.proj.forward(&h)?.squeeze(0)?; // (L, 512)
                                                    // prompt embeddings at [ENT]
        let ent_pos: Vec<u32> = p
            .ids
            .iter()
            .enumerate()
            .filter(|(_, &i)| i == self.ent_id)
            .map(|(k, _)| k as u32)
            .collect();
        if ent_pos.len() != labels.len() {
            bail!(
                "expected {} [ENT] tokens, found {}",
                labels.len(),
                ent_pos.len()
            );
        }
        let ent_idx = Tensor::from_slice(&ent_pos, ent_pos.len(), &self.dev)?;
        let prompts = self.prompt.fwd(&h.index_select(&ent_idx, 0)?)?; // (C,512)
                                                                       // word embeddings: first subtoken positions in word order
        let mut wpos = vec![u32::MAX; w];
        for (k, &m) in p.words_mask.iter().enumerate() {
            if m >= 1 && m <= w && wpos[m - 1] == u32::MAX {
                wpos[m - 1] = k as u32;
            }
        }
        if wpos.iter().any(|&x| x == u32::MAX) {
            // words dropped by truncation (>512 subtokens): shrink W to the kept prefix
            let keep = wpos.iter().position(|&x| x == u32::MAX).unwrap();
            wpos.truncate(keep);
        }
        let w = wpos.len();
        if w == 0 {
            return Ok((vec![], 0, labels.len()));
        }
        let widx = Tensor::from_slice(&wpos, w, &self.dev)?;
        let words = h.index_select(&widx, 0)?; // (W,512)
                                               // biLSTM
        let f = self.fwd.run(&words, false)?;
        let b = self.bwd.run(&words, true)?;
        let mut cat = vec![0f32; w * 512];
        for t in 0..w {
            cat[t * 512..t * 512 + 256].copy_from_slice(&f[t * 256..(t + 1) * 256]);
            cat[t * 512 + 256..(t + 1) * 512].copy_from_slice(&b[t * 256..(t + 1) * 256]);
        }
        let hw = Tensor::from_vec(cat, (w, 512), &self.dev)?;
        let s_rep = self.start.fwd(&hw)?; // (W,512)
        let e_rep = self.end.fwd(&hw)?;
        // span list: every (s, k) with s+k < W
        let mut si = vec![];
        let mut ei = vec![];
        let mut slots = vec![];
        for s in 0..w {
            for k in 0..MAX_WIDTH {
                if s + k < w {
                    si.push(s as u32);
                    ei.push((s + k) as u32);
                    slots.push(s * MAX_WIDTH + k);
                }
            }
        }
        let si_t = Tensor::from_slice(&si, si.len(), &self.dev)?;
        let ei_t = Tensor::from_slice(&ei, ei.len(), &self.dev)?;
        let cat2 = Tensor::cat(
            &[
                &s_rep.index_select(&si_t, 0)?,
                &e_rep.index_select(&ei_t, 0)?,
            ],
            1,
        )?
        .relu()?;
        let span_rep = self.out.fwd(&cat2)?; // (S,512)
        let scores = span_rep.matmul(&prompts.t()?)?.to_vec2::<f32>()?; // (S,C)
        let c = labels.len();
        let mut flat = vec![f32::NEG_INFINITY; w * MAX_WIDTH * c];
        for (row, slot) in slots.iter().enumerate() {
            for ci in 0..c {
                flat[slot * c + ci] = scores[row][ci];
            }
        }
        Ok((flat, w, c))
    }
}

impl Spans for Gliner {
    fn spans(&self, text: &str, labels: &[String], threshold: f32) -> Result<Vec<EntitySpan>> {
        let prep = self.prepare(text, labels)?;
        let (flat, w, c) = self.logits(text, labels)?;
        let mut cands: Vec<(usize, usize, usize, f32)> = vec![]; // (start, width, class, prob) in row-major order
        for s in 0..w {
            for k in 0..MAX_WIDTH {
                if s + k + 1 > w {
                    continue;
                }
                for ci in 0..c {
                    let pr = sigmoid(flat[(s * MAX_WIDTH + k) * c + ci]);
                    if pr > threshold {
                        cands.push((s, k, ci, pr));
                    }
                }
            }
        }
        // greedy, flat NER, single label: sort by prob desc (stable), keep non-overlapping
        cands.sort_by(|a, b| b.3.partial_cmp(&a.3).unwrap_or(std::cmp::Ordering::Equal));
        let mut kept: Vec<(usize, usize, usize, f32)> = vec![];
        for cd in cands {
            let (s, k, _, _) = cd;
            let e = s + k;
            let clash = kept.iter().any(|&(s2, k2, _, _)| {
                let e2 = s2 + k2;
                if s == s2 && e == e2 {
                    return true;
                }
                !(s > e2 || s2 > e)
            });
            if !clash {
                kept.push(cd);
            }
        }
        kept.sort_by_key(|x| x.0);
        Ok(kept
            .into_iter()
            .map(|(s, k, ci, pr)| {
                let e = s + k;
                let (cs, ce) = (prep.starts[s], prep.ends[e]);
                EntitySpan {
                    start_word: s,
                    end_word: e,
                    start: cs,
                    end: ce,
                    label: labels[ci].clone(),
                    score: pr,
                    text: text[cs..ce].to_string(),
                }
            })
            .collect())
    }
}
