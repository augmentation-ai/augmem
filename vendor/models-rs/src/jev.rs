//! open-jev-deberta-v3-large : second judge. DeBERTa-v3-large backbone (candle debertav2) + the
//! span-pooling matching head (port of typed_decisions.encoder.DecisionEncoder, pool="span"; Apache-2.0, see THIRD_PARTY_NOTICES.md).
//!
//! Input layout: [CLS] [STATE] state.. ( [Q] instr.. ([OPT] opt..)* )* [SEP]
//! logit_j = MLP([q ; o ; q*o]) with q,o = mean of the question-text / option-text token hidden states.
use crate::rerank::{load_deberta_config, load_tokenizer};
use crate::util::{check_weights, softmax};
use anyhow::{anyhow, bail, Context, Result};
use candle_core::{DType, Device, Tensor};
use candle_nn::{Linear, Module, VarBuilder};
use candle_transformers::models::debertav2::DebertaV2Model;
use serde::Deserialize;
use std::path::Path;
use tokenizers::Tokenizer;

#[derive(Debug, Clone, Deserialize)]
pub struct JevConfig {
    pub pool: String,
    pub temperature: f64,
    pub max_state_tokens: usize,
    pub max_len: usize,
    pub hidden: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Choice,
    Score,
    Noul,
}

#[derive(Debug, Clone)]
pub struct Question {
    pub kind: Kind,
    pub instructions: String,
    pub options: Vec<String>,
}

impl Question {
    pub fn choice(instr: &str, opts: &[&str]) -> Self {
        Self {
            kind: Kind::Choice,
            instructions: instr.into(),
            options: opts.iter().map(|s| s.to_string()).collect(),
        }
    }
    pub fn score(instr: &str, opts: &[&str]) -> Self {
        Self {
            kind: Kind::Score,
            instructions: instr.into(),
            options: opts.iter().map(|s| s.to_string()).collect(),
        }
    }
    pub fn noul(instr: &str) -> Self {
        Self {
            kind: Kind::Noul,
            instructions: instr.into(),
            options: vec!["no".into(), "yes".into()],
        }
    }
    pub fn validate(&self) -> Result<()> {
        match self.kind {
            Kind::Choice if !(2..=255).contains(&self.options.len()) => {
                bail!("choice takes 2..255 options")
            }
            Kind::Score if !(2..=10).contains(&self.options.len()) => {
                bail!("score takes 2..10 ordered levels")
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Answer {
    pub kind: Kind,
    /// argmax option index (Choice) / argmax (Score) / 1 if p(yes)>=0.5 (Noul)
    pub pick: usize,
    pub probs: Vec<f32>,
    pub confidence: f32,
    /// Score: expected level index; Noul: p(yes); Choice: p of the pick
    pub value: f32,
}

pub struct OpenJev {
    bb: DebertaV2Model,
    l1: Linear,
    l2: Linear,
    tok: Tokenizer,
    pub cfg: JevConfig,
    dev: Device,
    cls: u32,
    sep: u32,
    m_state: u32,
    m_q: u32,
    m_opt: u32,
}

struct Enc {
    ids: Vec<u32>,
    /// (slot, start, end) token ranges. slot = qi*OM+oi for option text; OM + qi... see below
    q_spans: Vec<(usize, usize)>,
    o_spans: Vec<Vec<(usize, usize)>>,
}

impl OpenJev {
    pub fn load(dir: &Path) -> Result<Self> {
        let w = dir.join("model.safetensors");
        let hw = dir.join("head.safetensors");
        check_weights(&w)?;
        check_weights(&hw)?;
        let cfg: JevConfig = serde_json::from_str(
            &std::fs::read_to_string(dir.join("open_jev_config.json"))
                .context("open_jev_config.json")?,
        )?;
        if cfg.pool != "span" {
            bail!("only pool=span is ported (config says {})", cfg.pool);
        }
        let dcfg = load_deberta_config(&dir.join("config.json"))?;
        let dev = Device::Cpu;
        let vb = unsafe { VarBuilder::from_mmaped_safetensors(&[&w], DType::F32, &dev)? };
        let bb = DebertaV2Model::load(vb, &dcfg).context("open-jev backbone")?;
        let hvb = unsafe { VarBuilder::from_mmaped_safetensors(&[&hw], DType::F32, &dev)? };
        let h = cfg.hidden;
        let l1 = candle_nn::linear(3 * h, h, hvb.pp("0"))?;
        let l2 = candle_nn::linear(h, 1, hvb.pp("2"))?;
        let tok = load_tokenizer(&dir.join("tokenizer.json"), 1 << 20)?;
        let id = |t: &str| {
            tok.token_to_id(t)
                .ok_or_else(|| anyhow!("token {} missing", t))
        };
        Ok(Self {
            cls: id("[CLS]")?,
            sep: id("[SEP]")?,
            m_state: id("[STATE]")?,
            m_q: id("[Q]")?,
            m_opt: id("[OPT]")?,
            bb,
            l1,
            l2,
            tok,
            cfg,
            dev,
        })
    }

    pub fn load_default() -> Result<Self> {
        Self::load(&crate::util::jev_dir()?)
    }

    fn text_ids(&self, t: &str) -> Result<Vec<u32>> {
        Ok(self
            .tok
            .encode(t, false)
            .map_err(|e| anyhow!("{}", e))?
            .get_ids()
            .to_vec())
    }

    fn encode(&self, state: &str, qs: &[Question]) -> Result<Enc> {
        let mut st = self.text_ids(state)?;
        st.truncate(self.cfg.max_state_tokens);
        let mut ids = vec![self.cls, self.m_state];
        ids.extend(st);
        let mut q_spans = vec![];
        let mut o_spans = vec![];
        for q in qs {
            q.validate()?;
            let t = self.text_ids(&q.instructions)?;
            q_spans.push((ids.len() + 1, ids.len() + 1 + t.len()));
            ids.push(self.m_q);
            ids.extend(t);
            let mut os = vec![];
            for o in &q.options {
                let t = self.text_ids(o)?;
                os.push((ids.len() + 1, ids.len() + 1 + t.len()));
                ids.push(self.m_opt);
                ids.extend(t);
            }
            o_spans.push(os);
        }
        ids.push(self.sep);
        if ids.len() > self.cfg.max_len {
            bail!(
                "sequence {} > max_len {}: state + {} questions",
                ids.len(),
                self.cfg.max_len,
                qs.len()
            );
        }
        Ok(Enc {
            ids,
            q_spans,
            o_spans,
        })
    }

    pub fn token_ids(&self, state: &str, qs: &[Question]) -> Result<Vec<u32>> {
        Ok(self.encode(state, qs)?.ids)
    }

    fn mean_rows(h: &Tensor, s: usize, e: usize) -> Result<Tensor> {
        // empty span -> zeros (python: sum 0 / clamp(cnt,1))
        if e <= s {
            return Ok(Tensor::zeros(h.dim(1)?, DType::F32, h.device())?);
        }
        Ok(h.narrow(0, s, e - s)?.mean(0)?)
    }

    /// Raw logits per question (pre-temperature), one Vec<f32> per question.
    pub fn logits(&self, state: &str, qs: &[Question]) -> Result<Vec<Vec<f32>>> {
        if qs.is_empty() {
            return Ok(vec![]);
        }
        let enc = self.encode(state, qs)?;
        let n = enc.ids.len();
        let input = Tensor::from_slice(&enc.ids, (1, n), &self.dev)?;
        let mask = Tensor::ones((1, n), DType::I64, &self.dev)?;
        let tt = Tensor::zeros((1, n), DType::U32, &self.dev)?;
        let h = self.bb.forward(&input, Some(tt), Some(mask))?.squeeze(0)?; // (L,H)
        let mut rows: Vec<Tensor> = vec![];
        let mut counts = vec![];
        for (qi, q) in qs.iter().enumerate() {
            let (qs_, qe) = enc.q_spans[qi];
            let qv = Self::mean_rows(&h, qs_, qe)?;
            for oi in 0..q.options.len() {
                let (os, oe) = enc.o_spans[qi][oi];
                let ov = Self::mean_rows(&h, os, oe)?;
                rows.push(Tensor::cat(&[&qv, &ov, &(&qv * &ov)?], 0)?);
            }
            counts.push(q.options.len());
        }
        let g = Tensor::stack(&rows, 0)?; // (N, 3H)
        let x = self.l1.forward(&g)?.gelu_erf()?;
        let lg = self.l2.forward(&x)?.squeeze(1)?.to_vec1::<f32>()?;
        let mut out = vec![];
        let mut at = 0;
        for c in counts {
            out.push(lg[at..at + c].to_vec());
            at += c;
        }
        Ok(out)
    }

    pub fn decide(&self, state: &str, qs: &[Question]) -> Result<Vec<Answer>> {
        let lg = self.logits(state, qs)?;
        let t = self.cfg.temperature as f32;
        Ok(qs
            .iter()
            .zip(lg)
            .map(|(q, l)| {
                let scaled: Vec<f32> = l.iter().map(|x| x / t).collect();
                let p = softmax(&scaled);
                let (k, pk) =
                    p.iter()
                        .enumerate()
                        .fold((0, f32::MIN), |a, (i, &v)| if v > a.1 { (i, v) } else { a });
                let value = match q.kind {
                    Kind::Choice => pk,
                    Kind::Score => p.iter().enumerate().map(|(i, v)| i as f32 * v).sum(),
                    Kind::Noul => p[1],
                };
                Answer {
                    kind: q.kind.clone(),
                    pick: k,
                    probs: p,
                    confidence: pk,
                    value,
                }
            })
            .collect())
    }
}
