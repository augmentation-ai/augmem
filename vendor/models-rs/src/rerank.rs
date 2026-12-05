//! mxbai-rerank-large-v1 : DeBERTa-v3-large cross-encoder -> candle debertav2 + context pooler + classifier.
//! Weights are F16 on disk; loaded as F32 (candle converts on load).
use crate::seat::Score;
use crate::util::check_weights;
use anyhow::{anyhow, Context, Result};
use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::debertav2::{Config, DebertaV2SeqClassificationModel};
use std::path::Path;
use tokenizers::{Tokenizer, TruncationDirection, TruncationParams, TruncationStrategy};

pub struct Reranker {
    model: DebertaV2SeqClassificationModel,
    tok: Tokenizer,
    dev: Device,
    pub max_len: usize,
}

/// Load a DeBERTa-v2 `Config` from an HF config.json.
pub fn load_deberta_config(p: &Path) -> Result<Config> {
    let s = std::fs::read_to_string(p).with_context(|| format!("config missing: {:?}", p))?;
    serde_json::from_str(&s).with_context(|| format!("bad deberta config: {:?}", p))
}

pub fn load_tokenizer(p: &Path, max_len: usize) -> Result<Tokenizer> {
    let mut tok = Tokenizer::from_file(p).map_err(|e| anyhow!("tokenizer {:?}: {}", p, e))?;
    tok.with_truncation(Some(TruncationParams {
        max_length: max_len,
        strategy: TruncationStrategy::LongestFirst,
        stride: 0,
        direction: TruncationDirection::Right,
    }))
    .map_err(|e| anyhow!("{}", e))?;
    tok.with_padding(None);
    Ok(tok)
}

impl Reranker {
    pub fn load(weights: &Path, config: &Path, tokenizer: &Path) -> Result<Self> {
        check_weights(weights)?;
        let cfg = load_deberta_config(config)?;
        let dev = Device::Cpu;
        let vb = unsafe { VarBuilder::from_mmaped_safetensors(&[weights], DType::F32, &dev)? };
        let model = DebertaV2SeqClassificationModel::load(vb.pp("deberta"), &cfg, None)
            .with_context(|| format!("mxbai load from {:?}", weights))?;
        let max_len = 512;
        Ok(Self {
            model,
            tok: load_tokenizer(tokenizer, max_len)?,
            dev,
            max_len,
        })
    }

    /// Default on-disk layout.
    pub fn load_default() -> Result<Self> {
        let root = crate::util::models_root().join("mxbai-rerank-large-v1");
        let cr = crate::util::crate_root().join("configs/mxbai");
        Self::load(
            &root.join("model.safetensors"),
            &cr.join("config.json"),
            &cr.join("tokenizer.json"),
        )
    }

    pub fn pair_ids(&self, q: &str, p: &str) -> Result<Vec<u32>> {
        let enc = self
            .tok
            .encode((q, p), true)
            .map_err(|e| anyhow!("{}", e))?;
        Ok(enc.get_ids().to_vec())
    }

    pub fn score_ids(&self, ids: &[u32]) -> Result<f32> {
        let n = ids.len();
        let input = Tensor::from_slice(ids, (1, n), &self.dev)?;
        let mask = Tensor::ones((1, n), DType::I64, &self.dev)?;
        let tt = Tensor::zeros((1, n), DType::U32, &self.dev)?;
        let out = self.model.forward(&input, Some(tt), Some(mask))?;
        Ok(out.flatten_all()?.to_vec1::<f32>()?[0])
    }
}

impl Score for Reranker {
    fn score(&self, query: &str, passage: &str) -> Result<f32> {
        let ids = self.pair_ids(query, passage)?;
        self.score_ids(&ids)
    }
}
