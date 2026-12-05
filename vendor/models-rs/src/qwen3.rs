//! Qwen3-0.6B (safetensors) text-generation seat. Thin seat over candle-transformers' qwen3 (bf16 weights -> f32).
use crate::gguf::argmax;
use crate::seat::Generate;
use crate::util::check_weights;
use anyhow::{anyhow, Context, Result};
use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::qwen3::{Config, ModelForCausalLM};
use std::path::Path;
use tokenizers::Tokenizer;

pub struct Qwen3 {
    model: ModelForCausalLM,
    pub tok: Tokenizer,
    dev: Device,
    pub eos: Vec<u32>,
}

impl Qwen3 {
    pub fn load(dir: &Path) -> Result<Self> {
        let w = dir.join("model.safetensors");
        check_weights(&w)?;
        let cfg: Config = serde_json::from_str(
            &std::fs::read_to_string(dir.join("config.json")).context("qwen3 config.json")?,
        )?;
        let dev = Device::Cpu;
        let vb = unsafe { VarBuilder::from_mmaped_safetensors(&[&w], DType::F32, &dev)? };
        let model = ModelForCausalLM::new(&cfg, vb).context("qwen3 load")?;
        let tok = Tokenizer::from_file(dir.join("tokenizer.json")).map_err(|e| anyhow!("{}", e))?;
        // <|im_end|> 151645, <|endoftext|> 151643
        Ok(Self {
            model,
            tok,
            dev,
            eos: vec![151645, 151643],
        })
    }
    pub fn load_default() -> Result<Self> {
        Self::load(&crate::util::models_root().join("qwen3-0.6b"))
    }
    pub fn encode(&self, text: &str) -> Result<Vec<u32>> {
        Ok(self
            .tok
            .encode(text, false)
            .map_err(|e| anyhow!("{}", e))?
            .get_ids()
            .to_vec())
    }
    pub fn decode(&self, ids: &[u32]) -> Result<String> {
        self.tok.decode(ids, true).map_err(|e| anyhow!("{}", e))
    }
    /// logits of the last token for a full prompt (fresh cache).
    pub fn logits(&mut self, ids: &[u32]) -> Result<Vec<f32>> {
        self.model.clear_kv_cache();
        let t = Tensor::from_slice(ids, (1, ids.len()), &self.dev)?;
        let out = self.model.forward(&t, 0)?; // (1,1,V) last position
        Ok(out.flatten_all()?.to_vec1::<f32>()?)
    }
}

impl Generate for Qwen3 {
    fn generate(&mut self, prompt_ids: &[u32], max_new: usize) -> Result<Vec<u32>> {
        self.model.clear_kv_cache();
        let t = Tensor::from_slice(prompt_ids, (1, prompt_ids.len()), &self.dev)?;
        let mut lg = self.model.forward(&t, 0)?.flatten_all()?.to_vec1::<f32>()?;
        let mut pos = prompt_ids.len();
        let mut out = vec![];
        for _ in 0..max_new {
            let nt = argmax(&lg);
            if self.eos.contains(&nt) {
                break;
            }
            out.push(nt);
            let t = Tensor::from_slice(&[nt], (1, 1), &self.dev)?;
            lg = self
                .model
                .forward(&t, pos)?
                .flatten_all()?
                .to_vec1::<f32>()?;
            pos += 1;
        }
        Ok(out)
    }
}
