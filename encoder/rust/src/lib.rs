//! Inference-only Nomic runtime. No child process, socket, training or downloader.
mod model;
use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use model::{NomicBert, N_LAYERS};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Query,
    Document,
}
impl Role {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Query => "search_query: ",
            Self::Document => "search_document: ",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Encoded {
    pub vector: Vec<f32>,
    pub token_ids: Vec<u32>,
    pub at_cap: bool,
}

pub struct Runtime {
    model: NomicBert,
    tokenizer: tokenizers::Tokenizer,
    cap: usize,
    device: Device,
}
impl Runtime {
    pub fn load(
        weights: &Path,
        tokenizer: &Path,
        adapter: Option<&Path>,
        cap: usize,
    ) -> candle_core::Result<Self> {
        if cap == 0 || cap > 8192 {
            candle_core::bail!("invalid Nomic token cap");
        }
        let device = Device::Cpu;
        // Same mmap loader, dtype and model operations as the deployed child.
        // Model assets are immutable for the runtime's lifetime.
        let vb = unsafe { VarBuilder::from_mmaped_safetensors(&[weights], DType::F32, &device)? };
        let mut model = NomicBert::load(vb)?;
        if let Some(path) = adapter {
            let tensors = candle_core::safetensors::load(path, &device)?;
            for i in 0..N_LAYERS {
                let a = tensors
                    .get(&format!("lora.{i}.a"))
                    .ok_or_else(|| candle_core::Error::Msg(format!("adapter missing lora.{i}.a")))?
                    .to_dtype(DType::F32)?;
                let b = tensors
                    .get(&format!("lora.{i}.b"))
                    .ok_or_else(|| candle_core::Error::Msg(format!("adapter missing lora.{i}.b")))?
                    .to_dtype(DType::F32)?;
                if a.dims() != [16, 768] || b.dims() != [2304, 16] {
                    candle_core::bail!("adapter layer {i} shape mismatch");
                }
                model.layers[i].lora = Some((a, b));
                model.layers[i].lora_scale = 0.5;
            }
        }
        let mut tokenizer =
            tokenizers::Tokenizer::from_file(tokenizer).map_err(candle_core::Error::wrap)?;
        tokenizer
            .with_truncation(None)
            .map_err(candle_core::Error::wrap)?;
        // Preserve the deployed encode-nomic branch's tokenizer settings.
        // Any padding/truncation recipe change requires a different era.
        Ok(Self {
            model,
            tokenizer,
            cap,
            device,
        })
    }

    pub fn tokenize(&self, text: &str, role: Role) -> candle_core::Result<Vec<u32>> {
        let prefixed = format!("{}{}", role.prefix(), text);
        let encoded = self
            .tokenizer
            .encode(prefixed, true)
            .map_err(candle_core::Error::wrap)?;
        // Historical serving semantics: first cap IDs, even if SEP is lost.
        // Correcting that behavior is a separate representation experiment.
        Ok(encoded.get_ids()[..encoded.len().min(self.cap)].to_vec())
    }

    pub fn encode(&self, text: &str, role: Role) -> candle_core::Result<Encoded> {
        let ids = self.tokenize(text, role)?;
        let n = ids.len();
        if n == 0 {
            candle_core::bail!("Nomic tokenizer returned no tokens");
        }
        let ids_t = Tensor::from_vec(ids.clone(), (1, n), &self.device)?;
        let tt = Tensor::zeros((1, n), DType::U32, &self.device)?;
        let mask = Tensor::ones((1, n), DType::U32, &self.device)?;
        let hidden = self.model.forward(&ids_t, &tt, &mask, 12, &self.device)?;
        let summed = hidden.sum(1)?;
        let mean = (&summed / (n as f64))?;
        let norm = mean.sqr()?.sum_all()?.sqrt()?.to_scalar::<f32>()?;
        if !norm.is_finite() || norm <= 0.0 {
            candle_core::bail!("invalid Nomic vector norm");
        }
        let vector: Vec<f32> = (&mean / (norm as f64))?.flatten_all()?.to_vec1()?;
        if vector.len() != 768 || vector.iter().any(|x| !x.is_finite()) {
            candle_core::bail!("invalid Nomic vector");
        }
        Ok(Encoded {
            vector,
            at_cap: n >= self.cap,
            token_ids: ids,
        })
    }
}
