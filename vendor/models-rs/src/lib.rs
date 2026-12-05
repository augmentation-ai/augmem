//! models-rs: native candle model seats (embedding, reranking, small LLM) running on CPU.
pub mod gguf;
pub mod gliner;
pub mod jev;
pub mod localagent;
pub mod qwen3;
pub mod rerank;
pub mod seat;
pub mod util;

pub use seat::*;
