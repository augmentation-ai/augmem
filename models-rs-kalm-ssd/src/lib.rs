//! KaLM reranker crate: `kalm.rs` is written to drop into models-rs/src unchanged.
pub mod capi;
pub mod fastops;
pub mod kalm;
pub mod server;
pub use kalm::*;

mod disk_cache;
pub mod warm;
