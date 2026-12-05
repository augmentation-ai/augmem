//! Seat-shaped API: one trait per model kind. Every implementation is CPU, deterministic,
//! loads from files only, and refuses bad weights with Err.
use anyhow::Result;

/// Generate seat (Qwen3 text, MiniCPM5 reasoning, Qwen2.5 code and eureka seats).
pub trait Generate {
    /// Greedy continuation of `prompt_ids`; returns the new token ids (excluding the prompt).
    fn generate(&mut self, prompt_ids: &[u32], max_new: usize) -> Result<Vec<u32>>;
}

/// Score seat (rerankers, judges): relevance / decision logit for a (query, passage) pair.
pub trait Score {
    fn score(&self, query: &str, passage: &str) -> Result<f32>;
}

/// A scored entity span (word offsets inclusive + char offsets into the input text).
#[derive(Debug, Clone, PartialEq)]
pub struct EntitySpan {
    pub start_word: usize,
    pub end_word: usize,
    pub start: usize,
    pub end: usize,
    pub label: String,
    pub score: f32,
    pub text: String,
}

/// Spans seat (GLiNER).
pub trait Spans {
    fn spans(&self, text: &str, labels: &[String], threshold: f32) -> Result<Vec<EntitySpan>>;
}

/// ToolCall seat (needle3 / localagent): a tool name plus raw argument string.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallOut {
    pub tool: String,
    pub args: String,
}
pub trait ToolCall {
    fn call(&mut self, prompt: &str) -> Result<ToolCallOut>;
}
