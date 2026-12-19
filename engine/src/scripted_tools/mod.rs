#![allow(
    clippy::excessive_precision,
    clippy::derivable_impls,
    clippy::collapsible_if,
    clippy::should_implement_trait,
    clippy::ptr_arg,
    clippy::new_without_default
)]
//! scripted_tools: Augmem ScriptedTools tools (pure deterministic verification engine) as one pure library + the `scripted_tools` binary.
//! The v2 `st_*.rs` modules and the scripted-tools statistics tools are pasted, not redesigned (see TOOLS-INVENTORY.md):
//!   st_ops / st_calc / st_debug / st_finding / st_wire / st_usage / st_tests   the 15 snapshot ops and their 42 tests
//!   tools/                                                                              falsify, autopsy, paired_delta, ab_ci, mde (+ calibrated_verdict, forge_suggest)
//!   registry                                                                            one catalog over both (scripted_tools list / schema / run)
//!   cli                                                                                 the command line
//! Pure: no network, no clock, no environment; the only file reads are a jailed `a_path`/`b_path` the call names.
pub mod cli;
pub mod registry;
#[allow(dead_code)]
pub mod st_calc;
#[allow(dead_code)]
pub mod st_debug;
#[allow(dead_code)]
pub mod st_finding;
#[allow(dead_code)]
pub mod st_ops;
#[cfg(test)]
mod st_tests;
#[allow(dead_code)]
pub mod st_usage;
#[allow(dead_code)]
pub mod st_wire;
pub mod tools;
