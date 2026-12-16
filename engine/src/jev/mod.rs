#![allow(
    clippy::excessive_precision,
    clippy::derivable_impls,
    clippy::collapsible_if,
    clippy::should_implement_trait,
    clippy::ptr_arg,
    clippy::new_without_default
)]
//! jev: Augmem JEV verbs (pure deterministic verification engine) as one pure library + the `jev` binary.
//! The v2 `jev_*.rs` modules and the verbs-rs statistics verbs are pasted, not redesigned (see VERBS-INVENTORY.md):
//!   jev_ops / jev_calc / jev_debug / jev_finding / jev_wire / jev_usage / jev_tests   the 15 snapshot ops and their 42 tests
//!   verbs/                                                                              falsify, autopsy, paired_delta, ab_ci, mde (+ kev_verdict, forge_suggest)
//!   registry                                                                            one catalog over both (jev list / schema / run)
//!   cli                                                                                 the command line
//! Pure: no network, no clock, no environment; the only file reads are a jailed `a_path`/`b_path` the call names.
pub mod cli;
#[allow(dead_code)]
pub mod jev_calc;
#[allow(dead_code)]
pub mod jev_debug;
#[allow(dead_code)]
pub mod jev_finding;
#[allow(dead_code)]
pub mod jev_ops;
#[cfg(test)]
mod jev_tests;
#[allow(dead_code)]
pub mod jev_usage;
#[allow(dead_code)]
pub mod jev_wire;
pub mod registry;
pub mod verbs;
