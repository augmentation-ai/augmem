//! The statistics tools ported from Augmem deterministic statistics tools: falsify, autopsy (grade-report delta), paired_delta, ab_ci, mde,
//! plus two small pure tools from the same crate and engine: `calibrated_verdict` (engine kev.rs, the calibrated verdict) and `forge_suggest`
//! (scripted-tools forge.rs). Everything is pure and seeded; the only I/O is a jailed read of an input file the call names (`a_path`/`b_path`).
pub mod ab_ci;
pub mod autopsy;
pub mod doctor;
pub mod falsify;
pub mod forge;
pub mod jail;
pub mod kev;
pub mod mde;
pub mod outcomes;
pub mod paired_delta;
pub mod rng;
pub mod stats;
pub mod tool;
pub mod wave_guard;

pub use tool::{Ctx, Guard, Guards, Registry, ScriptedTool, ToolError};

/// Every tool in the standard registry.
pub fn all_tools() -> Vec<Box<dyn ScriptedTool>> {
    vec![
        Box::new(falsify::Falsify),
        Box::new(autopsy::Autopsy),
        Box::new(paired_delta::PairedDelta),
        Box::new(ab_ci::AbCi),
        Box::new(mde::Mde),
        Box::new(kev::CalibratedVerdict),
        Box::new(forge::ForgeSuggest),
        Box::new(wave_guard::WaveGuard),
    ]
}
