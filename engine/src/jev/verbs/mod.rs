//! The statistics verbs ported from Augmem deterministic statistics verbs: falsify, autopsy (grade-report delta), paired_delta, ab_ci, mde,
//! plus two small pure tools from the same crate and engine: `kev_verdict` (engine kev.rs, the calibrated Kev verdict) and `forge_suggest`
//! (verbs-rs forge.rs). Everything is pure and seeded; the only I/O is a jailed read of an input file the call names (`a_path`/`b_path`).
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
pub mod verb;

pub use verb::{Ctx, Guard, Guards, Registry, Verb, VerbError};

/// Every verb in the standard registry.
pub fn all_verbs() -> Vec<Box<dyn Verb>> {
    vec![
        Box::new(falsify::Falsify),
        Box::new(autopsy::Autopsy),
        Box::new(paired_delta::PairedDelta),
        Box::new(ab_ci::AbCi),
        Box::new(mde::Mde),
        Box::new(kev::KevVerdict),
        Box::new(forge::ForgeSuggest),
    ]
}
