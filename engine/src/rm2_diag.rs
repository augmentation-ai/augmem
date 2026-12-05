//! RM2 diagnostics switch and the ONE flag-parsing point for every RM2 switch (RM3 corrections D1 and D2).
//! D1: there is no process-wide record queue any more. Per-stage records live in a request-local `crate::rm3_ctx::DiagCtx`
//!     that the /context handler creates per request; nothing is keyed by query text and nothing outlives the request.
//! D2: one documented value set. SUBSTRATE_PARTIAL_SLICE, SUBSTRATE_LEX_VARIANT_LANE and SUBSTRATE_RM2_DIAG arm on exactly "1"
//!     (after trim). SUBSTRATE_CLAUSE_REPR arms on exactly "measure" or "lane" (ASCII case-insensitive, after trim). Anything
//!     else, including "1", "true", "on" and the empty string, is OFF. `enabled()` and each lane use the SAME parsers.

pub const DIAG_ENV: &str = "SUBSTRATE_RM2_DIAG";

/// The exact-"1" rule shared by every boolean RM2 switch.
pub fn flag_is_one(v: Option<&str>) -> bool {
    v.map(|s| s.trim() == "1").unwrap_or(false)
}

/// True when any RM2 switch (or the explicit diag switch) is armed. `get` reads one environment variable.
pub fn enabled_from(get: &dyn Fn(&str) -> Option<String>) -> bool {
    flag_is_one(get(DIAG_ENV).as_deref())
        || flag_is_one(get(crate::partial_slice::FLAG_ENV).as_deref())
        || flag_is_one(get(crate::lane_variant::FLAG_ENV).as_deref())
        || crate::lane_clause::parse_mode(get(crate::lane_clause::MODE_ENV).as_deref())
            != crate::lane_clause::Mode::Off
}

pub fn enabled() -> bool {
    enabled_from(&|k| std::env::var(k).ok())
}

/// One structured stderr line (`RM2_DIAG {json}`) when SUBSTRATE_RM2_DIAG=1, for runs that cannot read the response body.
pub fn log_line(v: &serde_json::Value) {
    if flag_is_one(std::env::var(DIAG_ENV).ok().as_deref()) {
        eprintln!("RM2_DIAG {v}");
    }
}

#[cfg(test)]
#[path = "rm2_diag_tests.rs"]
mod tests;
