//! SRS PRIOR ON SERVING (E29).
//!
//! `srs::Params::prior_strength` was hard-pinned 0.0 with no knob, and
//! `Params::prior` had no call on the serve path, so the FSRS state that live
//! collects (SUBSTRATE_RECALL_FEEDBACK=1, SUBSTRATE_FSRS=1 -> `srs_memory`)
//! never touched a rank. This makes it a CONFIG SETTING:
//!
//!   `SUBSTRATE_SRS_PRIOR_STRENGTH` (default 0.0 = exact identity, the list is
//!   returned untouched; clamped to [0, 1]).
//!
//! When > 0, the post-rerank list is re-ordered (stable) by `1/(60 + rank) *
//! Params::prior(memory)`, i.e. the reranker's order (the kalm path's scores are rank-synthetic)
//! times FSRS `1 + λ·R`. Never-retrieved nodes get exactly 1.0 (never penalised). Lab only: a per-
//! request `srs_prior=<λ>` override is honoured only with `SUBSTRATE_LAB_POLICY_OVERRIDES=1` (the
//! existing lab gate), which is what the fit arm (`receipts/srs-prior-fit.py`) uses on train/dev
//! splits.
use crate::store::Store;

pub const ENV: &str = "SUBSTRATE_SRS_PRIOR_STRENGTH";

pub fn strength_from_env() -> f64 {
    std::env::var(ENV)
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(0.0)
        .clamp(0.0, 1.0)
}

/// Per-request strength: lab override (gated) else env.
pub fn strength_for(raw_query: &str) -> f64 {
    if std::env::var("SUBSTRATE_LAB_POLICY_OVERRIDES").as_deref() == Ok("1") {
        if let Some(v) = raw_query
            .split('&')
            .find_map(|p| p.strip_prefix("srs_prior="))
            .and_then(|v| v.parse::<f64>().ok())
        {
            if v.is_finite() {
                return v.clamp(0.0, 1.0);
            }
        }
    }
    strength_from_env()
}

pub fn apply(store: &Store, h: Vec<(u64, f64)>, strength: f64, now: i64) -> Vec<(u64, f64)> {
    if strength <= 0.0 || h.len() < 2 {
        return h;
    }
    let p = crate::srs::Params {
        prior_strength: strength,
        ..Default::default()
    };
    let mut v: Vec<(usize, u64, f64, f64)> = h
        .iter()
        .enumerate()
        .map(|(i, (id, s))| {
            let m = crate::recall_feedback::memory_of(store, *id);
            (i, *id, *s, p.prior(m.as_ref(), now) / (60.0 + i as f64))
        })
        .collect();
    v.sort_by(|a, b| match (a.3.is_finite(), b.3.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.0.cmp(&b.0),
        (true, true) => b.3.total_cmp(&a.3).then_with(|| a.0.cmp(&b.0)),
    });
    v.into_iter().map(|(_, id, s, _)| (id, s)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_is_identity_and_default_is_zero() {
        assert_eq!(crate::srs::Params::default().prior_strength, 0.0);
        let dir = std::env::temp_dir().join(format!("srs-prior-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let st = Store::open(&dir, 1).unwrap();
        let h = vec![(1, 0.9), (2, 0.8), (3, 0.7)];
        assert_eq!(apply(&st, h.clone(), 0.0, 0), h);
        assert_eq!(
            apply(&st, h.clone(), 0.5, 0),
            h,
            "no SRS history: every prior is exactly 1.0, order unchanged"
        );
    }
}
