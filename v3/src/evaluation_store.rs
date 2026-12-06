//! Evaluation receipts and scheduling state use native tables, not memory nodes.
//! Callers choose an isolated evaluation store; this module never opens a path.
use super::evaluation::{self, EvaluationMemory, Manifest, Observation, SourceCatalog};
use crate::store::{Store, StoreError};
use serde::{Deserialize, Serialize};

const RUNS: &str = "v3_evaluation_runs";
const STATE: &str = "v3_evaluation_srs";
const MAX_DELTA: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub run_id: String,
    pub manifest_blake3: String,
    pub report_blake3: String,
    pub suite_digest: String,
    pub reviewed_groups: usize,
    pub at: i64,
}
fn bad(s: impl ToString) -> StoreError {
    StoreError::Backend(s.to_string())
}

/// Atomic, idempotent native-store fold. Validation precedes any write. Only
/// development source-delivery reviews affect the isolated evaluation SRS.
/// Existing nodes and live per-node srs_memory are never read or written.
pub fn fold(
    store: &mut Store,
    m: &Manifest,
    observations: &[Observation],
    sources: &SourceCatalog,
    at: i64,
) -> crate::store::Result<Receipt> {
    let report = evaluation::evaluate(m, observations, sources).map_err(bad)?;
    let report_bytes = serde_json::to_vec(&report).map_err(bad)?;
    let report_blake3 = blake3::hash(&report_bytes).to_hex().to_string();
    let run_key = m.run_id.as_bytes();
    if at < 0 {
        return Err(bad("invalid evaluation timestamp"));
    }
    if let Some(raw) = store.get_raw_strict(RUNS, run_key)? {
        let old: Receipt = serde_json::from_slice(&raw).map_err(bad)?;
        if old.report_blake3 != report_blake3
            || old.run_id != m.run_id
            || old.manifest_blake3 != report.manifest_blake3
            || old.suite_digest != report.suite_digest
        {
            return Err(bad(
                "evaluation run id reused for different evidence or receipt corrupted",
            ));
        }
        let raw_state = store
            .get_raw_strict(STATE, old.suite_digest.as_bytes())?
            .ok_or_else(|| bad("evaluation receipt exists but SRS state is missing"))?;
        let state: EvaluationMemory = serde_json::from_slice(&raw_state).map_err(bad)?;
        if !state.has_run(&old.run_id, &old.report_blake3) {
            return Err(bad("evaluation receipt and applied-state digest disagree"));
        }
        return Ok(old);
    }
    let state_key = report.suite_digest.as_bytes();
    let mut state: EvaluationMemory = match store.get_raw_strict(STATE, state_key)? {
        Some(raw) => serde_json::from_slice(&raw).map_err(bad)?,
        None => EvaluationMemory::default(),
    };
    if state.has_run(&m.run_id, &report_blake3) {
        return Err(bad(
            "evaluation applied-state exists but its run receipt is missing",
        ));
    }
    let reviewed_groups = state.review(m, observations, sources, at).map_err(bad)?;
    let receipt = Receipt {
        run_id: m.run_id.clone(),
        manifest_blake3: report.manifest_blake3,
        report_blake3,
        suite_digest: report.suite_digest,
        reviewed_groups,
        at,
    };
    let encoded_receipt = serde_json::to_vec(&receipt).map_err(bad)?;
    let encoded_state = serde_json::to_vec(&state).map_err(bad)?;
    let result = (|| {
        store.ensure_table(RUNS)?;
        store.ensure_table(STATE)?;
        store.put_raw(RUNS, run_key, &encoded_receipt)?;
        store.put_raw(STATE, receipt.suite_digest.as_bytes(), &encoded_state)?;
        store.commit_delta(MAX_DELTA)?;
        Ok(receipt)
    })();
    if result.is_err() {
        let _ = store.discard_staged();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::super::evaluation::*;
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn native_fold_survives_reopen_is_idempotent_and_does_not_create_nodes() {
        let dir = std::env::temp_dir().join(format!(
            "augmem-v3-evaluation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = Source {
            namespace: "fixture/project".into(),
            id: 1,
            content_blake3: blake3::hash(b"literal evidence").to_hex().to_string(),
        };
        let catalog = SourceCatalog {
            sources: vec![CorpusSource {
                source: source.clone(),
                text: "literal evidence".into(),
            }],
        };
        let runtime = RuntimeIdentity {
            source_revision: "a".repeat(40),
            binary_sha256: "b".repeat(64),
            store_sha256: "c".repeat(64),
            encoder_era: "d".repeat(16),
            assets_sha256: BTreeMap::from([("weights".into(), "e".repeat(64))]),
            policy_sha256: "f".repeat(64),
        };
        let mut m = Manifest {
            schema: SCHEMA.into(),
            run_id: "fold-1".into(),
            suite: "synthetic".into(),
            suite_version: "1".into(),
            query_set_sha256: "1".repeat(64),
            source_catalog_blake3: catalog.digest(),
            expected_cases: 1,
            emit_width: 6,
            runtime: runtime.clone(),
            cases: vec![Case {
                id: "q1".into(),
                category: "simple".into(),
                split: Split::Development,
                gold: Some(vec![vec![source.clone()]]),
            }],
        };
        let observations = vec![Observation {
            case_id: "q1".into(),
            runtime,
            outcome: Outcome::Complete,
            delivery_observed: true,
            ranked: vec![source.clone()],
            referenced: vec![source.clone()],
            delivered: vec![Delivered {
                source,
                text: "literal evidence".into(),
                binding: None,
            }],
        }];
        let first = {
            let mut store = Store::open_native(&dir).unwrap();
            let r = fold(&mut store, &m, &observations, &catalog, 100).unwrap();
            assert_eq!(r.reviewed_groups, 1);
            assert!(store.get_node(1).unwrap().is_none());
            r
        };
        let mut store = Store::open_native(&dir).unwrap();
        let replay = fold(&mut store, &m, &observations, &catalog, 200).unwrap();
        assert_eq!(replay.report_blake3, first.report_blake3);
        assert_eq!(replay.at, 100);
        let run_raw = store
            .get_raw_strict(RUNS, m.run_id.as_bytes())
            .unwrap()
            .unwrap();
        let state_raw = store
            .get_raw_strict(STATE, first.suite_digest.as_bytes())
            .unwrap()
            .unwrap();
        store.del_raw(RUNS, m.run_id.as_bytes()).unwrap();
        store.commit_delta(MAX_DELTA).unwrap();
        assert!(fold(&mut store, &m, &observations, &catalog, 200).is_err());
        assert!(store
            .get_raw_strict(RUNS, m.run_id.as_bytes())
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .get_raw_strict(STATE, first.suite_digest.as_bytes())
                .unwrap()
                .unwrap(),
            state_raw
        );
        store.put_raw(RUNS, m.run_id.as_bytes(), &run_raw).unwrap();
        store.commit_delta(MAX_DELTA).unwrap();
        let mut altered = first.clone();
        altered.run_id = "wrong-run".into();
        store
            .put_raw(
                RUNS,
                m.run_id.as_bytes(),
                &serde_json::to_vec(&altered).unwrap(),
            )
            .unwrap();
        store.commit_delta(MAX_DELTA).unwrap();
        assert!(fold(&mut store, &m, &observations, &catalog, 200).is_err());
        store.put_raw(RUNS, m.run_id.as_bytes(), &run_raw).unwrap();
        store.del_raw(STATE, first.suite_digest.as_bytes()).unwrap();
        store.commit_delta(MAX_DELTA).unwrap();
        assert!(fold(&mut store, &m, &observations, &catalog, 200).is_err());
        store
            .put_raw(STATE, first.suite_digest.as_bytes(), b"corrupt-json")
            .unwrap();
        store.commit_delta(MAX_DELTA).unwrap();
        assert!(fold(&mut store, &m, &observations, &catalog, 200).is_err());
        store
            .put_raw(STATE, first.suite_digest.as_bytes(), &state_raw)
            .unwrap();
        store.commit_delta(MAX_DELTA).unwrap();
        m.cases[0].split = Split::HeldOut;
        assert!(fold(&mut store, &m, &observations, &catalog, 201).is_err());
        m.run_id = "fold-2".into();
        assert_eq!(
            fold(&mut store, &m, &observations, &catalog, 202)
                .unwrap()
                .reviewed_groups,
            0
        );
        assert!(store.get_node(1).unwrap().is_none());
        // Exercise an unreadable native data page, not only malformed JSON.
        // Same corruption mechanism as store_durability_tests.rs.
        use crate::augmemdb::{page_decode, PAGE_LEN, T_DATA};
        let file = dir.join("store.mdbx");
        let mut bytes = std::fs::read(&file).unwrap();
        let needle = b"reviewed_groups";
        let page = bytes
            .chunks(PAGE_LEN)
            .enumerate()
            .filter_map(|(i, p)| {
                page_decode(p)
                    .filter(|(t, _, _, _, payload)| {
                        *t == T_DATA && payload.windows(needle.len()).any(|w| w == needle)
                    })
                    .map(|_| i)
            })
            .next_back()
            .expect("receipt native page");
        bytes[page * PAGE_LEN + 100] ^= 0xff;
        std::fs::write(&file, bytes).unwrap();
        assert!(fold(&mut store, &m, &observations, &catalog, 203).is_err());
        // The temporary native fixture remains available for audit; no deletion.
    }
}
