//! Engine glue for the RM2 candidate lanes, corrected by RM3 (RECALL-3). Declared from index.rs as
//! `#[path = "index_rm2.rs"] mod rm2_glue;` so this is a CHILD of `index` and may read the private `postings`, `units`, `ns_of_unit`,
//! `ns_names`, `content_keys` and `era`. All lane logic lives in rm3_ctx.rs (tested in a scratch crate); this file only adapts the
//! Index to `rm3_ctx::Deps` / `lane_clause::Live`. Called from wire.rs ONLY when an RM2 candidate-lane flag is armed (rm3_ctx::armed).
//! Root integration is exercised against actual Store/Index fixtures in index_rm3_tests.rs.
use super::*;

/// Lowercase/uppercase hex (exactly 64 chars) -> 32 bytes.
fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
#[path = "index_rm3_tests.rs"]
mod tests;

struct IndexDeps<'a> {
    ix: &'a Index,
    w: Weights,
    scope: &'a crate::rm3_ctx::Scope,
    era_hex: Option<String>,
    store_id: Option<String>,
    sidecar: Option<&'static crate::lane_clause::Sidecar>,
}

impl crate::lane_clause::Live for IndexDeps<'_> {
    fn era_hex(&self) -> Option<String> {
        self.era_hex.clone()
    }
    fn store_id(&self) -> Option<String> {
        self.store_id.clone()
    }
    /// RM3 D4: the live index must map exactly this (namespace, body hash) to this id, and the scoring unit of this id must sit in
    /// this namespace. A parent id that is not itself a scoring unit (a chunked parent), a missing node or a duplicate body under
    /// another id all fail closed.
    fn node_fresh(&self, id: u64, namespace: &str, content_hash_hex: &str) -> bool {
        let Some(h) = hex32(content_hash_hex) else {
            return false;
        };
        if self.ix.content_keys.get(&content_key(namespace, &h)) != Some(&id) {
            return false;
        }
        self.ix
            .units
            .binary_search_by_key(&id, |(u, _)| *u)
            .ok()
            .and_then(|i| self.ix.ns_of_unit.get(i))
            .and_then(|n| self.ix.ns_names.get(*n as usize))
            .map(|live_ns| live_ns == namespace)
            .unwrap_or(false)
    }
    /// A constrained route requires a known parent namespace. A chunk whose parent has no scoring-unit metadata cannot be
    /// certified here and is not added. Hydration still performs the normal ACL, supersession and visibility checks later.
    fn scope_keep(&self, ids: Vec<u64>) -> Vec<u64> {
        if matches!(self.scope, crate::rm3_ctx::Scope::Global) {
            return ids;
        }
        ids.into_iter()
            .filter(|id| {
                self.ix
                    .units
                    .binary_search_by_key(id, |(u, _)| *u)
                    .ok()
                    .and_then(|i| self.ix.ns_of_unit.get(i))
                    .and_then(|n| self.ix.ns_names.get(*n as usize))
                    .is_some_and(|ns| self.scope.allows_namespace(ns))
            })
            .collect()
    }
}

impl crate::rm3_ctx::Deps for IndexDeps<'_> {
    fn has_term(&self, term: &str) -> bool {
        self.ix.postings.get(term).is_some_and(|rows| {
            rows.iter().any(|p| {
                self.ix
                    .ns_of_unit
                    .get(p.unit as usize)
                    .and_then(|n| self.ix.ns_names.get(*n as usize))
                    .is_some_and(|ns| self.scope.allows_namespace(ns))
            })
        })
    }
    fn rank(&self, query: &str, depth: usize) -> Vec<u64> {
        if depth == 0 {
            return vec![];
        }
        if matches!(self.scope, crate::rm3_ctx::Scope::Global) {
            return self
                .ix
                .query_parents(query, depth, self.w)
                .into_iter()
                .map(|(id, _)| id)
                .collect();
        }
        let eligible = self
            .ix
            .ns_names
            .iter()
            .enumerate()
            .filter(|(_, ns)| self.scope.allows_namespace(ns))
            .map(|(i, _)| i as u32)
            .collect();
        // Rank eligible scoring units, THEN collapse parents, THEN apply the depth limit. Unknown or cross-scope parents
        // fail closed. Filtering again catches optional graph lanes that can append neighbours after lexical scoring.
        let ranked = self.ix.rank_inner(query, self.w, Some(&eligible));
        let mut seen = std::collections::HashSet::new();
        use crate::lane_clause::Live;
        self.scope_keep(
            ranked
                .into_iter()
                .map(|(id, _)| *self.ix.ret_of.get(&id).unwrap_or(&id))
                .collect(),
        )
        .into_iter()
        .filter(|id| seen.insert(*id))
        .take(depth)
        .collect()
    }
    fn sidecar(&self) -> Option<&crate::lane_clause::Sidecar> {
        self.sidecar
    }
    fn live(&self) -> &dyn crate::lane_clause::Live {
        self
    }
}

impl Index {
    /// RM3 entry (wire.rs, once per fused list). Additive only; supports scoped probes; bounded by a stage gate
    /// (`remaining` = what the request has left, `cancelled` = its cancellation flag). See rm3_ctx::expand.
    pub(crate) fn rm3_expand(
        &self,
        q: &str,
        qvec: &[f32],
        base: Vec<(u64, f64)>,
        w: Weights,
        lexical_budget: usize,
        scope: &crate::rm3_ctx::Scope,
        ctx: &crate::rm3_ctx::DiagCtx,
        remaining: Option<std::time::Duration>,
        cancelled: &dyn Fn() -> bool,
    ) -> Vec<(u64, f64)> {
        let deps = IndexDeps {
            ix: self,
            w,
            scope,
            era_hex: self
                .era
                .map(|e| e.0.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            store_id: std::env::var(crate::lane_clause::STORE_ID_ENV)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            sidecar: crate::lane_clause::global_sidecar(),
        };
        let stage = crate::rm3_ctx::stage_budget(
            std::env::var(crate::rm3_ctx::STAGE_MS_ENV).ok().as_deref(),
        );
        let gate = crate::rm3_ctx::Gate::new(stage, remaining, cancelled);
        crate::rm3_ctx::expand(
            q,
            qvec,
            base,
            lexical_budget,
            scope,
            crate::lane_variant::Knobs::from_env(),
            crate::lane_clause::Knobs::from_env(),
            &deps,
            ctx,
            &gate,
        )
    }
}
