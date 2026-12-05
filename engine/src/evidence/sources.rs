//! Native source bindings. No filesystem or network access: locators are data.
//! RevisionResolver is a trusted host capability, NOT implementable by retrieved
//! text. It must authorize the principal+scope+source and map opaque IDs to
//! approved resources itself (never join an untrusted string onto a root).
use crate::{organization::Scope, store::Store, tagsfiles};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub scope: Scope,
    /// Opaque, non-path identity. Sharing requires a separate scoped attachment.
    pub source_id: String,
    pub node_id: u64,
    /// External bytes BLAKE3, never the node/manifest-body content hash.
    pub source_revision: [u8; 32],
    pub symbol: Option<String>,
    pub manifest_id: Option<u64>,
    /// Optional existing localhost file occurrence; NEVER opened here.
    pub occurrence: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// None means unavailable, NOT unchanged.
    pub revision: Option<[u8; 32]>,
    pub observed_at: i64,
    pub observation_id: String,
}
pub trait RevisionResolver {
    /// Must approve the entire binding, including node, revision, symbol and
    /// locator disclosure. A source-read grant alone never grants attachment.
    fn authorize_attachment(&self, _binding: &Binding) -> bool {
        false
    }
    fn authorized(&self, scope: &Scope, source_id: &str) -> bool;
    fn observe(&self, scope: &Scope, source_id: &str) -> Result<Observation, String>;
}
fn authorize(scope: &Scope, source: &str, resolver: &dyn RevisionResolver) -> Result<(), String> {
    if source.is_empty()
        || source.len() > 128
        || source == "."
        || source == ".."
        || !source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || !resolver.authorized(scope, source)
    {
        return Err("source identity invalid or unauthorized".into());
    }
    Ok(())
}
fn key(kind: &str, scope: &Scope, source: &str) -> Vec<u8> {
    // JSON tuple avoids delimiter collisions; Scope and source are validated.
    serde_json::to_vec(&("source-binding-v1", kind, scope, source)).unwrap()
}
fn node_key(id: u64) -> Vec<u8> {
    format!("source-binding-v1:node:{id}").into_bytes()
}
fn get<T: DeserializeOwned>(s: &Store, key: &[u8]) -> Result<Option<T>, String> {
    s.get_raw("meta", key)
        .map_err(|e| e.to_string())?
        .map(|v| serde_json::from_slice(&v).map_err(|e| e.to_string()))
        .transpose()
}
fn put<T: Serialize>(s: &mut Store, key: &[u8], value: &T) -> Result<(), String> {
    s.ensure_table("meta").map_err(|e| e.to_string())?;
    s.put_raw(
        "meta",
        key,
        &serde_json::to_vec(value).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}
/// Append-only, idempotent attachment; no mutation of historical bindings/nodes.
/// Caller must serialize writes through Store. Commits the Store's pending writes.
pub fn attach(s: &mut Store, b: &Binding, resolver: &dyn RevisionResolver) -> Result<(), String> {
    authorize(&b.scope, &b.source_id, resolver)?;
    if !resolver.authorize_attachment(b) {
        return Err("attachment unauthorized".into());
    }
    let n = s
        .get_node(b.node_id)
        .map_err(|e| e.to_string())?
        .ok_or("missing derived node")?;
    if n.organization.as_ref() != Some(&b.scope) {
        return Err("node outside attachment scope".into());
    }
    match (&b.manifest_id, &b.occurrence) {
        (Some(id), Some(path)) => {
            let hash = blake3::Hash::from(b.source_revision).to_hex().to_string();
            if tagsfiles::manifest_by_hash(s, &hash)? != Some(*id)
                || tagsfiles::manifest_by_path(s, path)? != Some(*id)
            {
                return Err("asset/occurrence does not match external revision".into());
            }
        }
        (None, None) => {}
        _ => return Err("asset and occurrence must be supplied together".into()),
    }
    let mut bindings: Vec<Binding> = get(s, &node_key(b.node_id))?.unwrap_or_default();
    if bindings.contains(b) {
        return Ok(());
    }
    bindings.push(b.clone());
    let k = key("dependents", &b.scope, &b.source_id);
    let mut ids: Vec<u64> = get(s, &k)?.unwrap_or_default();
    if !ids.contains(&b.node_id) {
        ids.push(b.node_id);
        ids.sort_unstable();
    }
    put(s, &node_key(b.node_id), &bindings)?;
    put(s, &k, &ids)?;
    s.commit().map_err(|e| e.to_string())
}
/// Authorized refresh is the only observation write path. Resolver failures
/// overwrite any previous positive observation with unknown before returning.
pub fn refresh(
    s: &mut Store,
    scope: &Scope,
    source: &str,
    resolver: &dyn RevisionResolver,
) -> Result<(), String> {
    authorize(scope, source, resolver)?;
    let result = resolver.observe(scope, source);
    let observation = result
        .as_ref()
        .ok()
        .filter(|o| o.observed_at >= 0 && !o.observation_id.is_empty());
    put(s, &key("observation", scope, source), &observation)?;
    s.commit().map_err(|e| e.to_string())?;
    match result {
        Ok(_) if observation.is_some() => Ok(()),
        Ok(_) => Err("invalid observation".into()),
        Err(e) => Err(e),
    }
}
pub fn dependents(
    s: &Store,
    scope: &Scope,
    source: &str,
    resolver: &dyn RevisionResolver,
) -> Result<Vec<u64>, String> {
    authorize(scope, source, resolver)?;
    Ok(get(s, &key("dependents", scope, source))?.unwrap_or_default())
}
/// Only explicitly scoped delivery exposes bindings, never other project links.
/// Current means equality at observed_at, NOT a claim about current filesystem.
pub(super) fn packet(
    s: &Store,
    id: u64,
    scope: Option<&Scope>,
) -> Result<serde_json::Value, String> {
    let bindings: Vec<Binding> = get(s, &node_key(id))?.unwrap_or_default();
    let mut refs = Vec::new();
    let mut statuses = Vec::new();
    for b in bindings.into_iter().filter(|b| Some(&b.scope) == scope) {
        let o: Option<Observation> =
            get::<Option<Observation>>(s, &key("observation", &b.scope, &b.source_id))?.flatten();
        let status = match o.as_ref().and_then(|o| o.revision) {
            Some(r) if r == b.source_revision => "current",
            Some(_) => "stale",
            None => "unknown",
        };
        statuses.push(status);
        refs.push(serde_json::json!({"binding":b,"status":status,"observation":o}));
    }
    let status = if statuses.contains(&"stale") {
        "stale"
    } else if statuses.is_empty() || statuses.contains(&"unknown") {
        "unknown"
    } else {
        "current"
    };
    Ok(
        serde_json::json!({"status":status,"live_status":"unknown","basis":"last authorized observation only; not live filesystem attestation","references":refs}),
    )
}
