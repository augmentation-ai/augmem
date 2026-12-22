//! Read-only native knowledge adapter. A bundle pin attests the operator's
//! selected structured premises; source presence never proves their entailment.
use super::knowledge::{
    self, EvidenceRef, KnowledgeRequest, KnowledgeScope, SourceState, SourceValidator,
    ValidatedSource,
};
use crate::{acl, node::State, scoped, store::Store};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Read,
    path::Path,
};

/// The requester comes from the enclosing authenticated adapter, never from
/// assertion JSON. This read view does not follow supersession to new authority.
pub struct NativeSourceValidator<'a> {
    pub store: &'a Store,
    pub requester: &'a acl::Requester,
}

impl SourceValidator for NativeSourceValidator<'_> {
    fn validate(&self, evidence: &EvidenceRef, at_unix: i64) -> Result<ValidatedSource, String> {
        let unavailable =
            || "knowledge source unavailable in the requested scope/revision".to_owned();
        let node = self
            .store
            .get_node(evidence.id)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if node.id != evidence.id
            || !acl::can_read_in(self.store, self.requester, &node)
            || node.namespace != evidence.namespace
            || crate::evidence::validate_source_integrity(&node).is_err()
        {
            return Err(unavailable());
        }
        let key = scoped::scope_key(&node);
        // Legacy can_read_in checks one parent and tolerates an absent parent.
        // Evidence requires a bounded, acyclic chain of accessible parents.
        let mut visited = BTreeSet::from([node.id]);
        let mut next_parent = node.parent;
        while let Some(parent_id) = next_parent {
            if visited.len() >= 32 || !visited.insert(parent_id) {
                return Err(unavailable());
            }
            let parent = self
                .store
                .get_node(parent_id)
                .map_err(|_| unavailable())?
                .ok_or_else(unavailable)?;
            if parent.id != parent_id
                || !acl::can_read(self.requester, &parent)
                || scoped::scope_key(&parent) != key
                || !matches!(parent.state, State::Live)
                || parent.superseded_by.is_some()
                || parent.valid_from > at_unix
                || parent
                    .valid_to
                    .is_some_and(|end| at_unix >= end || end <= parent.valid_from)
                || crate::evidence::validate_source_integrity(&parent).is_err()
            {
                return Err(unavailable());
            }
            next_parent = parent.parent;
        }
        let actual_scope = KnowledgeScope {
            namespace: key.namespace,
            organization: key.organization,
            owner_space: key.owner_space,
            acl_read: key.acl_read,
            acl_write: key.acl_write,
        };
        let digest = blake3::hash(node.content.as_bytes()).to_hex().to_string();
        if actual_scope != evidence.scope || digest != evidence.content_blake3 {
            return Err(unavailable());
        }
        let state =
            if node.superseded_by.is_some() || matches!(node.state, State::Superseded { .. }) {
                SourceState::Superseded
            } else if matches!(node.state, State::Live) {
                SourceState::Live
            } else {
                SourceState::Retracted
            };
        Ok(ValidatedSource {
            source: EvidenceRef {
                id: node.id,
                namespace: node.namespace,
                scope: actual_scope,
                content_blake3: digest,
            },
            valid_from: node.valid_from,
            valid_to: node.valid_to,
            state,
        })
    }
}

#[cfg(test)]
#[path = "knowledge_io_tests.rs"]
mod tests;

fn file_digest(path: &Path) -> Result<String, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("knowledge input: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| e.to_string())?
        .file_type()
        .is_file()
    {
        return Err("knowledge input must be a regular file".into());
    }
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let len = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if len == 0 {
            break;
        }
        hash.update(&buffer[..len]);
    }
    Ok(hash.finalize().to_hex().to_string())
}

fn pin(actual: &str, expected: &str) -> Result<(), String> {
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || actual != expected
    {
        return Err("knowledge input differs from the external BLAKE3 pin".into());
    }
    Ok(())
}

/// Local operator command, not an unauthenticated HTTP endpoint. Service
/// adapters must supply their own authenticated Requester to the validator.
pub fn run(args: &[String]) -> Result<Value, String> {
    let requester = trusted_principal(std::env::var("SUBSTRATE_KNOWLEDGE_PRINCIPAL"))?;
    run_as(args, &requester)
}

fn trusted_principal(value: Result<String, std::env::VarError>) -> Result<acl::Requester, String> {
    match value {
        Ok(value) => acl::Requester::parse_header(&value)
            .map_err(|e| format!("trusted knowledge principal: {e}")),
        Err(std::env::VarError::NotPresent) => Err(
            "SUBSTRATE_KNOWLEDGE_PRINCIPAL must explicitly identify the trusted local caller"
                .into(),
        ),
        Err(_) => Err("trusted knowledge principal is not valid UTF-8".into()),
    }
}

fn run_as(args: &[String], requester: &acl::Requester) -> Result<Value, String> {
    if args.first().map(String::as_str) != Some("reason") || args.len() != 9 {
        return Err("usage: knowledge reason --bundle FILE --bundle-blake3 HASH --snapshot FILE --snapshot-blake3 HASH".into());
    }
    let mut opts = BTreeMap::new();
    for pair in args[1..].chunks_exact(2) {
        if ![
            "--bundle",
            "--bundle-blake3",
            "--snapshot",
            "--snapshot-blake3",
        ]
        .contains(&pair[0].as_str())
            || opts.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err("unknown or repeated knowledge option".into());
        }
    }
    let get = |key| {
        opts.get(key)
            .copied()
            .ok_or_else(|| format!("missing knowledge option {key}"))
    };
    let bundle = Path::new(get("--bundle")?);
    let snapshot = Path::new(get("--snapshot")?);
    if !snapshot.is_absolute()
        || snapshot.file_name().and_then(|x| x.to_str()) != Some("store.mdbx")
    {
        return Err("knowledge requires an explicit absolute native snapshot file".into());
    }
    let mut b_opts = OpenOptions::new();
    b_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        b_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut input = b_opts
        .open(bundle)
        .map_err(|e| format!("knowledge bundle: {e}"))?;
    let b_meta = input.metadata().map_err(|e| e.to_string())?;
    if !b_meta.file_type().is_file() || b_meta.len() > 2 * 1024 * 1024 {
        return Err("knowledge bundle must be a regular file <= 2 MiB".into());
    }
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("knowledge bundle exceeds 2 MiB".into());
    }
    pin(
        blake3::hash(&bytes).to_hex().as_str(),
        get("--bundle-blake3")?,
    )?;
    let request: KnowledgeRequest =
        serde_json::from_slice(&bytes).map_err(|e| format!("knowledge bundle: {e}"))?;
    let initial = file_digest(snapshot)?;
    pin(&initial, get("--snapshot-blake3")?)?;
    let store = Store::open_native_readonly_file(snapshot)
        .map_err(|e| format!("knowledge snapshot: {e}"))?;
    let stamp = store.change_stamp().map_err(|e| e.to_string())?;
    let result = knowledge::evaluate(
        &request,
        &NativeSourceValidator {
            store: &store,
            requester,
        },
    )?;
    pin(&file_digest(snapshot)?, &initial)?;
    Ok(json!({
        "schema":"augmem.knowledge-native-receipt/1", "result":result,
        "bundle_blake3":get("--bundle-blake3")?, "snapshot_blake3":initial, "store_stamp":stamp,
        "source_access_and_revision_verified":true, "source_entailment_verified":false,
        "premises_authority":"operator-reviewed hash-pinned structured bundle; not authority inferred from source presence",
        "writes_performed":false, "canonical_fact_promotion":false, "srs_grades_written":0,
    }))
}
