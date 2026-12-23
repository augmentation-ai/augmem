//! Tags + file manifests.
//!
//! Two small organs, same doctrine as lineage: store-native records in
//! the meta table, MCP/CLI scripted tools, provenance-free but provenance-adjacent
//! (they reference nodes; they do not mutate them).
//!
//! TAGS: a free-form multi-label lane. `tags:<tag>` rows hold the sorted
//! member node-ids; `tagof:<node>` holds the node's tags. Two rows per fact
//! so both directions are point reads — no scans at query time. Tags are
//! lowercase-normalized; empty tag refused.
//!
//! FILE MANIFESTS: files as first-class citizens. One manifest node per
//! file (path, blake3, size, mtime, kind), stored under `files/` namespace,
//! with a `file:<blake3>` meta row pointing at the manifest node id so
//! content-addressed lookup is a point read. Bodies stay on disk (the
//! designs-in-store, bodies-on-disk doctrine); the store holds the
//! searchable, taggable, lineage-able handle.

use crate::augmemdb::crc32;
use crate::node::{Class, Node};
use crate::store::Store;
use std::path::Path;

const TAG_SET: &str = "tags"; // table for tag -> members
const TAG_OF: &str = "tagof"; // table for node -> tags

/// Table of file OCCURRENCE records. Keyed by occurrence identity -- `occ:<host>:<path>` -- holding
/// the manifest node id of the asset the occurrence currently points at. One row per distinct
/// (host, path); the asset itself stays content-addressed in `files`.
const FILE_OCC: &str = "fileocc";
/// Occurrences with no better host claim default to this. The engine runs
/// where it ingests; a future locator lane (FILE-LOCATION-EXTENSIBLE-LANES)
/// replaces the constant with an observed host/device identity.
const DEFAULT_HOST: &str = "localhost";

/// One source occurrence of a content-addressed asset: WHERE the bytes were
/// seen, not WHAT the bytes are. Occurrence identity is
/// (asset, host, path, locator) -- equal bytes at two paths are one asset
/// and two occurrences, and dedupe on the hash must not erase either path
/// (audit TFP-02: "duplicate bytes erase path identity").
#[derive(Debug, Clone, PartialEq)]
pub struct FileOccurrence {
    /// Host/device/storage identity of the locator.
    pub host: String,
    /// Path (or URI) as observed at ingest.
    pub path: String,
    /// The manifest node id of the asset this occurrence points at NOW.
    pub manifest_id: u64,
    /// Observation time (epoch seconds) of the current pointer.
    pub observed_at: i64,
}

fn occ_key(host: &str, path: &str) -> Vec<u8> {
    format!("occ:{host}:{path}").into_bytes()
}

fn norm_tag(tag: &str) -> String {
    tag.trim().to_lowercase()
}

fn u64_key(id: u64) -> Vec<u8> {
    id.to_le_bytes().to_vec()
}

fn key_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    let n = 8.min(b.len());
    a[..n].copy_from_slice(&b[..n]);
    u64::from_le_bytes(a)
}

/// Add a tag to a node. Idempotent. Returns false if node missing or tag empty.
pub fn tag_node(store: &mut Store, node_id: u64, tag: &str) -> Result<bool, String> {
    let tag = norm_tag(tag);
    if tag.is_empty() {
        return Ok(false);
    }
    store.ensure_table(TAG_SET).map_err(|e| e.to_string())?;
    store.ensure_table(TAG_OF).map_err(|e| e.to_string())?;
    if store
        .get_node(node_id)
        .map_err(|e| e.to_string())?
        .is_none()
    {
        return Ok(false);
    }
    // members of the tag
    let mut members: Vec<u64> = store
        .get_raw(TAG_SET, tag.as_bytes())
        .map_err(|e| e.to_string())?
        .map(|v| decode_ids(&v))
        .unwrap_or_default();
    if members.contains(&node_id) {
        return Ok(true); // idempotent
    }
    members.push(node_id);
    members.sort_unstable();
    store
        .put_raw(TAG_SET, tag.as_bytes(), &encode_ids(&members))
        .map_err(|e| e.to_string())?;

    // tags of the node
    let mut tags: Vec<String> = store
        .get_raw(TAG_OF, &u64_key(node_id))
        .map_err(|e| e.to_string())?
        .map(|v| decode_tags(&v))
        .unwrap_or_default();
    if !tags.contains(&tag) {
        tags.push(tag);
        tags.sort_unstable();
        store
            .put_raw(TAG_OF, &u64_key(node_id), &encode_tags(&tags))
            .map_err(|e| e.to_string())?;
    }
    store.commit().map_err(|e| e.to_string())?;
    Ok(true)
}

/// All nodes carrying a tag, sorted by id.
pub fn nodes_with_tag(store: &Store, tag: &str) -> Result<Vec<u64>, String> {
    Ok(store
        .get_raw(TAG_SET, norm_tag(tag).as_bytes())
        .map_err(|e| e.to_string())?
        .map(|v| decode_ids(&v))
        .unwrap_or_default())
}

/// All tags on a node.
pub fn tags_of_node(store: &Store, node_id: u64) -> Result<Vec<String>, String> {
    Ok(store
        .get_raw(TAG_OF, &u64_key(node_id))
        .map_err(|e| e.to_string())?
        .map(|v| decode_tags(&v))
        .unwrap_or_default())
}

// ---------------------------------------------------------------------
// BIDIRECTIONAL UNLINK
//
// The two-rows-per-fact layout makes both directions point reads, but it also means every unlink
// must maintain BOTH rows or the mesh silently drifts. Each function ends with commit(), so the
// change stamp moves and every derived surface (lexical index, encode recipe) knows to rebuild.
// ---------------------------------------------------------------------

/// Rewrite one tag's posting list without `node_id`. An emptied list
/// is DELETED, not stored empty — a dangling empty row is drift lying
/// in wait for the next reader that treats presence as meaning.
fn posting_list_without(store: &mut Store, tag: &str, node_id: u64) -> Result<bool, String> {
    let members = nodes_with_tag(store, tag)?;
    if !members.contains(&node_id) {
        return Ok(false); // link absent: nothing to do
    }
    let kept: Vec<u64> = members.into_iter().filter(|&m| m != node_id).collect();
    if kept.is_empty() {
        store
            .del_raw(TAG_SET, tag.as_bytes())
            .map_err(|e| e.to_string())?;
    } else {
        store
            .put_raw(TAG_SET, tag.as_bytes(), &encode_ids(&kept))
            .map_err(|e| e.to_string())?;
    }
    Ok(true)
}

/// Rewrite one node's tag set without `tag`. An emptied set is DELETED.
fn tag_set_without(store: &mut Store, node_id: u64, tag: &str) -> Result<bool, String> {
    let tags = tags_of_node(store, node_id)?;
    if !tags.iter().any(|t| t == tag) {
        return Ok(false);
    }
    let kept: Vec<String> = tags.into_iter().filter(|t| t != tag).collect();
    if kept.is_empty() {
        store
            .del_raw(TAG_OF, &u64_key(node_id))
            .map_err(|e| e.to_string())?;
    } else {
        store
            .put_raw(TAG_OF, &u64_key(node_id), &encode_tags(&kept))
            .map_err(|e| e.to_string())?;
    }
    Ok(true)
}

/// Remove ONE tag from ONE node. Idempotent: returns false when the
/// link was already absent. Maintains both directions.
pub fn untag_node(store: &mut Store, node_id: u64, tag: &str) -> Result<bool, String> {
    let tag = norm_tag(tag);
    if tag.is_empty() {
        return Ok(false);
    }
    let a = posting_list_without(store, &tag, node_id)?;
    let b = tag_set_without(store, node_id, &tag)?;
    // Independent rows can only disagree through prior corruption;
    // repair to unlinked either way rather than propagate the drift.
    if a || b {
        store.commit().map_err(|e| e.to_string())?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// DELETE A TAG everywhere: drop the posting list AND remove the tag
/// from every member node's tag set. Returns false when the tag never
/// existed (clean no-op). The tag is gone for every node at once —
/// this is the tag-side half of the bidirectional unlink.
pub fn delete_tag(store: &mut Store, tag: &str) -> Result<bool, String> {
    let tag = norm_tag(tag);
    if tag.is_empty() {
        return Ok(false);
    }
    let members = nodes_with_tag(store, &tag)?;
    if members.is_empty() && !tags_exist_anywhere(store, &tag)? {
        return Ok(false);
    }
    for node_id in members {
        tag_set_without(store, node_id, &tag)?;
    }
    store
        .del_raw(TAG_SET, tag.as_bytes())
        .map_err(|e| e.to_string())?;
    store.commit().map_err(|e| e.to_string())?;
    Ok(true)
}

/// Does any node carry this tag? A posting list can be absent while
/// tagof rows still name the tag (prior drift); delete must fix both.
fn tags_exist_anywhere(store: &Store, tag: &str) -> Result<bool, String> {
    let mut found = false;
    store
        .for_each_raw(TAG_OF, &mut |_, v| {
            if decode_tags(v).iter().any(|t| t == tag) {
                found = true;
                return false; // stop early
            }
            true
        })
        .map_err(|e| e.to_string())?;
    Ok(found)
}

/// DELETE A NODE's tag membership entirely: remove its id from EVERY
/// posting list it appears in and drop its tagof row. Returns how many
/// tags were unlinked. This is the node-side half of the bidirectional
/// unlink — after it, no posting list anywhere names the node. The node
/// ROW itself is `Store::delete_node` (tagsfiles owns tag rows only);
/// a caller deleting a node wholesale calls both.
pub fn delete_tags_of_node(store: &mut Store, node_id: u64) -> Result<usize, String> {
    let tags = tags_of_node(store, node_id)?;
    let mut unlinked = 0usize;
    for tag in &tags {
        if posting_list_without(store, tag, node_id)? {
            unlinked += 1;
        }
    }
    store
        .del_raw(TAG_OF, &u64_key(node_id))
        .map_err(|e| e.to_string())?;
    store.commit().map_err(|e| e.to_string())?;
    Ok(unlinked)
}

fn encode_ids(ids: &[u64]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ids.len() * 8);
    for id in ids {
        v.extend_from_slice(&id.to_le_bytes());
    }
    v
}

fn decode_ids(b: &[u8]) -> Vec<u64> {
    b.chunks_exact(8).map(key_u64).collect()
}

fn encode_tags(tags: &[String]) -> Vec<u8> {
    let mut v = Vec::new();
    for t in tags {
        v.extend_from_slice(&(t.len() as u32).to_le_bytes());
        v.extend_from_slice(t.as_bytes());
    }
    v
}

fn decode_tags(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= b.len() {
        let l = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        if i + 4 + l > b.len() {
            break;
        }
        out.push(String::from_utf8_lossy(&b[i + 4..i + 4 + l]).into_owned());
        i += 4 + l;
    }
    out
}

/// Ingest a file manifest node: path, size, mtime, kind, content hash.
/// Uses blake3 for content (same as envelope), crc32 tag for quick compare.
/// Returns the manifest node id.
///
/// OCCURRENCE IDENTITY: the ASSET stays content-addressed (same blake3 -> same manifest node), but
/// the OCCURRENCE -- (host, path) -- is its own record. Ingesting equal bytes at a second path no
/// longer discards that path: the occurrence table gains a row and the manifest body is rewritten
/// to name every locator. Ingesting the same path again refreshes its pointer (idempotent per
/// path), and a path whose bytes changed moves its occurrence row to the new asset, leaving the old
/// manifest honestly occurrence-free.
pub fn ingest_file_manifest(store: &mut Store, path: &Path, now: i64) -> Result<u64, String> {
    use std::io::Read;
    const MAX_INGEST_FILE_BYTES: u64 = 64 * 1024 * 1024;
    let mut cursor = std::path::PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(m)
                if m.file_type().is_symlink()
                    && !crate::augmemdb::is_macos_system_root_symlink(&cursor) =>
            {
                return Err(format!(
                    "refusing symlink path component: {}",
                    cursor.display()
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(format!("open: {e}")),
        }
    }
    store.ensure_table("files").map_err(|e| e.to_string())?;
    store.ensure_table(FILE_OCC).map_err(|e| e.to_string())?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| format!("open: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("not a file: {}", path.display()));
    }
    if meta.len() > MAX_INGEST_FILE_BYTES {
        return Err(format!(
            "file exceeds {MAX_INGEST_FILE_BYTES} byte ingest cap: {}",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take(MAX_INGEST_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read: {e}"))?;
    if bytes.len() as u64 > MAX_INGEST_FILE_BYTES {
        return Err(format!(
            "file grew past {MAX_INGEST_FILE_BYTES} byte ingest cap: {}",
            path.display()
        ));
    }
    // blake3 from the envelope module (one hasher for the whole engine)
    let mut hasher = blake3::Hasher::new();
    hasher.update(&bytes);
    let hash = hasher.finalize().to_hex().to_string();
    let crc = crc32(&bytes);
    let path_s = path.display().to_string();

    // content-addressed dedupe: same hash -> same manifest ASSET
    let id = match store
        .get_raw("files", format!("file:{hash}").as_bytes())
        .map_err(|e| e.to_string())?
    {
        Some(existing) => key_u64(&existing),
        None => {
            let id = store.alloc_ids(1);
            let title = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            let kind = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // The body starts as the ASSET card (what the bytes are); the
            // occurrence locators (where the bytes were seen) are appended
            // below by `refresh_manifest_body`, so the manifest names every
            // current path rather than only the first-seen one.
            let n = Node::new(
                id,
                title,
                format!(
                    "blake3: {hash}\ncrc32: {crc:08x}\nsize: {}\nmtime: {mtime}\nkind: {kind}",
                    meta.len()
                ),
                "files/manifests",
                Class::Memory,
                "agent:ingest",
                now,
            );
            store.put_node(&n).map_err(|e| e.to_string())?;
            store
                .put_raw("files", format!("file:{hash}").as_bytes(), &u64_key(id))
                .map_err(|e| e.to_string())?;
            id
        }
    };

    // ---- occurrence bookkeeping: (host, path) -> asset pointer -----------
    // A path whose bytes changed points at a NEW asset: steal the occurrence
    // row from the old manifest before rebinding it here.
    let key = occ_key(DEFAULT_HOST, &path_s);
    if let Some(prev) = store.get_raw(FILE_OCC, &key).map_err(|e| e.to_string())? {
        let prev_id = key_u64(&prev[..8.min(prev.len())]);
        if prev_id != id {
            // The path moved to a different asset. Rebind (one row per
            // host+path), then rewrite BOTH manifest bodies so neither lies
            // about which locators are current.
            store
                .put_raw(FILE_OCC, &key, &occ_val(id, now))
                .map_err(|e| e.to_string())?;
            refresh_manifest_body(store, prev_id)?;
            refresh_manifest_body(store, id)?;
            store.commit().map_err(|e| e.to_string())?;
            return Ok(id);
        }
        // same asset at the same path: refresh the observation stamp
        store
            .put_raw(FILE_OCC, &key, &occ_val(id, now))
            .map_err(|e| e.to_string())?;
        store.commit().map_err(|e| e.to_string())?;
        return Ok(id);
    }
    store
        .put_raw(FILE_OCC, &key, &occ_val(id, now))
        .map_err(|e| e.to_string())?;
    refresh_manifest_body(store, id)?;
    store.commit().map_err(|e| e.to_string())?;
    Ok(id)
}

/// Serialized occurrence pointer: 8-byte id + 8-byte observed_at.
fn occ_val(manifest_id: u64, observed_at: i64) -> Vec<u8> {
    let mut v = manifest_id.to_le_bytes().to_vec();
    v.extend_from_slice(&observed_at.to_le_bytes());
    v
}

fn decode_occ_val(b: &[u8]) -> Option<(u64, i64)> {
    if b.len() != 16 {
        return None;
    }
    let id = u64::from_le_bytes(b[..8].try_into().unwrap());
    let at = i64::from_le_bytes(b[8..].try_into().unwrap());
    Some((id, at))
}

/// Rewrite a manifest node's body so it names every CURRENT occurrence
/// locator of its asset. The asset fields (blake3/crc32/size) are preserved
/// as the first lines; the occurrence list follows, sorted by (host, path)
/// for deterministic bodies.
fn refresh_manifest_body(store: &mut Store, manifest_id: u64) -> Result<(), String> {
    let mut n = match store.get_node(manifest_id).map_err(|e| e.to_string())? {
        Some(n) => n,
        None => return Ok(()), // nothing to rewrite; not an error
    };
    // asset card: everything before the first "occurrences:" line
    let asset_card = n
        .content
        .split("\noccurrences:")
        .next()
        .unwrap_or(&n.content)
        .trim_end_matches('\n')
        .to_string();
    let occs = occurrences_of_manifest(store, manifest_id)?;
    let mut body = asset_card;
    if !occs.is_empty() {
        body.push_str("\noccurrences:");
        for o in &occs {
            body.push_str(&format!("\n  - {}{}", o.host, o.path));
        }
    }
    if body != n.content {
        n.content = body;
        // put_node re-stamps content_hash (store seam contract #2), so the
        // strict evidence renderer keeps accepting this row.
        store.put_node(&n).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// All CURRENT occurrences pointing at a manifest's asset, sorted by
/// (host, path). Equal bytes at N paths = N rows here.
pub fn occurrences_of_manifest(
    store: &Store,
    manifest_id: u64,
) -> Result<Vec<FileOccurrence>, String> {
    let mut out = Vec::new();
    store
        .for_each_raw(FILE_OCC, &mut |k, v| {
            if let Some((mid, at)) = decode_occ_val(v) {
                if mid == manifest_id {
                    // key layout: "occ:<host>:<path>"
                    let s = String::from_utf8_lossy(k).into_owned();
                    let rest = s.strip_prefix("occ:").unwrap_or(&s);
                    if let Some(colon) = rest.find(':') {
                        out.push(FileOccurrence {
                            host: rest[..colon].to_string(),
                            path: rest[colon + 1..].to_string(),
                            manifest_id,
                            observed_at: at,
                        });
                    }
                }
            }
            true
        })
        .map_err(|e| e.to_string())?;
    out.sort_by(|a, b| (&a.host, &a.path).cmp(&(&b.host, &b.path)));
    Ok(out)
}

/// Exact path point-read: which manifest asset does (host, path) point at
/// right now?
pub fn manifest_by_path(store: &Store, path: &str) -> Result<Option<u64>, String> {
    Ok(store
        .get_raw(FILE_OCC, &occ_key(DEFAULT_HOST, path))
        .map_err(|e| e.to_string())?
        .and_then(|v| decode_occ_val(&v))
        .map(|(id, _)| id))
}

/// Look up a manifest node by content hash (point read).
pub fn manifest_by_hash(store: &Store, hash: &str) -> Result<Option<u64>, String> {
    Ok(store
        .get_raw("files", format!("file:{hash}").as_bytes())
        .map_err(|e| e.to_string())?
        .map(|v| key_u64(&v)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        // honour TMPDIR (same fix pattern as store.rs native_tests scratch;
        // /var/lib/augmem is read-only on non-owner boxes)
        let root = std::env::var("TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let d = root.join("tagsfiles-scratch").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn seeded(name: &str) -> (std::path::PathBuf, crate::store::Store, Vec<u64>) {
        let dir = scratch(name);
        let mut st = crate::store::Store::open_native(&dir).unwrap();
        let now: i64 = 1_800_000_000;
        let mut ids = Vec::new();
        for i in 1..=3u64 {
            let id = st.alloc_ids(1);
            let n = Node::new(
                id,
                format!("doc {i}"),
                format!("body {i}"),
                "test/tags",
                Class::Memory,
                "agent:t",
                now,
            );
            st.put_node(&n).unwrap();
            ids.push(id);
        }
        st.commit().unwrap();
        (dir, st, ids)
    }

    #[test]
    fn tags_roundtrip_idempotent_both_directions() {
        let (_d, mut st, ids) = seeded("tags");
        assert!(tag_node(&mut st, ids[0], "Math/Primary").unwrap());
        assert!(tag_node(&mut st, ids[1], "math/primary").unwrap()); // same after norm
        assert!(tag_node(&mut st, ids[0], "physics").unwrap());
        assert!(tag_node(&mut st, ids[0], "math/primary").unwrap()); // idempotent
        let members = nodes_with_tag(&st, "MATH/Primary").unwrap();
        assert_eq!(members.len(), 2, "both tagged nodes, case-normalized");
        assert!(members.contains(&ids[0]) && members.contains(&ids[1]));
        let tags = tags_of_node(&st, ids[0]).unwrap();
        assert_eq!(
            tags,
            vec!["math/primary".to_string(), "physics".to_string()]
        );
    }

    #[test]
    fn missing_node_and_empty_tag_refused() {
        let (_d, mut st, _ids) = seeded("refuse");
        assert!(!tag_node(&mut st, 999_999, "x").unwrap());
        assert!(!tag_node(&mut st, 1, "   ").unwrap());
    }

    #[test]
    fn file_manifest_dedupes_on_content() {
        let dir = scratch("files-f");
        std::fs::create_dir_all(&dir).unwrap();
        let p1 = dir.join("a.txt");
        let p2 = dir.join("b.txt"); // SAME CONTENT, different name/path
        std::fs::write(&p1, b"the same bytes").unwrap();
        std::fs::write(&p2, b"the same bytes").unwrap();
        let now: i64 = 1_800_000_000;

        let sd = scratch("files");
        let mut st = crate::store::Store::open_native(&sd).unwrap();
        let m1 = ingest_file_manifest(&mut st, &p1, now).unwrap();
        let m2 = ingest_file_manifest(&mut st, &p2, now).unwrap();
        assert_eq!(
            m1, m2,
            "identical content -> one manifest (content-addressed)"
        );
        let n = st.get_node(m1).unwrap().unwrap();
        assert!(n.content.contains("blake3:"));
        assert!(n.namespace.starts_with("files/"));
        // lookup by hash works
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"the same bytes");
        let h = hasher.finalize().to_hex().to_string();
        assert_eq!(manifest_by_hash(&st, &h).unwrap(), Some(m1));
        // changed content -> new manifest
        std::fs::write(&p2, b"different bytes now").unwrap();
        let m3 = ingest_file_manifest(&mut st, &p2, now).unwrap();
        assert_ne!(m1, m3);
    }

    #[test]
    fn hw14_01_key_u64_short_slice_does_not_panic() {
        assert_eq!(key_u64(&[]), 0);
        assert_eq!(key_u64(&[0x34, 0x12]), 0x1234);
        assert_eq!(key_u64(&42u64.to_le_bytes()), 42);
    }
}
