//! W3-P5 VAULT v2 -- import (MASTER-ARCHITECTURE W3-P5).
//!
//! The vault never writes the store. Import compares hashes and emits
//! PROPOSALS to a JSONL file; nothing is applied:
//!
//! | vault side            | store side since export | result                         |
//! |-----------------------|-------------------------|--------------------------------|
//! | unchanged             | any                     | nothing (store change = stale) |
//! | edited                | unchanged (mx_rev same) | `edit` proposal                |
//! | edited                | changed                 | `conflict` record + conflict   |
//! |                       |                         |   note in `_conflicts/`; the   |
//! |                       |                         |   user's file is NOT touched   |
//! | deleted (in manifest, | any                     | `retire` proposal ONLY         |
//! |   no file has its id) |                         |                                |
//! | new file, no mx_id    | -                       | `add` proposal                 |
//!
//! "vault edited" = the src_rev recomputed from the file differs from the
//! file's own `mx_src_rev` (or from the manifest's). "store changed" = the
//! node's current `supersede::revision` differs from the file's `mx_rev`.
//!
//! An `edit` is shaped for the existing supersede path: a reviewer saves
//! `new` as a node, then `POST /supersede/propose {old_id, new_id}` with
//! `base_rev` as the signed old revision. An `edit` whose `base_rev` no
//! longer matches is refused there (409) -- the same guard, twice.
//!
//! Disable: `SUBSTRATE_VAULT_IMPORT=0` refuses the tool (rollback flag).

use crate::store::Store;
use crate::vault_export::{
    load_manifest, norm_tags, parse, read_node, walk_md, ManifestEntry, Parsed,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

pub const CONFLICT_DIR: &str = "_conflicts";
pub const IMPORT_FLAG: &str = "SUBSTRATE_VAULT_IMPORT";

pub fn import_enabled() -> bool {
    std::env::var(IMPORT_FLAG)
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
}

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub files_scanned: u64,
    pub index_files: u64,
    pub unchanged: u64,
    pub stale_in_vault: u64,
    pub edit_proposals: u64,
    pub conflicts: u64,
    pub retire_proposals: u64,
    pub add_proposals: u64,
    pub unknown_ids: u64,
    pub duplicate_ids: u64,
    pub store_missing: u64,
    /// edits on notes exported with redactions: proposed as not applicable
    pub redacted_edits: u64,
    pub conflict_notes: Vec<String>,
    pub applied: u64,
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .into_owned()
}

fn proposed_title(p: &Parsed) -> String {
    let old = p.title.clone().unwrap_or_default();
    match &p.heading {
        // heading edited away from what export would have shown
        Some(h) if !old.trim().is_empty() && h.trim() != old.trim().replace(['\n', '\r'], " ") => {
            h.trim().to_string()
        }
        Some(h) if old.trim().is_empty() && p.id.is_none() => h.trim().to_string(),
        _ => old,
    }
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), String> {
    crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false).map_err(|e| {
        format!(
            "refusing symlink or non-directory path {}: {e}",
            dir.display()
        )
    })
}

/// Write a conflict note without ever overwriting anything or following symlinks.
fn write_conflict_note(vault: &Path, name: &str, text: &str) -> Result<PathBuf, String> {
    let dir = vault.join(CONFLICT_DIR);
    ensure_non_symlink_dir(&dir)?;
    let mut n = 0u32;
    loop {
        let f = if n == 0 {
            dir.join(format!("{name}.conflict.md"))
        } else {
            dir.join(format!("{name}.conflict-{n}.md"))
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&f) {
            Ok(mut fh) => {
                use std::io::Write;
                if !fh
                    .metadata()
                    .map_err(|e| e.to_string())?
                    .file_type()
                    .is_file()
                {
                    return Err(format!(
                        "refusing non-regular conflict note {}",
                        f.display()
                    ));
                }
                fh.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                fh.sync_all().map_err(|e| e.to_string())?;
                return Ok(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Run the import. Read-only on the store; writes ONLY `proposals_out` and
/// new files under `<vault>/_conflicts/`.
pub fn import(
    st: &Store,
    vault: &Path,
    proposals_out: &Path,
    now: i64,
) -> Result<ImportReport, String> {
    if !import_enabled() {
        return Err(format!("vault import disabled ({IMPORT_FLAG}=0)"));
    }
    let manifest: Vec<ManifestEntry> = load_manifest(vault)?;
    let by_id: HashMap<u64, &ManifestEntry> = manifest.iter().map(|e| (e.id, e)).collect();
    let mut rep = ImportReport::default();
    let mut out: Vec<Value> = Vec::new();
    let mut seen: BTreeMap<u64, String> = BTreeMap::new();

    for f in walk_md(vault, &[CONFLICT_DIR]) {
        rep.files_scanned += 1;
        let Ok(text) = crate::vault_export::read_regular_utf8_nofollow(&f, 16 * 1024 * 1024) else {
            continue;
        };
        let p = parse(&text);
        let path = rel(vault, &f);
        if p.fm
            .get("mx_kind")
            .map(|v| v.contains("index"))
            .unwrap_or(false)
        {
            rep.index_files += 1;
            continue;
        }
        let Some(id) = p.id else {
            rep.add_proposals += 1;
            let title = p.heading.clone().unwrap_or_else(|| {
                f.file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
            out.push(json!({
                "kind": "add", "path": path, "proposer": "vault-import", "created_at": now,
                "applied": false,
                "new": {"title": title, "content": p.content, "namespace": p.ns.clone().unwrap_or_else(|| "vault/inbox".into()), "tags": p.tags},
            }));
            continue;
        };
        if let Some(first) = seen.get(&id) {
            // a copied note: the first path (sorted) is the note; this one is new material
            rep.duplicate_ids += 1;
            out.push(json!({
                "kind": "add", "path": path, "duplicate_of_path": first, "duplicate_of_id": id,
                "proposer": "vault-import", "created_at": now, "applied": false,
                "new": {"title": proposed_title(&p), "content": p.content, "namespace": p.ns, "tags": p.tags},
            }));
            continue;
        }
        seen.insert(id, path.clone());
        let entry = by_id.get(&id).copied();
        if entry.is_none() {
            rep.unknown_ids += 1;
        }
        let cur = p.current_src_rev();
        let fm_src = p.src_rev.clone().unwrap_or_default();
        let vault_edited = cur != fm_src || entry.map(|e| e.src_rev != cur).unwrap_or(false);
        let node = read_node(st, id);
        let base_rev = p
            .rev
            .clone()
            .or_else(|| entry.map(|e| e.rev.clone()))
            .unwrap_or_default();
        let store_rev = node.as_ref().map(crate::supersede::revision);
        if node.is_none() {
            rep.store_missing += 1;
        }
        let store_changed = store_rev.as_deref() != Some(base_rev.as_str());
        if !vault_edited {
            if store_changed {
                rep.stale_in_vault += 1;
            } else {
                rep.unchanged += 1;
            }
            continue;
        }
        let old_tags = entry.map(|e| e.tags.clone()).unwrap_or_default();
        let new_tags = norm_tags(&p.tags);
        let tags_add: Vec<&String> = new_tags.iter().filter(|t| !old_tags.contains(t)).collect();
        let tags_remove: Vec<&String> = old_tags.iter().filter(|t| !new_tags.contains(t)).collect();
        let content_changed = node
            .as_ref()
            .map(|n| n.content != p.content)
            .unwrap_or(true);
        let title = proposed_title(&p);
        if store_changed {
            rep.conflicts += 1;
            let name = f
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| id.to_string());
            let (s_title, s_content, s_state) = match &node {
                Some(n) => (
                    n.title.clone(),
                    n.content.clone(),
                    crate::vault_export::state_str(&n.state).to_string(),
                ),
                None => (
                    String::new(),
                    "(node missing from store)".into(),
                    "missing".into(),
                ),
            };
            let note = format!(
                "---\nmx_kind: \"conflict\"\nmx_conflict_id: {id}\nmx_conflict_path: {}\nmx_base_rev: {}\nmx_store_rev: {}\n---\n\
                 # Conflict on node {id}\n\nBoth the vault note and the store changed since export. Nothing was \
                 overwritten. Resolve by editing the vault note again after a fresh export, or approve one side \
                 through the supersede queue.\n\n## Vault version ({path})\n\nTitle: {}\n\n````\n{}\n````\n\n\
                 ## Store version (state {s_state})\n\nTitle: {}\n\n````\n{}\n````\n",
                serde_json::to_string(&path).unwrap(),
                serde_json::to_string(&base_rev).unwrap(),
                serde_json::to_string(&store_rev).unwrap(),
                crate::vault_export::esc(&title),
                crate::vault_export::esc(&p.content),
                crate::vault_export::esc(&s_title),
                crate::vault_export::esc(&s_content),
            );
            let cf = write_conflict_note(vault, &name, &note)?;
            let cfr = rel(vault, &cf);
            rep.conflict_notes.push(cfr.clone());
            out.push(json!({
                "kind": "conflict", "node_id": id, "path": path, "conflict_note": cfr,
                "base_rev": base_rev, "store_rev": store_rev, "proposer": "vault-import",
                "created_at": now, "applied": false, "applicable": false,
            }));
            continue;
        }
        rep.edit_proposals += 1;
        // a note exported with `[REDACTED:<kind>]` placeholders must never be
        // proposed back as the node's content: the placeholder would replace
        // the original text in the store.
        let redacted =
            p.fm.get("mx_redacted")
                .and_then(|v| {
                    let t = v.trim_matches(|c| c == ' ' || c == '\t');
                    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| t.parse::<u64>().ok())
                        .flatten()
                })
                .unwrap_or(0);
        if redacted > 0 {
            rep.redacted_edits += 1;
        }
        out.push(json!({
            "kind": "edit", "node_id": id, "path": path, "base_rev": base_rev,
            "proposer": "vault-import", "created_at": now, "applied": false,
            "redacted_export": redacted > 0,
            "applicable": redacted == 0,
            "content_changed": content_changed,
            "tags_add": tags_add, "tags_remove": tags_remove,
            "new": {"title": title, "content": p.content, "namespace": node.as_ref().map(|n| n.namespace.clone()), "tags": new_tags},
            "supersede": {"route": "POST /supersede/propose", "old_id": id, "old_rev": base_rev,
                          "reason": "vault edit", "new_id": null},
        }));
    }

    // deletions: in the manifest, no file carries the id
    for e in &manifest {
        if seen.contains_key(&e.id) {
            continue;
        }
        let node = read_node(st, e.id);
        let store_rev = node.as_ref().map(crate::supersede::revision);
        rep.retire_proposals += 1;
        out.push(json!({
            "kind": "retire", "node_id": e.id, "path": e.path, "base_rev": e.rev,
            "store_rev": store_rev, "store_changed_since_export": store_rev.as_deref() != Some(e.rev.as_str()),
            "reason": "deleted in vault", "proposer": "vault-import", "created_at": now, "applied": false,
        }));
    }

    if let Some(d) = proposals_out.parent() {
        if !d.as_os_str().is_empty() {
            ensure_non_symlink_dir(d)?;
        }
    }
    let mut buf = String::new();
    for v in &out {
        buf.push_str(&v.to_string());
        buf.push('\n');
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts
        .open(proposals_out)
        .map_err(|e| format!("write {}: {e}", proposals_out.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", proposals_out.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular path {}",
            proposals_out.display()
        ));
    }
    use std::io::Write;
    f.write_all(buf.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write {}: {e}", proposals_out.display()))?;
    #[cfg(unix)]
    if let Some(d) = proposals_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(df) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(d)
        {
            let _ = df.sync_all();
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_export::tests::{fixture, tmpdir};
    use crate::vault_export::{export, open_readonly, ExportOpts};

    fn sha(p: &Path) -> String {
        blake3::hash(&std::fs::read(p).unwrap())
            .to_hex()
            .to_string()
    }

    fn read_jsonl(p: &Path) -> Vec<Value> {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn setup(tag: &str) -> (PathBuf, PathBuf, PathBuf, Vec<ManifestEntry>) {
        let (dir, file) = fixture(tag);
        let out = tmpdir(&format!("{tag}-vault"));
        let st = open_readonly(&file).unwrap();
        export(&st, &out, &ExportOpts::default()).unwrap();
        drop(st);
        let m = load_manifest(&out).unwrap();
        (dir, file, out, m)
    }

    #[test]
    fn w3p5_untouched_vault_yields_no_proposals() {
        let (dir, file, out, _) = setup("noop");
        let st = open_readonly(&file).unwrap();
        let pf = out.with_extension("proposals.jsonl");
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(r.unchanged, 6, "{r:?}");
        assert_eq!(
            r.edit_proposals + r.conflicts + r.retire_proposals + r.add_proposals,
            0
        );
        assert!(read_jsonl(&pf).is_empty());
        let _ = (std::fs::remove_dir_all(&out), std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn w3p5_vault_edit_is_a_proposal_never_applied() {
        let (dir, file, out, m) = setup("edit");
        let store_before = sha(&file);
        let e = m.iter().find(|e| e.id == 2).unwrap();
        let fp = out.join(&e.path);
        let t = std::fs::read_to_string(&fp).unwrap();
        let t = t
            .replace("Ship Y in Q2.", "Ship Y in Q3, Sam moved it.")
            .replace(
                "mx_tags: [\"q2\",\"roadmap\"]",
                "mx_tags: [\"roadmap\",\"q3\"]",
            );
        std::fs::write(&fp, &t).unwrap();
        let st = open_readonly(&file).unwrap();
        let pf = out.with_extension("proposals.jsonl");
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(
            (r.edit_proposals, r.conflicts, r.retire_proposals, r.applied),
            (1, 0, 0, 0),
            "{r:?}"
        );
        let v = read_jsonl(&pf);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0]["kind"], "edit");
        assert_eq!(v[0]["node_id"], 2);
        assert_eq!(v[0]["applied"], false);
        assert_eq!(v[0]["new"]["content"], "Ship Y in Q3, Sam moved it.");
        assert_eq!(v[0]["tags_add"], json!(["q3"]));
        assert_eq!(v[0]["tags_remove"], json!(["q2"]));
        assert_eq!(v[0]["base_rev"], json!(e.rev));
        drop(st);
        assert_eq!(sha(&file), store_before, "import must not write the store");
        assert_eq!(
            read_node(&open_readonly(&file).unwrap(), 2)
                .unwrap()
                .content,
            "Ship Y in Q2."
        );
        let _ = (std::fs::remove_dir_all(&out), std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn w3p5_redacted_note_round_trips_noop_and_edit_is_not_applicable() {
        let (dir, file) = fixture("redact-imp");
        {
            let mut st = crate::store::Store::open(&dir, 1).unwrap();
            st.put_node(&crate::vault_export::tests::mk(
                20,
                "audit",
                "saw a github_pat_11ABCD prefix in a log",
                "audit/notes",
            ))
            .unwrap();
            st.commit().unwrap();
        }
        let out = tmpdir("redact-imp-vault");
        let st = open_readonly(&file).unwrap();
        let rep = export(&st, &out, &ExportOpts::default()).unwrap();
        assert_eq!(
            (rep.redacted_notes, rep.redactions_total),
            (1, 1),
            "{rep:?}"
        );
        drop(st);
        let m = load_manifest(&out).unwrap();
        let st = open_readonly(&file).unwrap();
        let pf = out.with_extension("proposals.jsonl");
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(r.unchanged, 7, "{r:?}");
        assert_eq!(
            r.edit_proposals + r.conflicts + r.retire_proposals + r.add_proposals,
            0
        );
        let e = m.iter().find(|e| e.id == 20).unwrap();
        let fp = out.join(&e.path);
        let t = std::fs::read_to_string(&fp)
            .unwrap()
            .replace("in a log", "in a log, rotated");
        std::fs::write(&fp, &t).unwrap();
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(
            (r.edit_proposals, r.redacted_edits, r.applied),
            (1, 1, 0),
            "{r:?}"
        );
        let v = read_jsonl(&pf);
        assert_eq!(v[0]["redacted_export"], true);
        assert_eq!(v[0]["applicable"], false);
        let _ = (std::fs::remove_dir_all(&out), std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn w3p5_both_sides_edit_gives_conflict_note_and_no_overwrite() {
        let (dir, file, out, m) = setup("conflict");
        let e = m.iter().find(|e| e.id == 5).unwrap();
        let fp = out.join(&e.path);
        let t = std::fs::read_to_string(&fp)
            .unwrap()
            .replace("\nharness\n", "\nharness, edited in Obsidian\n");
        std::fs::write(&fp, &t).unwrap();
        let vault_file_before = sha(&fp);
        // store side changes too (a writer, not the vault)
        {
            let mut st = crate::store::Store::open(&dir, 1).unwrap();
            let mut n = st.get_node(5).unwrap().unwrap();
            n.content = "harness, edited by a bot".into();
            n.content_hash = *blake3::hash(n.content.as_bytes()).as_bytes();
            st.put_node(&n).unwrap();
            st.commit().unwrap();
        }
        let store_before = sha(&file);
        let st = open_readonly(&file).unwrap();
        let pf = out.with_extension("proposals.jsonl");
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(
            (r.conflicts, r.edit_proposals, r.retire_proposals),
            (1, 0, 0),
            "{r:?}"
        );
        let v = read_jsonl(&pf);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0]["kind"], "conflict");
        assert_eq!(v[0]["applicable"], false);
        // conflict note exists, carries both versions
        let note = std::fs::read_to_string(out.join(&r.conflict_notes[0])).unwrap();
        assert!(
            note.contains("edited in Obsidian") && note.contains("edited by a bot"),
            "{note}"
        );
        // no overwrite on either side
        assert_eq!(sha(&fp), vault_file_before);
        drop(st);
        assert_eq!(sha(&file), store_before);
        assert_eq!(
            read_node(&open_readonly(&file).unwrap(), 5)
                .unwrap()
                .content,
            "harness, edited by a bot"
        );
        // a second import never overwrites the first conflict note
        let st = open_readonly(&file).unwrap();
        let r2 = import(&st, &out, &pf, 2).unwrap();
        assert_ne!(r2.conflict_notes[0], r.conflict_notes[0]);
        assert_eq!(
            std::fs::read_to_string(out.join(&r.conflict_notes[0])).unwrap(),
            note
        );
        let _ = (std::fs::remove_dir_all(&out), std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn w3p5_delete_gives_only_a_retire_proposal() {
        let (dir, file, out, m) = setup("delete");
        let store_before = sha(&file);
        let e = m.iter().find(|e| e.id == 1).unwrap();
        // "delete" = moved aside out of the vault (this test deletes nothing real)
        let aside = tmpdir("delete-aside");
        std::fs::create_dir_all(&aside).unwrap();
        std::fs::rename(out.join(&e.path), aside.join("moved.md")).unwrap();
        let st = open_readonly(&file).unwrap();
        let pf = out.with_extension("proposals.jsonl");
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(
            (
                r.retire_proposals,
                r.edit_proposals,
                r.conflicts,
                r.add_proposals
            ),
            (1, 0, 0, 0),
            "{r:?}"
        );
        let v = read_jsonl(&pf);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0]["kind"], "retire");
        assert_eq!(v[0]["node_id"], 1);
        assert_eq!(v[0]["applied"], false);
        drop(st);
        assert_eq!(sha(&file), store_before);
        assert!(read_node(&open_readonly(&file).unwrap(), 1).is_some());
        let _ = (
            std::fs::remove_dir_all(&out),
            std::fs::remove_dir_all(&dir),
            std::fs::remove_dir_all(&aside),
        );
    }

    #[test]
    fn w3p5_new_file_is_add_proposal() {
        let (dir, file, out, _) = setup("add");
        std::fs::write(
            out.join("Notes/My new idea.md"),
            "# My new idea\n\nwrite it down\n",
        )
        .unwrap();
        let st = open_readonly(&file).unwrap();
        let pf = out.with_extension("proposals.jsonl");
        let r = import(&st, &out, &pf, 1).unwrap();
        assert_eq!(
            (r.add_proposals, r.edit_proposals, r.retire_proposals),
            (1, 0, 0),
            "{r:?}"
        );
        let v = read_jsonl(&pf);
        assert_eq!(v[0]["kind"], "add");
        assert_eq!(v[0]["new"]["content"], "write it down");
        let _ = (std::fs::remove_dir_all(&out), std::fs::remove_dir_all(&dir));
    }
}
