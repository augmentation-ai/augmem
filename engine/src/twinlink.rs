//! TWINLINK: retro-backfill of engine-twin links on an existing store COPY. Groups = the ENGINE
//! twin key (content_hash + normalized source path) exactly as `twin::TwinIndex` and ingest-time
//! SUBSTRATE_TWIN_LINK use. Head = lowest id in the group (same tie-break as TwinIndex::observe's
//! first-write-wins on sorted ids). ADD-ONLY: sets `twin_of` on members whose value is None; never
//! clears or rewrites an existing link; nothing is deleted or hidden. Safety: --store is MANDATORY;
//! refuses a store any running process holds (same /proc fd scan as twincensus); dry-run by
//! default, --apply to write.

use crate::twinkey::source_path_key;
use std::collections::HashMap;
use std::path::Path;

pub struct Report {
    pub groups: u64,
    pub members: u64,
    pub already_linked: u64,
    pub linked: u64,
    pub head_self_skipped: u64,
    pub refused: String,
}

fn held_by_pid(store: &Path) -> Option<u32> {
    let name = store.file_name()?.to_string_lossy().into_owned();
    let mut buf = [0u8; 64];
    for ent in std::fs::read_dir("/proc").ok()? {
        let pid: u32 = ent.ok()?.file_name().to_string_lossy().parse().ok()?;
        if pid == std::process::id() {
            continue;
        }
        let fd_dir = format!("/proc/{pid}/fd");
        let mut ok = true;
        let mut found = false;
        if let Ok(it) = std::fs::read_dir(&fd_dir) {
            for f in it {
                let f = match f {
                    Ok(f) => f,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                };
                if let Ok(t) = std::fs::read_link(f.path()) {
                    if t.file_name().map(|n| n == name.as_str()).unwrap_or(false) {
                        // Same basename anywhere in the path counts only if
                        // the parent matches the target dir.
                        if t.parent() == store.parent() {
                            found = true;
                            break;
                        }
                    }
                    let _ = &mut buf;
                }
            }
        }
        if !ok {
            continue;
        }
        if found {
            return Some(pid);
        }
    }
    None
}

pub fn run(store_dir: &Path, apply: bool, map_out: Option<&Path>) -> Result<Report, String> {
    if let Some(pid) = held_by_pid(store_dir) {
        return Err(format!(
            "REFUSED: store is held open by pid {pid}; refusing to touch a store a running process holds"
        ));
    }
    let mut st = crate::store::Store::open(store_dir, 64).map_err(|e| e.to_string())?;
    // Pass 1: collect (content_hash, path_key) -> ids, live units only, id order.
    let mut keyed: HashMap<([u8; 32], String), Vec<u64>> = HashMap::new();
    let mut already = 0u64;
    st.for_each_node(&mut |n| {
        let live = n.valid_to.is_none();
        if !live {
            return true;
        }
        if n.twin_of.is_some() {
            already += 1;
        }
        if let Some(k) = n.source.as_deref().and_then(source_path_key) {
            keyed.entry((n.content_hash, k)).or_default().push(n.id);
        }
        true
    });
    let mut groups = 0u64;
    let mut members = 0u64;
    let mut head_self = 0u64;
    let mut to_link: Vec<(u64, u64)> = Vec::new();
    let mut keys: Vec<_> = keyed.into_iter().collect();
    keys.sort_by(|a, b| a.1.cmp(&b.1));
    for (_k, mut ids) in keys {
        if ids.len() < 2 {
            continue;
        }
        ids.sort_unstable();
        let head = ids[0];
        groups += 1;
        for &m in &ids[1..] {
            members += 1;
            if m == head {
                head_self += 1;
                continue;
            }
            to_link.push((m, head));
        }
    }
    if let Some(mp) = map_out {
        use std::io::Write;
        if let Some(parent) = mp.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::http_auth::ensure_dir_no_symlink_ancestors(parent, false)
                .map_err(|e| format!("map_out parent {}: {e}", parent.display()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = opts.open(mp).map_err(|e| e.to_string())?;
        if !f
            .metadata()
            .map_err(|e| e.to_string())?
            .file_type()
            .is_file()
        {
            return Err(format!(
                "refusing non-regular map_out path {}",
                mp.display()
            ));
        }
        for (m, head) in &to_link {
            writeln!(f, "{{\"member\":{},\"head\":{}}}", m, head).map_err(|e| e.to_string())?;
        }
    }
    let mut linked = 0u64;
    if apply {
        for (m, head) in &to_link {
            if let Ok(Some(mut node)) = st.get_node(*m) {
                if node.twin_of.is_none() {
                    node.twin_of = Some(*head);
                    if st.put_node(&node).is_ok() {
                        linked += 1;
                    }
                }
            }
        }
        st.commit().map_err(|e| e.to_string())?;
    }
    Ok(Report {
        groups,
        members,
        already_linked: already,
        linked,
        head_self_skipped: head_self,
        refused: String::new(),
    })
}
