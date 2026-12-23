//! Path jail for the ported tools' declared inputs (`a_path` / `b_path`). Std only. Replaces the hx-rs jail the v2 tools used
//! (resolve_in + check_denied + open_read): same rules, same deny-list names. A path must resolve (symlinks followed) inside one
//! root, no component may match the deny list, the final component is opened without following a symlink, and the open file is
//! re-verified through /proc/self/fd to still live under the root (closes the check-then-open race).
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// Same names the hx jail refuses by default.
pub const DEFAULT_DENY_NAMES: &[&str] = &[
    ".env",
    ".env.*",
    "id_rsa*",
    "id_ed25519*",
    "*.pem",
    "*.key",
    ".ssh",
    ".gnupg",
    ".netrc",
];

#[derive(Debug, Clone, PartialEq)]
pub enum JailErr {
    Policy(&'static str, &'static str),
    NotFound,
    Runtime(String),
}

/// `*`-only glob (the deny list needs nothing else).
pub fn fnmatch(name: &str, pat: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return name == pat;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || name.len() < first.len() + last.len() || !name.ends_with(last) {
        return false;
    }
    let mut at = first.len();
    let end = name.len() - last.len();
    for mid in &parts[1..parts.len() - 1] {
        match name[at..end].find(mid) {
            Some(i) => at += i + mid.len(),
            None => return false,
        }
    }
    true
}

/// Lexical normalisation (no filesystem access): collapses `.` and `..`.
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_real_non_symlink_root(r: &Path) -> bool {
    let mut cursor = PathBuf::new();
    for comp in r.components() {
        cursor.push(comp.as_os_str());
        let Ok(cm) = std::fs::symlink_metadata(&cursor) else {
            return false;
        };
        if cm.file_type().is_symlink() && !crate::augmemdb::is_macos_system_root_symlink(&cursor) {
            return false;
        }
    }
    let Ok(m) = std::fs::symlink_metadata(r) else {
        return false;
    };
    if m.file_type().is_symlink() || !m.file_type().is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(r)
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn roots_real(roots: &[PathBuf], enforce_nofollow: bool) -> Vec<(PathBuf, PathBuf)> {
    roots
        .iter()
        .filter(|r| !enforce_nofollow || is_real_non_symlink_root(r))
        .map(|r| {
            (
                lexical(r),
                std::fs::canonicalize(r).unwrap_or_else(|_| lexical(r)),
            )
        })
        .collect()
}

/// Resolve `path` for reading. `jail` = false (guard switched off, tests only) allows any path.
pub fn resolve_in(
    path: &str,
    roots: &[PathBuf],
    cwd: &Path,
    jail: bool,
) -> Result<(PathBuf, PathBuf), JailErr> {
    if path.is_empty() || path.contains('\0') || path.chars().count() > 4096 {
        return Err(JailErr::Policy("bad_path", "empty/NUL/too long"));
    }
    let p = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        cwd.join(path)
    };
    let rr = roots_real(roots, jail);
    if !jail {
        let real = std::fs::canonicalize(&p).map_err(|_| JailErr::NotFound)?;
        return Ok((
            real,
            rr.first()
                .map(|r| r.1.clone())
                .unwrap_or_else(|| PathBuf::from("/")),
        ));
    }
    let lex = lexical(&p);
    // lexical check first so a missing file outside the root never reveals whether it exists
    let Some((_, root_real)) = rr
        .iter()
        .find(|(l, c)| lex.starts_with(l) || lex.starts_with(c))
    else {
        return Err(JailErr::Policy(
            "outside_root",
            "resolved path is outside the allowed roots",
        ));
    };
    let real = std::fs::canonicalize(&p).map_err(|_| JailErr::NotFound)?;
    if !real.starts_with(root_real) {
        return Err(JailErr::Policy(
            "outside_root",
            "resolved path is outside the allowed roots",
        ));
    }
    Ok((real, root_real.clone()))
}

pub fn check_denied(real: &Path, root_real: &Path, deny: &[String]) -> Result<(), JailErr> {
    let rel = real.strip_prefix(root_real).unwrap_or(real);
    for comp in rel.components() {
        let c = comp.as_os_str().to_string_lossy();
        if deny.iter().any(|pat| fnmatch(&c, pat)) {
            return Err(JailErr::Policy(
                "denied_name",
                "component matches deny list",
            ));
        }
    }
    Ok(())
}

/// Open a regular file read-only without following a final symlink, and re-verify through /proc that it is under the root.
pub fn open_read(
    real: &Path,
    root_real: &Path,
    jail: bool,
) -> Result<(std::fs::File, u64), JailErr> {
    crate::augmemdb::refuse_symlink_ancestors(real)
        .map_err(|_| JailErr::Policy("symlink_ancestor", "symlink ancestor component refused"))?;
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = o.open(real).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            JailErr::NotFound
        } else {
            JailErr::Runtime(e.to_string())
        }
    })?;
    let md = f.metadata().map_err(|e| JailErr::Runtime(e.to_string()))?;
    let is_special = {
        #[cfg(unix)]
        {
            let ft = md.file_type();
            ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device()
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    if !md.is_file() || is_special {
        return Err(JailErr::Policy("not_regular", "not a regular file"));
    }
    #[cfg(target_os = "linux")]
    if jail {
        use std::os::fd::AsRawFd;
        let back =
            std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).unwrap_or_default();
        if !back.starts_with(root_real) {
            return Err(JailErr::Policy("outside_root", "fd escaped the root"));
        }
    }
    let _ = jail;
    Ok((f, md.len()))
}

pub fn read_capped(mut f: std::fs::File, cap: u64) -> Result<String, JailErr> {
    let mut s = String::new();
    let read_limit = cap.saturating_add(1);
    f.by_ref()
        .take(read_limit)
        .read_to_string(&mut s)
        .map_err(|e| JailErr::Runtime(format!("read failed: {e}")))?;
    if cap < u64::MAX && (s.len() as u64) > cap {
        return Err(JailErr::Policy("too_large", "input exceeds size cap"));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn glob_matches_the_deny_list_shapes() {
        for (n, p, want) in [
            (".env", ".env", true),
            (".env.local", ".env.*", true),
            ("id_rsa.pub", "id_rsa*", true),
            ("a.pem", "*.pem", true),
            ("key.txt", "*.key", false),
            ("data.tsv", "*.pem", false),
            ("x", "x*y", false),
            ("xay", "x*y", true),
        ] {
            assert_eq!(fnmatch(n, p), want, "{n} vs {p}");
        }
    }
}
