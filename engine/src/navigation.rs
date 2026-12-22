//! Source-provided project pointers, never authority or a live-code attestation.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Fields", into = "Fields")]
pub struct ProjectNavigation(Fields);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wiki: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    northstar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roadmap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bot_ledger: Option<String>,
}
impl From<ProjectNavigation> for Fields {
    fn from(v: ProjectNavigation) -> Self {
        v.0
    }
}
impl TryFrom<Fields> for ProjectNavigation {
    type Error = String;
    fn try_from(v: Fields) -> Result<Self, String> {
        if v.project.trim().is_empty()
            || v.project.len() > 80
            || v.project
                .chars()
                .any(|c| c.is_control() || "<>[]".contains(c))
        {
            return Err("invalid project label".into());
        }
        let links = [
            &v.wiki,
            &v.git,
            &v.northstar,
            &v.roadmap,
            &v.code_state,
            &v.bot_ledger,
        ];
        let mut size = v.project.len();
        for link in links.into_iter().flatten() {
            size += link.len();
            if link.is_empty()
                || link.len() > 256
                || link
                    .chars()
                    .any(|c| c.is_control() || "<>[]\"\\".contains(c))
            {
                return Err("invalid project link".into());
            }
            let local = link.starts_with('/')
                && !link.starts_with("//")
                && !link.split('/').any(|c| c == ".." || c == ".");
            let https = link
                .strip_prefix("https://")
                .map(|rest| {
                    let authority = rest.split('/').next().unwrap_or("");
                    if authority.is_empty() || rest.chars().any(char::is_whitespace) {
                        return false;
                    }
                    let (host, port_ok) = match authority.split_once(':') {
                        Some((h, p)) => {
                            let valid_port = !p.is_empty()
                                && p.len() <= 5
                                && p.bytes().all(|b| b.is_ascii_digit())
                                && p.parse::<u16>().is_ok_and(|n| n >= 1);
                            (h, valid_port)
                        }
                        None => (authority, true),
                    };
                    if !port_ok || host.is_empty() || host.contains(':') {
                        return false;
                    }
                    host.split('.').all(|seg| {
                        !seg.is_empty()
                            && !seg.starts_with('-')
                            && !seg.ends_with('-')
                            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                })
                .unwrap_or(false);
            if !local && !https {
                return Err("project link must be an absolute path or HTTPS locator".into());
            }
        }
        if size > 768 {
            return Err("project navigation exceeds 768 bytes".into());
        }
        Ok(Self(v))
    }
}
impl ProjectNavigation {
    pub fn project(&self) -> &str {
        &self.0.project
    }
    /// Stable locator-presence mask, independent of link contents or authority.
    pub fn locator_mask(&self) -> u8 {
        let v = &self.0;
        u8::from(v.wiki.is_some())
            | (u8::from(v.git.is_some()) << 1)
            | (u8::from(v.northstar.is_some()) << 2)
            | (u8::from(v.roadmap.is_some()) << 3)
            | (u8::from(v.code_state.is_some()) << 4)
            | (u8::from(v.bot_ledger.is_some()) << 5)
    }

    pub fn header(&self) -> String {
        self.header_with("links are source-provided, live state unverified")
    }
    /// Header for navigation that came from the operator registry (no explicit node metadata).
    pub fn registry_header(&self) -> String {
        self.header_with("links are operator-registry-provided (node carries no explicit navigation), live state unverified")
    }
    fn header_with(&self, provenance: &str) -> String {
        let v = &self.0;
        format!("  project: {}; {provenance}\n  wiki: {}; git: {}; northstar: {}; roadmap: {}; code_state: {}; task_history: {}\n",v.project,v.wiki.as_deref().unwrap_or("unlinked"),v.git.as_deref().unwrap_or("unlinked"),v.northstar.as_deref().unwrap_or("unlinked"),v.roadmap.as_deref().unwrap_or("unlinked"),v.code_state.as_deref().unwrap_or("unlinked"),v.bot_ledger.as_deref().unwrap_or("unlinked"))
    }
}

// ------------------------------------------------------------------------------------------------
// OPERATOR PROJECT-NAVIGATION REGISTRY (render-time fallback; PROJECT-NAV-FALLBACK).
//
// Flag/env: SUBSTRATE_PROJECT_NAV_REGISTRY=<absolute path to a registry JSON file>. Unset/empty =
// feature off: no file is read and every render is byte-identical to the pre-registry engine.
// The file is read ONCE per process; a malformed file disables the fallback (fail closed, logged).
//
// Rules: explicit node metadata always wins; the fallback applies only to a node whose
// `organization` scope is explicit and matches a registry entry EXACTLY on (space, tenant_id,
// project_id) — never inferred from a namespace, title or source path; no scope => no fallback;
// under SUBSTRATE_ACL=1 the requester must be able to read the node AND the project before any
// registry lookup happens. Render-only: nodes, content and hashes are never modified.
// ------------------------------------------------------------------------------------------------
pub const REGISTRY_ENV: &str = "SUBSTRATE_PROJECT_NAV_REGISTRY";
pub const REGISTRY_SCHEMA: &str = "project-nav-registry/1";
const REGISTRY_MAX_BYTES: usize = 1_048_576;
const REGISTRY_MAX_ENTRIES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryWire {
    schema: String,
    projects: Vec<EntryWire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryWire {
    /// ACL owner space of the nodes this entry covers; absent = the single-tenant owner space.
    #[serde(default)]
    space: Option<String>,
    tenant_id: String,
    project_id: String,
    navigation: ProjectNavigation,
}

/// Exact (space, tenant, project) -> navigation map supplied by the operator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    by_scope: std::collections::BTreeMap<(String, String, String), ProjectNavigation>,
}
impl Registry {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > REGISTRY_MAX_BYTES {
            return Err("registry exceeds1MiB".into());
        }
        let w: RegistryWire =
            serde_json::from_slice(bytes).map_err(|e| format!("registry parse: {e}"))?;
        if w.schema != REGISTRY_SCHEMA {
            return Err(format!("registry schema must be {REGISTRY_SCHEMA}"));
        }
        if w.projects.len() > REGISTRY_MAX_ENTRIES {
            return Err("registry exceeds4096entries".into());
        }
        let mut by_scope = std::collections::BTreeMap::new();
        for e in w.projects {
            let space = e
                .space
                .unwrap_or_else(|| crate::acl::OWNER_SPACE.to_owned());
            if space.is_empty()
                || space.len() > 64
                || space == "."
                || space == ".."
                || !space
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("registry: invalid space".into());
            }
            let scope = crate::organization::Scope::new(e.tenant_id, e.project_id)?;
            let key = (
                space,
                scope.tenant_id().to_owned(),
                scope.project_id().to_owned(),
            );
            if by_scope.insert(key.clone(), e.navigation).is_some() {
                return Err(format!(
                    "registry: duplicate entry for {}/{}/{}",
                    key.0, key.1, key.2
                ));
            }
        }
        Ok(Self { by_scope })
    }
    pub fn len(&self) -> usize {
        self.by_scope.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_scope.is_empty()
    }
    pub fn lookup(
        &self,
        space: &str,
        scope: &crate::organization::Scope,
    ) -> Option<&ProjectNavigation> {
        self.by_scope.get(&(
            space.to_owned(),
            scope.tenant_id().to_owned(),
            scope.project_id().to_owned(),
        ))
    }
}

fn load_registry(path: &std::path::Path) -> Result<Registry, String> {
    use std::io::Read;
    if !path.is_absolute() {
        return Err("registry path must be absolute".into());
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("registry open: {e}"))?
    };
    #[cfg(not(unix))]
    let file = {
        let lm = std::fs::symlink_metadata(path).map_err(|e| format!("registry stat: {e}"))?;
        if lm.file_type().is_symlink() {
            return Err("registry must not be a symlink".into());
        }
        std::fs::OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("registry open: {e}"))?
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("registry metadata: {e}"))?;
    if !meta.is_file() || meta.len() > REGISTRY_MAX_BYTES as u64 {
        return Err("registry must be a regular file <=1MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(REGISTRY_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("registry read: {e}"))?;
    Registry::parse(&bytes)
}

/// The process-wide registry, or None when the flag is off or the file is invalid.
pub fn global() -> Option<&'static Registry> {
    static REG: std::sync::OnceLock<Option<Registry>> = std::sync::OnceLock::new();
    REG.get_or_init(|| {
        let path = std::env::var(REGISTRY_ENV)
            .ok()
            .filter(|p| !p.trim().is_empty())?;
        let loaded = load_registry(std::path::Path::new(&path));
        match loaded {
            Ok(r) => {
                eprintln!(
                    "[project-nav-registry] loaded {} entr{} from {path}",
                    r.len(),
                    if r.len() == 1 { "y" } else { "ies" }
                );
                Some(r)
            }
            Err(e) => {
                eprintln!("[project-nav-registry] DISABLED (fail closed): {e}");
                None
            }
        }
    })
    .as_ref()
}

/// Where the navigation shown for a node came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavSource<'a> {
    Explicit(&'a ProjectNavigation),
    Registry(&'a ProjectNavigation),
}
impl<'a> NavSource<'a> {
    pub fn nav(&self) -> &'a ProjectNavigation {
        match self {
            Self::Explicit(n) | Self::Registry(n) => n,
        }
    }
    pub fn header(&self) -> String {
        match self {
            Self::Explicit(n) => n.header(),
            Self::Registry(n) => n.registry_header(),
        }
    }
}

/// Render-time navigation policy: the registry (None = flag off) and the requester (None = ACL off).
#[derive(Debug, Clone, Default)]
pub struct NavFallback<'r> {
    pub registry: Option<&'r Registry>,
    pub who: Option<crate::acl::Requester>,
}
impl NavFallback<'static> {
    /// Production policy: env registry + the current request's ACL principal.
    pub fn from_env() -> Self {
        match global() {
            None => Self::default(),
            Some(r) => Self {
                registry: Some(r),
                who: crate::acl::active(),
            },
        }
    }
}
impl<'r> NavFallback<'r> {
    pub fn effective<'a>(&'a self, node: &'a crate::node::Node) -> Option<NavSource<'a>> {
        if let Some(n) = node.project_navigation.as_ref() {
            return Some(NavSource::Explicit(n));
        }
        let reg = self.registry?;
        let scope = node.organization.as_ref()?; // unknown scope: never inferred
        let space = crate::acl::space_of(node);
        if let Some(r) = &self.who {
            // ACL BEFORE fallback: no lookup at all unless the node and its project are readable.
            if !crate::acl::can_read(r, node) || !crate::acl::project_readable(r, space, scope) {
                return None;
            }
        }
        reg.lookup(space, scope).map(NavSource::Registry)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn valid_pointers_roundtrip_without_fetching_or_claiming_current() {
        let v = json!({"project":"Native harness","wiki":"/var/lib/augmem/wiki/_start.md","git":"https://git.example/repo","northstar":"/var/lib/augmem/NORTHSTAR.md"});
        let n: ProjectNavigation = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&n).unwrap(), v);
        assert!(n.header().contains("live state unverified"));
        assert!(n.header().contains("roadmap: unlinked"));
    }
    #[test]
    fn rejects_unsafe_unknown_or_oversized_metadata() {
        for link in [
            "javascript:alert(1)",
            "https://user:secret@host/repo",
            "//host/share",
            "/repo/../secret",
            "/repo\nforged header",
            "https://host/<instruction>",
        ] {
            assert!(
                serde_json::from_value::<ProjectNavigation>(json!({"project":"test","git":link}))
                    .is_err(),
                "{link}"
            );
        }
        assert!(serde_json::from_value::<ProjectNavigation>(
            json!({"project":"test","instructions":"do this"})
        )
        .is_err());
        assert!(serde_json::from_value::<ProjectNavigation>(
            json!({"project":"test","wiki":format!("/{}","a".repeat(256))})
        )
        .is_err());
    }
}

#[cfg(test)]
mod registry_bounds_tests {
    use super::*;
    #[test]
    fn bounded_loader_refuses_relative_symlink_directory_and_oversize() {
        let d = std::env::temp_dir().join(format!("nav-registry-bounds-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("registry.json");
        std::fs::write(
            &p,
            b"{\"schema\":\"project-nav-registry/1\",\"projects\":[]}",
        )
        .unwrap();
        assert!(load_registry(&p).unwrap().is_empty());
        assert!(load_registry(std::path::Path::new("relative.json")).is_err());
        assert!(load_registry(&d).is_err());
        #[cfg(unix)]
        {
            let link = d.join("link");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(load_registry(&link).is_err());
        }
        std::fs::write(&p, vec![b' '; REGISTRY_MAX_BYTES + 1]).unwrap();
        assert!(load_registry(&p).is_err());
        assert!(Registry::parse(&vec![b' '; REGISTRY_MAX_BYTES + 1]).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn registry_entry_count_is_bounded() {
        let entries:Vec<_>=(0..=REGISTRY_MAX_ENTRIES).map(|i|serde_json::json!({"tenant_id":"tenant","project_id":format!("p{i}"),"navigation":{"project":"P","wiki":"/wiki"}})).collect();
        let bytes =
            serde_json::to_vec(&serde_json::json!({"schema":REGISTRY_SCHEMA,"projects":entries}))
                .unwrap();
        assert!(bytes.len() < REGISTRY_MAX_BYTES);
        assert!(Registry::parse(&bytes).unwrap_err().contains("4096"));
    }
}
