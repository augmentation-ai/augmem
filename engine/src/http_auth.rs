//! Optional HTTP bearer token authentication and bind-policy hardening for the engine wire.
//!
//! Design invariants (Issue #1):
//! - Default bind remains `127.0.0.1` with zero breaking change when no auth token is configured.
//! - Non-loopback bind addresses (`!is_canonical_loopback(ip)`) are REFUSED before `TcpListener::bind`
//!   unless an HTTP auth token is configured.
//! - Bind addresses are parsed strictly as numeric `IpAddr` (rejecting hostnames like `localhost`
//!   so ambiguous DNS / `/etc/hosts` resolution cannot silently expose a non-loopback listener).
//! - Tokens are compared in constant time via fixed-length BLAKE3-256 digests (`Zeroizing<[u8; 32]>`),
//!   eliminating both byte-content and length timing side channels and avoiding holding raw token
//!   plaintext in long-lived structs.
//! - First-run token generation writes 256 bits of OS CSPRNG entropy (64 lowercase hex chars) using
//!   `create_new(true)` with mode `0600` on Unix and never logs token bytes.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Minimum length (bytes) for an accepted HTTP bearer token.
pub const MIN_TOKEN_BYTES: usize = 16;

/// Constant-time HTTP bearer token verifier holding only the BLAKE3-256 digest of the token.
#[derive(Clone)]
pub struct HttpAuthToken {
    digest: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for HttpAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HttpAuthToken([REDACTED])")
    }
}

/// Create `dir` (and any missing parents) without traversing symlinked ancestors.
pub(crate) fn ensure_dir_no_symlink_ancestors(dir: &Path, private_0700: bool) -> io::Result<()> {
    ensure_dir_no_symlink_ancestors_mode(dir, private_0700, private_0700)
}

/// Create `dir` (and any missing parents) at `0o700` without traversing symlinked ancestors,
/// leaving pre-existing directories untouched.
pub(crate) fn ensure_dir_created_0700_no_symlink_ancestors(dir: &Path) -> io::Result<()> {
    ensure_dir_no_symlink_ancestors_mode(dir, false, true)
}

fn ensure_dir_no_symlink_ancestors_mode(
    dir: &Path,
    chmod_existing_0700: bool,
    chmod_created_0700: bool,
) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    let anchor = loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(m) => {
                if crate::augmemdb::is_macos_system_root_symlink(&cur) {
                    if !std::fs::metadata(&cur).is_ok_and(|tm| tm.file_type().is_dir()) {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "directory must be a real non-symlink directory: {}",
                                cur.display()
                            ),
                        ));
                    }
                    break cur;
                }
                if m.file_type().is_symlink() || !m.file_type().is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "directory must be a real non-symlink directory: {}",
                            cur.display()
                        ),
                    ));
                }
                break cur;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
                    _ => break Path::new(".").to_path_buf(),
                }
            }
            Err(e) => return Err(e),
        }
    };
    let open_pinned = |p: &Path, chmod_0700: bool| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let allow_sys_root = crate::augmemdb::is_macos_system_root_symlink(p);
            let flags = if allow_sys_root {
                libc::O_DIRECTORY
            } else {
                libc::O_DIRECTORY | libc::O_NOFOLLOW
            };
            opts.custom_flags(flags);
            let dir_fd = opts.open(p)?;
            if !dir_fd.metadata()?.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("path is not a directory: {}", p.display()),
                ));
            }
            if chmod_0700 && !allow_sys_root {
                let _ = dir_fd.set_permissions(std::fs::Permissions::from_mode(0o700));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = chmod_0700;
            let m = std::fs::symlink_metadata(p)?;
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("path is not a directory: {}", p.display()),
                ));
            }
        }
        Ok(())
    };
    open_pinned(&anchor, false)?;
    for sub in missing.into_iter().rev() {
        match std::fs::create_dir(&sub) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let sm = std::fs::symlink_metadata(&sub)?;
        if sm.file_type().is_symlink() || !sm.file_type().is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "created path component must be a real non-symlink directory: {}",
                    sub.display()
                ),
            ));
        }
        open_pinned(&sub, chmod_created_0700)?;
    }
    open_pinned(dir, chmod_existing_0700)
}

impl HttpAuthToken {
    /// Validate and digest a raw bearer token string (trims trailing `\r`/`\n` only).
    pub fn from_raw(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.len() < MIN_TOKEN_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("HTTP auth token must be at least {MIN_TOKEN_BYTES} bytes"),
            ));
        }
        if trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "HTTP auth token must not contain whitespace or control characters",
            ));
        }
        let hash = blake3::hash(trimmed.as_bytes());
        Ok(Self {
            digest: Zeroizing::new(*hash.as_bytes()),
        })
    }

    /// Load an existing token from a regular, non-symlink file (O_NOFOLLOW | O_NONBLOCK, bounded).
    pub fn from_file(path: &Path) -> io::Result<Self> {
        use std::io::Read;
        const MAX_AUTH_TOKEN_FILE_BYTES: u64 = 64 * 1024;
        crate::augmemdb::refuse_symlink_ancestors(path)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = opts.open(path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("auth token path is not a regular file: {}", path.display()),
            ));
        }
        if meta.len() > MAX_AUTH_TOKEN_FILE_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "auth token file exceeds {MAX_AUTH_TOKEN_FILE_BYTES} bytes: {}",
                    path.display()
                ),
            ));
        }
        let mut buf = Zeroizing::new(Vec::with_capacity((meta.len() as usize).min(256)));
        f.take(MAX_AUTH_TOKEN_FILE_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_AUTH_TOKEN_FILE_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "auth token file grew past {MAX_AUTH_TOKEN_FILE_BYTES} bytes: {}",
                    path.display()
                ),
            ));
        }
        let raw_bytes = std::mem::take(&mut *buf);
        let content = Zeroizing::new(String::from_utf8(raw_bytes).map_err(|_| {
            io::Error::new(ErrorKind::InvalidData, "auth token file is not valid UTF-8")
        })?);
        Self::from_raw(&content)
    }

    /// Load an existing token file, or generate a 256-bit random hex token with mode `0600` on first run.
    /// Returns `(token, created)` where `created == true` only when this call created the file.
    pub fn load_or_generate_file(path: &Path) -> io::Result<(Self, bool)> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Ok((Self::from_file(path)?, false)),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_dir_no_symlink_ancestors(parent, true)?;
            }
        }

        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut raw[..])
            .map_err(|e| io::Error::other(format!("OS CSPRNG failed for auth token: {e}")))?;
        let mut hex = Zeroizing::new(String::with_capacity(65));
        for b in raw.iter() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let token = Self::from_raw(&hex)?;
        hex.push('\n');

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(path) {
            Ok(mut f) => {
                f.write_all(hex.as_bytes())?;
                f.sync_all()?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                }
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let mut dir_opts = OpenOptions::new();
                    dir_opts.read(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        dir_opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
                    }
                    if let Ok(d) = dir_opts.open(parent) {
                        let _ = d.sync_all();
                    }
                }
                Ok((token, true))
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok((Self::from_file(path)?, false)),
            Err(e) => Err(e),
        }
    }

    /// Constant-time check against a raw `Authorization` header value (`Bearer <token>`).
    pub fn verify_bearer_header(&self, header_value: &str) -> bool {
        let trimmed = header_value.trim();
        let Some((scheme, rest)) = trimmed.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return false;
        }
        let presented = rest.trim_start();
        if presented.is_empty()
            || presented
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return false;
        }
        let presented_hash = blake3::hash(presented.as_bytes());
        ct_eq_32(presented_hash.as_bytes(), &self.digest)
    }

    /// Verify an entire raw HTTP header block (CRLF/LF-separated lines).
    /// Rejects missing, malformed, wrong, or duplicate `Authorization` headers.
    pub fn verify_headers_block(&self, headers_block: &str) -> bool {
        let mut found: Option<&str> = None;
        for line in headers_block.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return false; // reject bare CR, NUL, or control chars (smuggling defense)
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("authorization") {
                if name != name.trim() {
                    return false; // RFC 9112 5.1: reject whitespace in header name
                }
                if found.is_some() {
                    return false; // reject duplicate Authorization headers
                }
                found = Some(value);
            }
        }
        match found {
            Some(v) => self.verify_bearer_header(v),
            None => false,
        }
    }
}

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// True for IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), and IPv4-mapped IPv6 loopback
/// (`::ffff:127.0.0.0/104`).
pub fn is_canonical_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback();
            }
            false
        }
    }
}

/// Parse a bind address strictly as a numeric IP address (rejects hostnames like `localhost`).
pub fn parse_bind_ip(raw: &str) -> io::Result<IpAddr> {
    let s = raw.trim();
    s.parse::<IpAddr>().map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid --bind IP address {s:?}: must be a numeric IP (e.g. 127.0.0.1 or ::1), not a hostname"
            ),
        )
    })
}

/// Server bind + authentication policy for the HTTP wire.
#[derive(Clone, Debug)]
pub struct BindPolicy {
    pub bind_ip: IpAddr,
    pub auth: Option<Arc<HttpAuthToken>>,
}

impl BindPolicy {
    /// Default policy: loopback-only (`127.0.0.1`), no auth token required.
    pub fn loopback_default() -> Self {
        Self {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            auth: None,
        }
    }

    /// Construct a validated policy, refusing any non-loopback bind without an auth token.
    pub fn new(bind_ip: IpAddr, auth: Option<Arc<HttpAuthToken>>) -> io::Result<Self> {
        if !is_canonical_loopback(bind_ip) && auth.is_none() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing to bind non-loopback address {bind_ip} without an HTTP auth token \
                     (--auth-token-file, --generate-auth-token, AUGMEM_AUTH_TOKEN_FILE, or AUGMEM_AUTH_TOKEN)"
                ),
            ));
        }
        Ok(Self { bind_ip, auth })
    }

    /// Defence-in-depth peer check: when bound to loopback, reject any non-loopback peer.
    /// Non-loopback peers are only reachable when the server was explicitly bound non-loopback
    /// with a mandatory bearer auth token.
    pub fn peer_allowed(&self, peer: Option<SocketAddr>) -> bool {
        if is_canonical_loopback(self.bind_ip) {
            peer.map(|p| is_canonical_loopback(p.ip())).unwrap_or(false)
        } else {
            // Non-loopback bind is only constructible when auth.is_some(); defence in depth.
            self.auth.is_some()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn bearer_verification_constant_time_and_strict() {
        let raw = "0123456789abcdef0123456789abcdef";
        let tok = HttpAuthToken::from_raw(raw).unwrap();
        assert!(tok.verify_bearer_header(&format!("Bearer {raw}")));
        assert!(tok.verify_bearer_header(&format!("bearer {raw}")));
        assert!(tok.verify_bearer_header(&format!("  BEARER   {raw}  ")));
        assert!(!tok.verify_bearer_header(raw));
        assert!(!tok.verify_bearer_header(&format!("Basic {raw}")));
        assert!(!tok.verify_bearer_header("Bearer "));
        let wrong = "wrong-token-value-123456";
        assert!(!tok.verify_bearer_header(&format!("Bearer {wrong}")));
        assert!(!tok.verify_bearer_header(&format!("Bearer {raw} extra")));
        assert_eq!(format!("{tok:?}"), "HttpAuthToken([REDACTED])");
    }

    #[test]
    fn headers_block_rejects_missing_wrong_and_duplicate() {
        let raw = "abcdef0123456789abcdef0123456789";
        let tok = HttpAuthToken::from_raw(raw).unwrap();
        assert!(tok.verify_headers_block(&format!(
            "Host: 127.0.0.1\r\nAuthorization: Bearer {raw}\r\n"
        )));
        assert!(!tok.verify_headers_block("Host: 127.0.0.1\r\n"));
        assert!(!tok.verify_headers_block(&format!(
            "Authorization: Bearer {raw}\r\nAuthorization: Bearer {raw}\r\n"
        )));
        let wrong_dup = "wrong-token-0000";
        assert!(!tok.verify_headers_block(&format!(
            "Authorization: Bearer {wrong_dup}\r\nAuthorization: Bearer {raw}\r\n"
        )));
    }

    #[test]
    fn short_or_whitespace_tokens_rejected() {
        assert!(HttpAuthToken::from_raw("").is_err());
        assert!(HttpAuthToken::from_raw("short-123").is_err());
        assert!(HttpAuthToken::from_raw("has space inside 12345678").is_err());
        assert!(HttpAuthToken::from_raw("has\ttab\tinside\t12345678").is_err());
        assert!(HttpAuthToken::from_raw("valid-token-value-12345\r\n").is_ok());
    }

    #[test]
    fn first_run_token_generation_mode_0600_and_idempotent_reload() {
        let dir =
            std::env::temp_dir().join(format!("augmem-http-auth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("http.token");

        let (t1, created1) = HttpAuthToken::load_or_generate_file(&path).unwrap();
        assert!(created1);
        let raw1 = std::fs::read_to_string(&path).unwrap();
        assert_eq!(raw1.trim().len(), 64);
        assert!(t1.verify_bearer_header(&format!("Bearer {}", raw1.trim())));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "generated token file must be 0600");
        }

        let (t2, created2) = HttpAuthToken::load_or_generate_file(&path).unwrap();
        assert!(!created2);
        assert!(t2.verify_bearer_header(&format!("Bearer {}", raw1.trim())));

        #[cfg(unix)]
        {
            let link = dir.join("sym.token");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(HttpAuthToken::from_file(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_policy_enforces_auth_for_non_loopback_and_rejects_hostnames() {
        assert!(parse_bind_ip("localhost").is_err());
        assert!(parse_bind_ip("example.com").is_err());
        assert_eq!(
            parse_bind_ip("127.0.0.1").unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_bind_ip("::1").unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );

        // Loopback works without auth
        let lo = BindPolicy::new(IpAddr::V4(Ipv4Addr::LOCALHOST), None).unwrap();
        assert!(lo.peer_allowed(Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999))));
        assert!(!lo.peer_allowed(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            9999
        ))));
        assert!(!lo.peer_allowed(None));

        // Non-loopback REFUSED without auth
        let err = BindPolicy::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(BindPolicy::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), None).is_err());
        assert!(BindPolicy::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None).is_err());

        // Non-loopback ALLOWED only with auth
        let tok = Arc::new(HttpAuthToken::from_raw("0123456789abcdef0123456789abcdef").unwrap());
        let remote = BindPolicy::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Some(tok)).unwrap();
        assert!(remote.peer_allowed(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
            5555
        ))));

        // Canonical loopback check handles IPv4-mapped IPv6
        let mapped_lo = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let mapped_pub = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped());
        assert!(is_canonical_loopback(mapped_lo));
        assert!(!is_canonical_loopback(mapped_pub));
    }
}
