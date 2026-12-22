//! Browser-origin guard for the loopback HTTP wire (augmem 0.3.2).
//!
//! The default `augmem start` listener has no token, so any web page the user opens could reach it:
//! a cross-origin `text/plain` POST is a "simple request" (no preflight) and wrote memory, and a
//! DNS-rebinding name that resolves to 127.0.0.1 could read nodes and context. This module is the
//! one place that decides, from the request's own headers, whether the request may be served:
//!
//! - `Host` must be present exactly once (HTTP/1.1) and, on a loopback bind, must be one of
//!   `localhost`, `127.0.0.1`, `[::1]`, each bare or with the port this socket is listening on;
//! - `Origin`, when present, must be exactly one header and must be the server's own origin
//!   (`http://` + the Host value); `Origin: null` and every foreign origin are refused;
//! - every write (POST, PUT, PATCH, DELETE) must carry exactly one `Content-Type` whose media type
//!   is `application/json`; a browser cannot send that cross-origin without a preflight, and the
//!   server answers no preflight (it sends no `Access-Control-*` header at all);
//! - header line folding is refused, so a folded `Host` cannot hide from this check, and so is whitespace
//!   anywhere in a header name (`Host : x`, RFC 9112 5.1), so no parser can read a header this check did not.
//!
//! A non-loopback bind already requires the bearer token; there the Host allow-list is skipped
//! (the server's name is whatever the operator chose) but the single-Host, Origin and Content-Type
//! rules still apply.
//!
//! Pure function, no I/O: `wire.rs` reads the header block once, calls [`check`], and replays the
//! block to the route handlers unchanged.

use std::net::IpAddr;

/// Why a request was refused: the HTTP status and a fixed message (never an echo of the request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub code: u16,
    pub msg: &'static str,
}

const fn refuse(code: u16, msg: &'static str) -> Refusal {
    Refusal { code, msg }
}

const LOOPBACK_NAMES: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

fn is_write(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

/// `headers` is the header block without the request line and without the blank line, `\r\n` or `\n`
/// terminated lines. `http10` is true for an `HTTP/1.0` request line. `local_port` is the port of the
/// accepted socket.
pub fn check(
    method: &str,
    http10: bool,
    headers: &str,
    bind_ip: IpAddr,
    local_port: u16,
) -> Result<(), Refusal> {
    let mut hosts: Vec<&str> = Vec::new();
    let mut origins: Vec<&str> = Vec::new();
    let mut types: Vec<&str> = Vec::new();
    for raw in headers.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(refuse(400, "folded header lines are not accepted"));
        }
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(refuse(
                400,
                "control characters in headers are not accepted",
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            continue; // not a header line; the route's own drain judges it as before
        };
        // RFC 9112 5.1: no whitespace between the field name and the colon. A server that trims it and a
        // proxy or parser that does not read the same request differently (a smuggling class), so refuse it.
        if name.contains([' ', '\t']) {
            return Err(refuse(400, "whitespace in a header name is not accepted"));
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if name.eq_ignore_ascii_case("host") {
            hosts.push(value);
        } else if name.eq_ignore_ascii_case("origin") {
            origins.push(value);
        } else if name.eq_ignore_ascii_case("content-type") {
            types.push(value);
        }
    }

    // Host
    if hosts.len() > 1 {
        return Err(refuse(400, "more than one Host header"));
    }
    let host = hosts.first().map(|h| h.to_ascii_lowercase());
    match &host {
        None if !http10 => return Err(refuse(400, "Host header required")),
        Some(h) if is_loopback(bind_ip) && !loopback_host_ok(h, local_port) => {
            return Err(refuse(403, "host not allowed"));
        }
        Some(h) if h.is_empty() || h.bytes().any(|b| b.is_ascii_whitespace()) => {
            return Err(refuse(400, "invalid Host header"));
        }
        _ => {}
    }

    // Origin
    if origins.len() > 1 {
        return Err(refuse(400, "more than one Origin header"));
    }
    if let Some(o) = origins.first() {
        let own = host.as_ref().map(|h| format!("http://{h}"));
        if own.as_deref() != Some(&o.to_ascii_lowercase()) {
            return Err(refuse(403, "cross-origin request refused"));
        }
    }

    // Writes need JSON
    if is_write(method) {
        if types.len() > 1 {
            return Err(refuse(400, "more than one Content-Type header"));
        }
        let media = types
            .first()
            .map(|t| t.split(';').next().unwrap_or("").trim());
        if !media.is_some_and(|m| m.eq_ignore_ascii_case("application/json")) {
            return Err(refuse(415, "writes need Content-Type: application/json"));
        }
    }
    Ok(())
}

/// What the request says about its body, for the refusal path only: how much a refused request may still be
/// sending, so the server can read exactly that before it closes (a close with unread bytes makes the kernel
/// answer them with RST, which can destroy the 4xx the client has not read yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredBody {
    /// No `Content-Length` and no `Transfer-Encoding`: nothing is coming, nothing to wait for.
    Absent,
    /// Exactly one valid `Content-Length`.
    Len(u64),
    /// `Transfer-Encoding`, or a repeated or unreadable `Content-Length`: the size is unknown.
    Unknown,
}

/// `headers` is the same block [`check`] reads.
pub fn declared_body(headers: &str) -> DeclaredBody {
    let mut lens: Vec<&str> = Vec::new();
    for raw in headers.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return DeclaredBody::Unknown;
        }
        if name.eq_ignore_ascii_case("content-length") {
            lens.push(value.trim_matches(|c| c == ' ' || c == '\t'));
        }
    }
    match lens.as_slice() {
        [] => DeclaredBody::Absent,
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse()
            .map(DeclaredBody::Len)
            .unwrap_or(DeclaredBody::Unknown),
        _ => DeclaredBody::Unknown,
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    crate::http_auth::is_canonical_loopback(ip)
}

/// `h` is lower-case. Bare name, or name + ":" + this socket's port.
fn loopback_host_ok(h: &str, local_port: u16) -> bool {
    LOOPBACK_NAMES.iter().any(|n| {
        h == *n
            || h.strip_prefix(n)
                .and_then(|r| r.strip_prefix(':'))
                .is_some_and(|p| p == local_port.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const PORT: u16 = 7777;
    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn c(method: &str, headers: &str) -> Result<(), u16> {
        check(method, false, headers, LO, PORT).map_err(|r| r.code)
    }

    #[test]
    fn own_loopback_hosts_are_served_with_and_without_the_port() {
        for h in [
            "127.0.0.1",
            "127.0.0.1:7777",
            "localhost",
            "LocalHost:7777",
            "[::1]",
            "[::1]:7777",
        ] {
            assert_eq!(c("GET", &format!("Host: {h}\r\n")), Ok(()), "{h}");
        }
    }

    #[test]
    fn foreign_hosts_are_refused_403() {
        for h in [
            "evil.example",
            "evil.example:7777",
            "127.0.0.1.evil.example:7777",
            "localhost.evil.example",
            "127.0.0.1:7777@evil.example",
            "127.0.0.1:7778",
            "127.0.0.1:",
            "127.0.0.1:7777:1",
            "0.0.0.0:7777",
            "localhost.",
            "",
        ] {
            assert_eq!(c("GET", &format!("Host: {h}\r\n")), Err(403), "{h:?}");
        }
    }

    #[test]
    fn host_must_be_present_once_on_http_1_1_and_may_be_absent_on_1_0() {
        assert_eq!(c("GET", ""), Err(400));
        assert_eq!(c("GET", "Accept: */*\r\n"), Err(400));
        assert_eq!(
            c("GET", "Host: 127.0.0.1\r\nHost: evil.example\r\n"),
            Err(400)
        );
        assert_eq!(check("GET", true, "", LO, PORT), Ok(()));
        // but an Origin with no Host to compare it with is still refused, even on 1.0
        assert_eq!(
            check("GET", true, "Origin: http://evil.example\r\n", LO, PORT).map_err(|r| r.code),
            Err(403)
        );
    }

    #[test]
    fn header_names_are_case_insensitive_and_whitespace_before_the_colon_is_a_400() {
        assert_eq!(c("GET", "host: evil.example\r\n"), Err(403));
        for line in [
            "HOST : evil.example",
            "Host : 127.0.0.1:7777",
            "Host\t: 127.0.0.1:7777",
            "Ho st: 127.0.0.1:7777",
        ] {
            assert_eq!(c("GET", &format!("{line}\r\n")), Err(400), "{line:?}");
            assert_eq!(
                c("GET", &format!("Host: 127.0.0.1:7777\r\n{line}\r\n")),
                Err(400),
                "{line:?}"
            );
        }
        for line in [
            "Origin : http://127.0.0.1:7777",
            "Content-Type : application/json",
            "X-Other : 1",
        ] {
            assert_eq!(
                c("GET", &format!("Host: 127.0.0.1:7777\r\n{line}\r\n")),
                Err(400),
                "{line:?}"
            );
        }
        assert_eq!(c("GET", "Host: 127.0.0.1\r\n\tfolded: x\r\n"), Err(400));
        assert_eq!(c("GET", "Host:\r\n evil.example\r\n"), Err(400));
        assert_eq!(
            c("GET", "Host: 127.0.0.1\nOrigin: http://evil.example\n"),
            Err(403)
        );
    }

    #[test]
    fn origin_must_be_exactly_the_servers_own() {
        let h = "Host: 127.0.0.1:7777\r\n";
        assert_eq!(
            c("GET", &format!("{h}Origin: http://127.0.0.1:7777\r\n")),
            Ok(())
        );
        assert_eq!(
            c("GET", &format!("{h}Origin: HTTP://127.0.0.1:7777\r\n")),
            Ok(())
        );
        for o in [
            "http://evil.example",
            "null",
            "https://127.0.0.1:7777",
            "http://localhost:7777",
            "http://127.0.0.1",
            "http://127.0.0.1:7777/",
            "",
        ] {
            assert_eq!(c("GET", &format!("{h}Origin: {o}\r\n")), Err(403), "{o:?}");
        }
        assert_eq!(
            c(
                "GET",
                &format!("{h}Origin: http://127.0.0.1:7777\r\nOrigin: http://evil.example\r\n")
            ),
            Err(400)
        );
    }

    #[test]
    fn every_write_needs_exactly_one_application_json() {
        let h = "Host: 127.0.0.1:7777\r\n";
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(c(m, h), Err(415), "{m} without a type");
            assert_eq!(c(m, &format!("{h}Content-Type: text/plain\r\n")), Err(415));
            assert_eq!(
                c(
                    m,
                    &format!("{h}Content-Type: application/x-www-form-urlencoded\r\n")
                ),
                Err(415)
            );
            assert_eq!(
                c(
                    m,
                    &format!("{h}Content-Type: multipart/form-data; boundary=x\r\n")
                ),
                Err(415)
            );
            assert_eq!(
                c(m, &format!("{h}Content-Type: application/jsonp\r\n")),
                Err(415)
            );
            assert_eq!(
                c(m, &format!("{h}Content-Type: application/json\r\n")),
                Ok(())
            );
            assert_eq!(
                c(
                    m,
                    &format!("{h}content-type: Application/JSON; charset=utf-8\r\n")
                ),
                Ok(())
            );
            assert_eq!(
                c(
                    m,
                    &format!("{h}Content-Type: application/json\r\nContent-Type: text/plain\r\n")
                ),
                Err(400)
            );
        }
        // reads are not asked for a type
        for m in ["GET", "HEAD", "OPTIONS"] {
            assert_eq!(c(m, h), Ok(()), "{m}");
        }
    }

    #[test]
    fn a_foreign_preflight_is_refused_by_origin_before_anything_else() {
        let r = c(
            "OPTIONS",
            "Host: 127.0.0.1:7777\r\nOrigin: http://evil.example\r\nAccess-Control-Request-Method: POST\r\n",
        );
        assert_eq!(r, Err(403));
    }

    #[test]
    fn a_non_loopback_bind_skips_the_name_list_but_keeps_the_other_rules() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7));
        assert_eq!(
            check("GET", false, "Host: augmem.lan:7777\r\n", ip, PORT),
            Ok(())
        );
        assert_eq!(
            check(
                "GET",
                false,
                "Host: augmem.lan:7777\r\nOrigin: http://evil.example\r\n",
                ip,
                PORT
            )
            .map_err(|r| r.code),
            Err(403)
        );
        assert_eq!(
            check(
                "POST",
                false,
                "Host: augmem.lan:7777\r\nContent-Type: text/plain\r\n",
                ip,
                PORT
            )
            .map_err(|r| r.code),
            Err(415)
        );
        // an IPv6 loopback bind keeps the loopback list
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(
            check("GET", false, "Host: evil.example\r\n", v6, PORT).map_err(|r| r.code),
            Err(403)
        );
    }

    #[test]
    fn declared_body_says_what_a_refused_request_may_still_send() {
        use DeclaredBody::*;
        assert_eq!(declared_body(""), Absent);
        assert_eq!(declared_body("Host: x\r\nAccept: */*\r\n"), Absent);
        assert_eq!(declared_body("Content-Length: 0\r\n"), Len(0));
        assert_eq!(declared_body("content-length:  42 \r\n"), Len(42));
        assert_eq!(declared_body("Transfer-Encoding: chunked\r\n"), Unknown);
        assert_eq!(
            declared_body("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n"),
            Unknown
        );
        assert_eq!(
            declared_body("Content-Length: 5\r\nContent-Length: 5\r\n"),
            Unknown
        );
        for bad in ["", "-1", "+5", "5x", "0x10", "99999999999999999999999999"] {
            assert_eq!(
                declared_body(&format!("Content-Length: {bad}\r\n")),
                Unknown,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn refusal_messages_never_echo_the_request() {
        let r = check("GET", false, "Host: <script>x</script>\r\n", LO, PORT).unwrap_err();
        assert!(!r.msg.contains('<'));
    }
}
