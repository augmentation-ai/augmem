use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_augmem"))
}

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "augmem-http-auth-cli-{}-{}-{}",
        tag,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn http_raw(port: u16, req: &str) -> std::io::Result<String> {
    let mut c = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    )?;
    c.set_read_timeout(Some(Duration::from_secs(3)))?;
    c.write_all(req.as_bytes())?;
    let _ = c.shutdown(std::net::Shutdown::Write);
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    Ok(out)
}

#[test]
fn cli_refuses_non_loopback_without_auth_and_rejects_hostname_bind() {
    let dir = tmp_dir("bind-refuse");
    let store = dir.join("s.store");

    let out = Command::new(bin())
        .args([
            "start",
            "--store",
            store.to_str().unwrap(),
            "--bind",
            "0.0.0.0",
            "--port",
            "0",
        ])
        .env_remove("AUGMEM_AUTH_TOKEN")
        .env_remove("AUGMEM_AUTH_TOKEN_FILE")
        .env_remove("AUGMEM_AUTH_TOKEN_AUTO")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected non-loopback bind without auth token to fail closed"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("refusing to bind non-loopback"),
        "unexpected stderr: {err}"
    );

    let out_host = Command::new(bin())
        .args([
            "start",
            "--store",
            store.to_str().unwrap(),
            "--bind",
            "localhost",
            "--port",
            "0",
        ])
        .env_remove("AUGMEM_AUTH_TOKEN")
        .env_remove("AUGMEM_AUTH_TOKEN_FILE")
        .output()
        .unwrap();
    assert!(
        !out_host.status.success(),
        "expected hostname --bind localhost to fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_generates_0600_token_and_enforces_bearer_auth_end_to_end() {
    let dir = tmp_dir("e2e-auth");
    let store = dir.join("s.store");
    let tok_file = dir.join("auth.token");
    let port = free_port();

    let mut child = Command::new(bin())
        .args([
            "start",
            "--store",
            store.to_str().unwrap(),
            "--port",
            &port.to_string(),
            "--auth-token-file",
            tok_file.to_str().unwrap(),
            "--generate-auth-token",
        ])
        .env_remove("AUGMEM_AUTH_TOKEN")
        .env_remove("AUGMEM_AUTH_TOKEN_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for listener + generated token file
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if tok_file.exists() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(tok_file.exists(), "token file was not generated");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&tok_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "generated token file must have mode 0600");
    }
    let token = std::fs::read_to_string(&tok_file)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(token.len(), 64);

    // Unauthenticated request -> 401 + WWW-Authenticate
    let unauth = http_raw(port, "GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    assert!(
        unauth.starts_with("HTTP/1.1 401 Unauthorized"),
        "expected 401, got: {unauth}"
    );
    assert!(unauth.contains("WWW-Authenticate: Bearer realm=\"augmem\""));

    // Authenticated request -> 200 OK
    let authed = http_raw(
        port,
        &format!("GET /alive HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\r\n"),
    )
    .unwrap();
    assert!(
        authed.starts_with("HTTP/1.1 200 OK"),
        "expected 200, got: {authed}"
    );
    assert!(authed.contains("\"alive\": true"));

    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains(&token),
        "token secret MUST NEVER appear in stderr logs!"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
