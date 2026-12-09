use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_augmem")
}

fn unique_tmp(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "augmem-cli-ux-{}-{}-{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mcp_save_and_query(args: &[&str], env_store: Option<&Path>, fact: &str, query: &str) -> String {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env_remove("AUGVAULT_SOCKET")
        .env_remove("AUGMEM_STORE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(p) = env_store {
        cmd.env("AUGMEM_STORE", p);
    }
    let mut child = cmd.spawn().expect("spawn augmem --mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: &str| -> String {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line
    };

    let init = rpc(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    );
    assert!(init.contains(r#""result""#), "initialize failed: {init}");

    if !fact.is_empty() {
        let save_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"memory_save","arguments":{{"content":"{}","namespace":"ux/test"}}}}}}"#,
            fact
        );
        let save = rpc(&save_req);
        assert!(!save.contains(r#""error""#), "memory_save failed: {save}");
    }

    let query_req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"memory_query","arguments":{{"query":"{}","limit":3}}}}}}"#,
        query
    );
    let reply = rpc(&query_req);

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp child failed: {status:?}");
    reply
}

#[test]
fn cli_version_flags_exit_zero_without_store_access() {
    for flag in ["--version", "-V"] {
        let out = Command::new(bin())
            .arg(flag)
            .env_remove("AUGMEM_STORE")
            .output()
            .expect("spawn augmem");
        assert!(
            out.status.success(),
            "augmem {flag} failed: status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.trim().starts_with("augmem "),
            "unexpected version stdout for {flag}: {stdout:?}"
        );
    }
}

#[test]
fn cli_help_documents_init_and_version_flags() {
    let out = Command::new(bin())
        .arg("--help")
        .output()
        .expect("spawn augmem --help");
    assert!(out.status.success(), "augmem --help failed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("augmem init"),
        "--help missing augmem init:
{stdout}"
    );
    assert!(
        stdout.contains("--version"),
        "--help missing --version:
{stdout}"
    );
}

#[test]
fn mcp_store_env_default_and_explicit_override_and_last_flag_wins() {
    let tmp = unique_tmp("store-precedence");
    let env_store = tmp.join("env.store");
    let first_store = tmp.join("first.store");
    let second_store = tmp.join("second.store");
    let third_store = tmp.join("third.store");
    let eq_store = tmp.join("eq.store");

    // 1. AUGMEM_STORE used when --store is omitted (Docker/OCI zero-arg default).
    let r1 = mcp_save_and_query(
        &["--mcp"],
        Some(&env_store),
        "Cobalt lantern code 91827.",
        "cobalt lantern code",
    );
    assert!(r1.contains("91827"), "AUGMEM_STORE recall failed: {r1}");
    assert!(env_store.exists(), "AUGMEM_STORE path was not created");

    // 2. Explicit --store overrides AUGMEM_STORE without touching first_store.
    let r2 = mcp_save_and_query(
        &["--mcp", "--store", second_store.to_str().unwrap()],
        Some(&first_store),
        "Amber compass bearing 44710.",
        "amber compass bearing",
    );
    assert!(r2.contains("44710"), "explicit --store recall failed: {r2}");
    assert!(second_store.exists(), "explicit --store path not created");
    assert!(
        !first_store.exists(),
        "overridden AUGMEM_STORE should not be created"
    );

    // 3. Repeated --store: last occurrence wins (trailing CLI arg overrides earlier arg).
    let r3 = mcp_save_and_query(
        &[
            "--mcp",
            "--store",
            first_store.to_str().unwrap(),
            "--store",
            third_store.to_str().unwrap(),
        ],
        None,
        "Saffron telescope lens 66204.",
        "saffron telescope lens",
    );
    assert!(r3.contains("66204"), "last --store wins failed: {r3}");
    assert!(third_store.exists(), "trailing --store path not created");
    assert!(
        !first_store.exists(),
        "earlier --store must not be touched when overridden"
    );

    // 4. --store=PATH form also overrides earlier --store.
    let eq_arg = format!("--store={}", eq_store.to_str().unwrap());
    let r4 = mcp_save_and_query(
        &["--mcp", "--store", first_store.to_str().unwrap(), &eq_arg],
        None,
        "Velvet meridian tag 33519.",
        "velvet meridian tag",
    );
    assert!(r4.contains("33519"), "--store=PATH override failed: {r4}");
    assert!(eq_store.exists(), "--store=PATH was not created");
    assert!(
        !first_store.exists(),
        "earlier --store must not be touched when overridden by --store=PATH"
    );

    // 5. Persistence across fresh process restart on explicit store.
    let r5 = mcp_save_and_query(
        &["--mcp", "--store", second_store.to_str().unwrap()],
        Some(&env_store),
        "",
        "amber compass bearing",
    );
    assert!(
        r5.contains("44710"),
        "restart persistence on explicit --store failed: {r5}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
