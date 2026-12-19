use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn augmem_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_augmem"))
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "augmem-client-init-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn init_all_four_clients_dry_run_idempotent_preserve_and_symlink_fail_closed() {
    let root = temp_dir("all4");

    // Pre-populate existing user configs to verify 100% preservation
    fs::write(
        root.join(".mcp.json"),
        "{\"mcpServers\":{\"other\":{\"command\":\"other-bin\"}}}\n",
    )
    .unwrap();
    fs::write(
        root.join("CLAUDE.md"),
        "# Owner Repo Rules\nKeep existing text.\n",
    )
    .unwrap();
    fs::write(root.join("AGENTS.md"), "# Agent Rules\nExisting line.\n").unwrap();

    // 1. --dry-run writes zero new files
    let dry = Command::new(augmem_bin())
        .args([
            "init",
            "--client",
            "cursor",
            "--root",
            root.to_str().unwrap(),
            "--bin",
            "/usr/local/bin/augmem",
            "--store",
            root.join("test-store").to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], Value::Bool(true));
    assert!(!root.join(".cursor").exists());

    // 2. Run real init for ALL 4 clients and verify idempotency on second pass
    for (client, rule_file, mcp_file, hooks_file) in [
        ("claude", "CLAUDE.md", ".mcp.json", ".claude/settings.json"),
        (
            "cursor",
            ".cursor/rules/augmem.mdc",
            ".cursor/mcp.json",
            ".cursor/hooks.json",
        ),
        (
            "codex",
            "AGENTS.md",
            ".codex/config.toml",
            ".codex/hooks.json",
        ),
        (
            "windsurf",
            ".windsurfrules",
            ".windsurf/mcp_config.json",
            ".windsurf/hooks.json",
        ),
    ] {
        let out1 = Command::new(augmem_bin())
            .args([
                "init",
                "--client",
                client,
                "--root",
                root.to_str().unwrap(),
                "--bin",
                "/usr/local/bin/augmem",
                "--store",
                root.join("test-store").to_str().unwrap(),
                "--vault-socket",
                "/run/aug-vault-demo/augvault.sock",
            ])
            .output()
            .unwrap();
        assert!(
            out1.status.success(),
            "init {client} pass 1 failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        let j1: Value = serde_json::from_slice(&out1.stdout).unwrap();
        assert_eq!(j1["ok"], Value::Bool(true));
        assert_eq!(j1["changed"].as_array().unwrap().len(), 3);

        let rule_txt = fs::read_to_string(root.join(rule_file)).unwrap();
        assert!(rule_txt.contains("<!-- BEGIN AUGMEM -->"));
        assert!(rule_txt.contains("<!-- END AUGMEM -->"));
        let mcp_txt = fs::read_to_string(root.join(mcp_file)).unwrap();
        assert!(mcp_txt.contains("/usr/local/bin/augmem"));
        assert!(mcp_txt.contains("AUGVAULT_SOCKET"));
        let hooks_txt = fs::read_to_string(root.join(hooks_file)).unwrap();
        assert!(
            !hooks_txt.contains("--compact-hook"),
            "0.3.1 hook flags are gone"
        );
        assert!(!hooks_txt.contains("--post-compact"));

        // Second pass must be 100% idempotent (0 changed, 3 unchanged)
        let out2 = Command::new(augmem_bin())
            .args([
                "init",
                "--client",
                client,
                "--root",
                root.to_str().unwrap(),
                "--bin",
                "/usr/local/bin/augmem",
                "--store",
                root.join("test-store").to_str().unwrap(),
                "--vault-socket",
                "/run/aug-vault-demo/augvault.sock",
            ])
            .output()
            .unwrap();
        assert!(out2.status.success());
        let j2: Value = serde_json::from_slice(&out2.stdout).unwrap();
        assert_eq!(j2["changed"].as_array().unwrap().len(), 0);
        assert_eq!(j2["unchanged"].as_array().unwrap().len(), 3);
    }

    // Verify pre-existing user content was preserved untouched
    let mcp_json: Value =
        serde_json::from_str(&fs::read_to_string(root.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp_json["mcpServers"]["other"]["command"], "other-bin");
    assert_eq!(
        mcp_json["mcpServers"]["augmem"]["command"],
        "/usr/local/bin/augmem"
    );
    assert!(fs::read_to_string(root.join("CLAUDE.md"))
        .unwrap()
        .contains("Keep existing text."));
    assert!(fs::read_to_string(root.join("AGENTS.md"))
        .unwrap()
        .contains("Existing line."));

    // 3. Invalid --client fails closed (rc=2)
    let bad = Command::new(augmem_bin())
        .args([
            "init",
            "--client",
            "bogus",
            "--root",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // 4. Symlink target CLAUDE.md fails closed without modifying outside file
    #[cfg(unix)]
    {
        let sym_root = temp_dir("sym");
        let outside = temp_dir("outside").join("secret.md");
        fs::write(&outside, "DO_NOT_TOUCH\n").unwrap();
        std::os::unix::fs::symlink(&outside, sym_root.join("CLAUDE.md")).unwrap();
        let sym_out = Command::new(augmem_bin())
            .args([
                "init",
                "--client",
                "claude",
                "--root",
                sym_root.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !sym_out.status.success(),
            "symlink CLAUDE.md must fail closed"
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "DO_NOT_TOUCH\n");
        let _ = fs::remove_dir_all(&sym_root);
        let _ = fs::remove_dir_all(outside.parent().unwrap());
    }

    let _ = fs::remove_dir_all(&root);
}
