#!/usr/bin/env python3
"""Cross-platform native packaged-binary smoke test for augmem release archives.

Runs on Linux, macOS, and Windows (stdlib only, no model weights required) to
verify an unpacked release archive before CI uploads it:
  1. Required archive files (including fetch-models.ps1 on Windows).
  2. --help, --version, and `init --client claude --dry-run`.
  3. First-start MCP stdio session (`--mcp --store <fresh_dir>`): initialize +
     memory_save + clean EOF shutdown (exit 0).
  4. Cold-reopen MCP stdio session on the same persisted store: initialize +
     memory_query + memory_context recalling the saved marker verbatim.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


MARKER = "cobalt-lantern-7319"
SAVE_TEXT = f"Release smoke persistence marker: {MARKER} verified on native binary."


def clean_env(fake_home: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("AUGMEM_", "NOMIC_", "KALM_"))
    }
    env["AUGMEM_MCP_LOCK_WAIT_MS"] = "5000"
    env["HOME"] = str(fake_home)
    env["USERPROFILE"] = str(fake_home)
    env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
    env["APPDATA"] = str(fake_home / "AppData" / "Roaming")
    return env


def run_cli(
    cmd: list[str],
    env: dict[str, str],
    label: str,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"{label} failed (rc={proc.returncode})\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


class McpSession:
    def __init__(self, bin_path: Path, store_dir: Path, env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            [str(bin_path), "--mcp", "--store", str(store_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.next_id = 1

    def call(self, method: str, params: dict) -> dict:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        req_id = self.next_id
        self.next_id += 1
        req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            stderr = self.proc.stderr.read() if self.proc.stderr else ""
            raise AssertionError(f"unexpected EOF waiting for {method}; stderr={stderr!r}")
        resp = json.loads(line.strip())
        if resp.get("id") != req_id:
            raise AssertionError(f"mismatched id for {method}: expected {req_id}, got {resp}")
        if "error" in resp and resp["error"] is not None:
            raise AssertionError(f"JSON-RPC error on {method}: {resp}")
        return resp

    def notify(self, method: str, params: dict) -> None:
        assert self.proc.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def close_and_assert_clean(self) -> None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        rc = self.proc.wait(timeout=30)
        stderr = self.proc.stderr.read() if self.proc.stderr else ""
        if rc != 0:
            raise AssertionError(f"augmem --mcp exited with rc={rc}; stderr={stderr!r}")

    def abort(self) -> None:
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except Exception:
            pass


def check_layout(unpacked_dir: Path, bin_name: str) -> Path:
    bin_path = unpacked_dir / bin_name
    if not bin_path.is_file():
        raise AssertionError(f"packaged binary missing: {bin_path}")
    required_files = [
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY_NOTICES.md",
        "LICENSING.md",
        "PRIVACY.md",
        "plugins/README.md",
        "README.md",
        "CHANGELOG.md",
        "MODELS.md",
        "SECURITY.md",
        "INTEGRATIONS.md",
        "scripts/fetch-models.sh",
        "examples/quickstart.py",
        "bench/longmemeval_retrieval.py",
        "python/pyproject.toml",
    ]
    if bin_name.lower().endswith(".exe") or os.name == "nt":
        required_files.append("scripts/fetch-models.ps1")
    for rel in required_files:
        p = unpacked_dir / rel
        if not p.is_file():
            raise AssertionError(f"required release archive file missing: {rel}")
    if not (unpacked_dir / "templates").is_dir():
        raise AssertionError("required templates/ directory missing")
    return bin_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test unpacked augmem release archive.")
    parser.add_argument("--dir", required=True, help="Unpacked archive directory")
    parser.add_argument("--bin", required=True, help="Binary filename (augmem or augmem.exe)")
    parser.add_argument("--expect-version", default="", help="Optional expected tag (e.g. v0.3.0)")
    args = parser.parse_args()

    unpacked_dir = Path(args.dir).resolve()
    bin_path = check_layout(unpacked_dir, args.bin)

    with tempfile.TemporaryDirectory(prefix="augmem-release-smoke-") as tmp:
        tmp_path = Path(tmp)
        fake_home = tmp_path / "home"
        fake_home.mkdir(parents=True, exist_ok=True)
        env = clean_env(fake_home)

        # 1. --help (isolated neutral cwd)
        init_root = tmp_path / "workspace"
        init_root.mkdir(parents=True, exist_ok=True)
        help_res = run_cli([str(bin_path), "--help"], env, "--help", cwd=init_root)
        if "augmem" not in help_res.stdout.lower():
            raise AssertionError(f"--help output missing augmem: {help_res.stdout!r}")

        # 2. --version (isolated neutral cwd)
        ver_res = run_cli([str(bin_path), "--version"], env, "--version", cwd=init_root)
        ver_line = ver_res.stdout.strip()
        if not ver_line.startswith("augmem "):
            raise AssertionError(f"unexpected --version output: {ver_line!r}")
        if re.fullmatch(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", args.expect_version):
            want = f"augmem {args.expect_version[1:]}"
            if ver_line != want:
                raise AssertionError(f"--version mismatch: expected {want!r}, got {ver_line!r}")

        # 3. init --client claude --dry-run (isolated --root + neutral cwd + JSON schema assert)
        init_res = run_cli(
            [
                str(bin_path),
                "init",
                "--client",
                "claude",
                "--root",
                str(init_root),
                "--dry-run",
            ],
            env,
            "init --client claude --dry-run",
            cwd=init_root,
        )
        try:
            init_obj = json.loads(init_res.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"init --dry-run did not emit valid JSON: {exc}; stdout={init_res.stdout!r}"
            ) from exc
        if not isinstance(init_obj, dict):
            raise AssertionError(f"init --dry-run JSON root is not an object: {init_obj!r}")
        if init_obj.get("ok") is not True or init_obj.get("dry_run") is not True:
            raise AssertionError(f"init --dry-run expected ok=true and dry_run=true: {init_obj!r}")
        if init_obj.get("client") != "claude":
            raise AssertionError(f"init --dry-run client mismatch: {init_obj!r}")
        reported_root = init_obj.get("root")
        if not isinstance(reported_root, str) or Path(reported_root).resolve() != init_root.resolve():
            raise AssertionError(
                f"init --dry-run root mismatch: got {reported_root!r}, want {str(init_root)!r}"
            )
        expected_files = {".mcp.json", ".claude/settings.json", "CLAUDE.md"}
        got_files = init_obj.get("files")
        got_changed = init_obj.get("changed")
        if not isinstance(got_files, list) or set(got_files) != expected_files:
            raise AssertionError(f"init --dry-run unexpected files list: {init_obj!r}")
        if not isinstance(got_changed, list) or len(got_changed) != len(expected_files):
            raise AssertionError(f"init --dry-run unexpected changed list: {init_obj!r}")
        leftover = list(init_root.iterdir())
        if leftover:
            raise AssertionError(f"init --dry-run wrote files into isolated workspace: {leftover!r}")

        # 4. Session 1: first-start store creation + memory_save + clean EOF close
        store_dir = tmp_path / "first-start-store"
        s1 = McpSession(bin_path, store_dir, env)
        try:
            s1.call(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "release-smoke", "version": "1.0"},
                },
            )
            s1.notify("notifications/initialized", {})
            save_resp = s1.call(
                "tools/call",
                {
                    "name": "memory_save",
                    "arguments": {"namespace": "smoke", "content": SAVE_TEXT},
                },
            )
            res_obj = save_resp.get("result", {})
            if res_obj.get("isError"):
                raise AssertionError(f"memory_save returned isError: {save_resp}")
            saved_id = res_obj.get("structuredContent", {}).get("id")
            if not isinstance(saved_id, int) or saved_id < 1:
                raise AssertionError(f"unexpected memory_save id: {save_resp}")
            s1.close_and_assert_clean()
        except Exception:
            s1.abort()
            raise

        if not store_dir.is_dir() or not any(store_dir.iterdir()):
            raise AssertionError(f"persisted store directory empty or missing: {store_dir}")

        # 5. Session 2: cold reopen + memory_query + memory_context recall
        s2 = McpSession(bin_path, store_dir, env)
        try:
            s2.call(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "release-smoke-reopen", "version": "1.0"},
                },
            )
            s2.notify("notifications/initialized", {})

            q_resp = s2.call(
                "tools/call",
                {
                    "name": "memory_query",
                    "arguments": {"query": MARKER, "limit": 5},
                },
            )
            q_obj = q_resp.get("result", {})
            if q_obj.get("isError") or MARKER not in json.dumps(q_obj):
                raise AssertionError(f"reopen memory_query missed marker: {q_resp}")

            c_resp = s2.call(
                "tools/call",
                {
                    "name": "memory_context",
                    "arguments": {
                        "query": MARKER,
                        "k": 3,
                        "render": "v3",
                        "budget_bytes": 2048,
                    },
                },
            )
            c_obj = c_resp.get("result", {})
            c_dump = json.dumps(c_obj)
            if c_obj.get("isError") or MARKER not in c_dump:
                raise AssertionError(f"reopen memory_context missed marker: {c_resp}")
            if "<augmem_recall>" not in c_dump or "</augmem_recall>" not in c_dump:
                raise AssertionError(f"reopen memory_context missing <augmem_recall> wrapper: {c_resp}")
            s2.close_and_assert_clean()
        except Exception:
            s2.abort()
            raise

    print(
        f"RELEASE_SMOKE_PASS bin={args.bin} version={ver_line!r} "
        f"saved_id={saved_id} query_ok=true context_ok=true"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
