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
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


MARKER = "cobalt-lantern-7319"
SAVE_TEXT = f"Release smoke persistence marker: {MARKER} verified on native binary."
_MAX_MCP_LINE_BYTES = 1024 * 1024
_MAX_CLI_STDOUT_BYTES = 16 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024


def _strict_json_loads(raw: str, label: str) -> Any:
    if not isinstance(raw, str):
        raise AssertionError(f"non-text JSON payload on {label}")
    if len(raw) > _MAX_CLI_STDOUT_BYTES:
        raise AssertionError(f"oversized JSON payload on {label} (> {_MAX_CLI_STDOUT_BYTES} chars)")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw):
        raise AssertionError(f"JSON payload on {label} contains surrogate char")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"duplicate JSON key {k!r} on {label}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise AssertionError(f"non-finite JSON token {tok!r} on {label}")

    try:
        return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise AssertionError(f"invalid JSON on {label}: {exc}") from exc


def _read_stderr_bounded(stream) -> str:
    if stream is None:
        return ""
    try:
        data = stream.read(_MAX_STDERR_BYTES + 1)
    except (OSError, ValueError, UnicodeDecodeError):
        return ""
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    if not isinstance(data, str):
        return ""
    if len(data) > _MAX_STDERR_BYTES:
        return data[:_MAX_STDERR_BYTES] + "... [truncated]"
    return data


def _extract_saved_id(res_obj: dict) -> int | None:
    if not isinstance(res_obj, dict):
        return None
    sc = res_obj.get("structuredContent")
    if not isinstance(sc, dict):
        return None
    sid = sc.get("id")
    if isinstance(sid, bool) or not isinstance(sid, int) or sid < 1:
        return None
    return sid


def clean_env(fake_home: Path) -> dict[str, str]:
    if not isinstance(fake_home, Path):
        raise AssertionError(f"clean_env requires fake_home Path, got {type(fake_home).__name__}")
    raw_home = str(fake_home)
    if not raw_home or not fake_home.is_absolute() or any(
        ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in raw_home
    ):
        raise AssertionError(f"invalid fake_home path: {fake_home!r}")
    for anc in fake_home.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise AssertionError(f"fake_home ancestor not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise AssertionError(f"fake_home ancestor must be a non-symlink directory ({anc})")
    if os.path.lexists(fake_home):
        st_fh = os.lstat(fake_home)
        if stat.S_ISLNK(st_fh.st_mode) or not stat.S_ISDIR(st_fh.st_mode):
            raise AssertionError(f"fake_home must not be a symlink or non-directory: {fake_home}")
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
    if not isinstance(cmd, (list, tuple)) or not cmd:
        raise AssertionError(f"{label}: cmd must be a non-empty list of strings")
    for idx, part in enumerate(cmd):
        if not isinstance(part, str) or not part.strip() or any(
            ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in part
        ):
            raise AssertionError(f"{label}: invalid command argument {part!r}")
        if idx == 0 and (part != part.strip() or part.startswith("-")):
            raise AssertionError(f"{label}: invalid executable command {part!r}")
    if not isinstance(env, dict):
        raise AssertionError(f"{label}: env must be a dict")
    for ek, ev in env.items():
        if not isinstance(ek, str) or not ek.strip() or "=" in ek or any(
            ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in ek
        ):
            raise AssertionError(f"{label}: invalid env key {ek!r}")
        if not isinstance(ev, str) or "\x00" in ev:
            raise AssertionError(f"{label}: invalid env value for {ek!r}")
    if cwd is not None:
        try:
            st_cwd = os.lstat(cwd)
        except OSError as exc:
            raise AssertionError(f"{label}: cwd not accessible ({cwd}): {exc}") from None
        if stat.S_ISLNK(st_cwd.st_mode) or not stat.S_ISDIR(st_cwd.st_mode):
            raise AssertionError(f"{label}: cwd must be a non-symlink directory ({cwd})")
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AssertionError(f"{label} failed to execute: {exc}") from exc
    if proc.returncode != 0:
        raise AssertionError(
            f"{label} failed (rc={proc.returncode})\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    if not isinstance(proc.stdout, str) or len(proc.stdout) > _MAX_CLI_STDOUT_BYTES or "\x00" in proc.stdout:
        raise AssertionError(f"{label}: unexpected or oversized stdout payload")
    return proc


class McpSession:
    def __init__(self, bin_path: Path, store_dir: Path, env: dict[str, str]) -> None:
        for anc in bin_path.parents:
            if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
                continue
            try:
                st_anc = os.lstat(anc)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise AssertionError(f"MCP binary ancestor not accessible ({anc}): {exc}") from None
            if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
                raise AssertionError(f"MCP binary ancestor must be a non-symlink directory ({anc})")
        try:
            st_bin = os.lstat(bin_path)
        except OSError as exc:
            raise AssertionError(f"MCP binary not accessible ({bin_path}): {exc}") from None
        if stat.S_ISLNK(st_bin.st_mode) or not stat.S_ISREG(st_bin.st_mode):
            raise AssertionError(f"MCP binary must be a non-symlink regular file ({bin_path})")
        if os.name == "posix" and (st_bin.st_mode & 0o111) == 0:
            raise AssertionError(f"MCP binary is not executable ({bin_path})")
        for anc in store_dir.parents:
            if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
                continue
            try:
                st_anc = os.lstat(anc)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise AssertionError(f"MCP store ancestor not accessible ({anc}): {exc}") from None
            if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
                raise AssertionError(f"MCP store ancestor must be a non-symlink directory ({anc})")
        if os.path.lexists(store_dir):
            st_st = os.lstat(store_dir)
            if stat.S_ISLNK(st_st.st_mode) or not stat.S_ISDIR(st_st.st_mode):
                raise AssertionError(f"MCP store must be a non-symlink directory ({store_dir})")
        try:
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
        except (OSError, ValueError) as exc:
            raise AssertionError(f"failed to start MCP session ({bin_path}): {exc}") from None
        self.next_id = 1

    def call(self, method: str, params: dict) -> dict:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        if (
            not isinstance(method, str)
            or not method.strip()
            or method != method.strip()
            or any(ch.isspace() for ch in method)
            or any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in method)
        ):
            raise AssertionError(f"invalid MCP method name: {method!r}")
        if not isinstance(params, dict):
            raise AssertionError(f"MCP params for {method} must be a dict")
        req_id = self.next_id
        self.next_id += 1
        req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        try:
            payload = json.dumps(req, allow_nan=False) + "\n"
        except (TypeError, ValueError):
            self._close_pipes()
            raise
        try:
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()
        except (OSError, ValueError) as exc:
            stderr = _read_stderr_bounded(self.proc.stderr)
            self._close_pipes()
            raise AssertionError(f"failed to write MCP request {method}: {exc}; stderr={stderr!r}") from None
        try:
            line = self.proc.stdout.readline(_MAX_MCP_LINE_BYTES + 1)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            stderr = _read_stderr_bounded(self.proc.stderr)
            self._close_pipes()
            raise AssertionError(f"failed reading MCP response line for {method}: {exc}; stderr={stderr!r}") from None
        if not line:
            stderr = _read_stderr_bounded(self.proc.stderr)
            self._close_pipes()
            raise AssertionError(f"unexpected EOF waiting for {method}; stderr={stderr!r}")
        if not isinstance(line, str):
            stderr = _read_stderr_bounded(self.proc.stderr)
            self._close_pipes()
            raise AssertionError(f"non-text MCP response line for {method}; stderr={stderr!r}")
        if len(line) > _MAX_MCP_LINE_BYTES or not line.endswith("\n"):
            if len(line) > _MAX_MCP_LINE_BYTES or len(line) == _MAX_MCP_LINE_BYTES:
                self._close_pipes()
                raise AssertionError(f"oversized MCP response line for {method} (> {_MAX_MCP_LINE_BYTES} bytes)")
            stderr = _read_stderr_bounded(self.proc.stderr)
            self._close_pipes()
            raise AssertionError(f"truncated MCP response line (missing newline) for {method}; stderr={stderr!r}")
        try:
            resp = _strict_json_loads(line.strip(), method)
        except AssertionError:
            self._close_pipes()
            raise
        if not isinstance(resp, dict):
            self._close_pipes()
            raise AssertionError(f"non-object JSON-RPC response on {method}: {resp!r}")
        if resp.get("jsonrpc") != "2.0":
            self._close_pipes()
            raise AssertionError(f"invalid or missing jsonrpc version on {method}: {resp!r}")
        resp_id = resp.get("id")
        if isinstance(resp_id, bool) or not isinstance(resp_id, int) or resp_id != req_id:
            self._close_pipes()
            raise AssertionError(f"mismatched id for {method}: expected {req_id}, got {resp}")
        if "error" in resp and resp["error"] is not None:
            self._close_pipes()
            raise AssertionError(f"JSON-RPC error on {method}: {resp}")
        if not isinstance(resp.get("result"), dict):
            self._close_pipes()
            raise AssertionError(f"missing or non-object result on {method}: {resp!r}")
        return resp

    def notify(self, method: str, params: dict) -> None:
        assert self.proc.stdin is not None
        if (
            not isinstance(method, str)
            or not method.strip()
            or method != method.strip()
            or any(ch.isspace() for ch in method)
            or any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in method)
        ):
            raise AssertionError(f"invalid MCP notification method: {method!r}")
        if not isinstance(params, dict):
            raise AssertionError(f"MCP notification params for {method} must be a dict")
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        try:
            payload = json.dumps(msg, allow_nan=False) + "\n"
        except (TypeError, ValueError):
            self._close_pipes()
            raise
        try:
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()
        except (OSError, ValueError) as exc:
            stderr = _read_stderr_bounded(self.proc.stderr)
            self._close_pipes()
            raise AssertionError(f"failed to send MCP notification {method}: {exc}; stderr={stderr!r}") from None

    def _close_pipes(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None and not getattr(stream, "closed", False):
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass

    def close_and_assert_clean(self) -> None:
        try:
            try:
                if self.proc.stdin is not None and not self.proc.stdin.closed:
                    self.proc.stdin.close()
            except (OSError, ValueError) as exc:
                stderr = _read_stderr_bounded(self.proc.stderr)
                raise AssertionError(f"failed closing augmem --mcp stdin: {exc}; stderr={stderr!r}") from exc
            try:
                rc = self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired as exc:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except (subprocess.TimeoutExpired, OSError):
                    pass
                raise AssertionError("augmem --mcp timed out during shutdown") from exc
            except OSError as exc:
                stderr = _read_stderr_bounded(self.proc.stderr)
                raise AssertionError(f"failed waiting for augmem --mcp shutdown: {exc}; stderr={stderr!r}") from exc
            stderr = _read_stderr_bounded(self.proc.stderr)
            if rc != 0:
                raise AssertionError(f"augmem --mcp exited with rc={rc}; stderr={stderr!r}")
        finally:
            self._close_pipes()

    def abort(self) -> None:
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except Exception:
            pass
        finally:
            self._close_pipes()


def _assert_regular_nonsymlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise AssertionError(f"{label} missing: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise AssertionError(f"{label} must not be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise AssertionError(f"{label} is not a regular file: {path}")


def _validate_bin_name(bin_name: str) -> str:
    if not isinstance(bin_name, str) or not bin_name or bin_name != bin_name.strip():
        raise AssertionError(f"binary filename must be a non-empty trimmed name: {bin_name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in bin_name):
        raise AssertionError(f"binary filename contains disallowed control or surrogate char: {bin_name!r}")
    if bin_name in (".", "..") or "/" in bin_name or "\\" in bin_name or bin_name.startswith("-") or any(ch.isspace() for ch in bin_name):
        raise AssertionError(f"binary filename must be a plain filename without separators, whitespace, or leading '-': {bin_name!r}")
    return bin_name


def check_layout(unpacked_dir: Path, bin_name: str) -> Path:
    for anc in unpacked_dir.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise AssertionError(f"unpacked release ancestor directory not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise AssertionError(f"unpacked release ancestor must be a non-symlink directory: {anc}")
    try:
        st_unpacked = os.lstat(unpacked_dir)
    except OSError as exc:
        raise AssertionError(f"unpacked release directory not accessible: {unpacked_dir} ({exc})") from None
    if stat.S_ISLNK(st_unpacked.st_mode) or not stat.S_ISDIR(st_unpacked.st_mode):
        raise AssertionError(f"unpacked release directory must be a non-symlink directory: {unpacked_dir}")
    safe_bin = _validate_bin_name(bin_name)
    bin_path = unpacked_dir / safe_bin
    _assert_regular_nonsymlink(bin_path, "packaged binary")
    if os.name == "posix" and (os.lstat(bin_path).st_mode & 0o111) == 0:
        raise AssertionError(f"packaged binary missing executable bit: {bin_path}")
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
        cur = unpacked_dir
        for part in Path(rel).parts[:-1]:
            cur = cur / part
            try:
                st_sub = os.lstat(cur)
            except OSError as exc:
                raise AssertionError(f"required release archive directory missing ({cur}): {exc}") from None
            if stat.S_ISLNK(st_sub.st_mode) or not stat.S_ISDIR(st_sub.st_mode):
                raise AssertionError(f"required release archive subdirectory must not be a symlink: {cur}")
        p = unpacked_dir / rel
        _assert_regular_nonsymlink(p, f"required release archive file {rel}")
    templates_dir = unpacked_dir / "templates"
    try:
        st_tpl = os.lstat(templates_dir)
    except OSError:
        raise AssertionError("required templates/ directory missing")
    if stat.S_ISLNK(st_tpl.st_mode) or not stat.S_ISDIR(st_tpl.st_mode):
        raise AssertionError("required templates/ directory must be a non-symlink directory")
    return bin_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test unpacked augmem release archive.")
    parser.add_argument("--dir", required=True, help="Unpacked archive directory")
    parser.add_argument("--bin", required=True, help="Binary filename (augmem or augmem.exe)")
    parser.add_argument("--expect-version", default="", help="Optional expected tag (e.g. v0.3.0)")
    args = parser.parse_args()

    if args.expect_version and not re.fullmatch(
        r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", args.expect_version
    ):
        raise AssertionError(f"malformed --expect-version tag: {args.expect_version!r}")

    if not isinstance(args.dir, str) or not args.dir.strip() or args.dir != args.dir.strip() or any(
        ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in args.dir
    ):
        raise AssertionError(f"invalid unpacked release directory argument: {args.dir!r}")
    raw_dir = Path(args.dir)
    for anc in raw_dir.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise AssertionError(f"unpacked release ancestor directory not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise AssertionError(f"unpacked release ancestor must be a non-symlink directory: {anc}")
    try:
        st_dir = os.lstat(raw_dir)
    except OSError as exc:
        raise AssertionError(f"unpacked release directory not accessible: {raw_dir} ({exc})") from None
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise AssertionError(f"unpacked release directory must be a non-symlink directory: {raw_dir}")
    unpacked_dir = raw_dir.resolve()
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
        init_obj = _strict_json_loads(init_res.stdout, "init --dry-run")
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
        if (
            not isinstance(got_files, list)
            or not all(isinstance(x, str) for x in got_files)
            or len(got_files) != len(expected_files)
            or set(got_files) != expected_files
        ):
            raise AssertionError(f"init --dry-run unexpected files list: {init_obj!r}")
        if (
            not isinstance(got_changed, list)
            or not all(isinstance(x, str) for x in got_changed)
            or len(got_changed) != len(expected_files)
        ):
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
            saved_id = _extract_saved_id(res_obj)
            if saved_id is None:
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
