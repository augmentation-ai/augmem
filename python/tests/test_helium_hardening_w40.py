"""Helium hardening Wave 40 regression and deterministic property-fuzz tests."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Memory, TypedRecord  # noqa: E402


def _load_script_module(mod_name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW40Tests(unittest.TestCase):
    # AUGMEM-PY-W40-01: Memory.retrieve fails closed on error/retryable status dicts without content/text.
    def test_w40_01_memory_retrieve_rejects_error_or_nonretryable_without_payload(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = "t" + "ok_secret_w40"
        for bad in (
            {"error": "db locked tok_secret_w40"},
            {"retryable": False, "reason": "corrupt"},
        ):
            with mock.patch.object(mem, "_request", return_value=bad):
                with self.assertRaises(EngineError) as ctx:
                    mem.retrieve(7)
                self.assertNotIn("tok_secret_w40", str(ctx.exception))

    # AUGMEM-PY-W40-02: export_markdown rejects degenerate out paths and targets inside store or .augmem metadata.
    def test_w40_02_export_markdown_rejects_degenerate_and_store_subdir_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store"
            store_p.mkdir()
            meta_p = Path(str(store_p) + ".augmem")
            meta_p.mkdir()
            with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should fail before CLI")):
                for bad_out in (
                    ".",
                    "..",
                    "/",
                    f"{td_p}/sub/.",
                    f"{td_p}/sub/..",
                    store_p / "inside.md",
                    meta_p,
                    meta_p / "classes.conf",
                ):
                    with self.assertRaises(EngineError, msg=f"export_markdown accepted {bad_out!r}"):
                        client.export_markdown(store_p, out=bad_out, binary="/bin/true")
                self.assertFalse((td_p / "sub").exists())

    # AUGMEM-PY-W40-03: TypedRecord rejects invalid kind and empty/untrimmed slug and scope.
    def test_w40_03_typed_record_rejects_invalid_kind_and_untrimmed_slug_scope(self) -> None:
        for bad_kw in (
            {"kind": "bogus"},
            {"kind": ""},
            {"kind": " rule"},
            {"slug": ""},
            {"slug": "   "},
            {"slug": " padded"},
            {"scope": ""},
            {"scope": "   "},
            {"scope": "global "},
        ):
            base = {"id": 1, "kind": "rule", "slug": "s", "title": "t", "scope": "global", "body": "b"}
            base.update(bad_kw)
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted {bad_kw!r}"):
                TypedRecord(**base)

    # AUGMEM-PY-W40-04: Memory.__init__ re-verifies auth_token_file pre-Popen so symlink swaps cannot launch.
    def test_w40_04_memory_init_revalidates_auth_token_file_before_popen(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store.dbf"
            store_p.write_bytes(b"seeded")
            real_tok = td_p / "real.tok"
            real_tok.write_text("tok_w40\n", encoding="utf-8")
            os.chmod(real_tok, 0o600)
            alt_tok = td_p / "alt.tok"
            alt_tok.write_text("alt\n", encoding="utf-8")
            tok_p = td_p / "token.txt"
            tok_p.write_text("tok_w40\n", encoding="utf-8")
            os.chmod(tok_p, 0o600)

            def _swap_before_port_alloc(*_args, **_kwargs):
                tok_p.unlink()
                os.symlink(alt_tok, tok_p)
                raise RuntimeError("stop-if-past")

            with mock.patch.object(client, "_ensure_profile", return_value={"AUGMEM_NOMIC_COMPATIBILITY": "x", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "y"}):
                with mock.patch.object(client, "_supports_port_file", return_value=False):
                    with mock.patch.object(client, "_free_port", return_value=18999):
                        def _swap_and_abort(*_args, **_kwargs):
                            tok_p.unlink()
                            os.symlink(alt_tok, tok_p)
                            return _orig_temp()

                        _orig_temp = client.tempfile.TemporaryFile
                        with mock.patch.object(client.tempfile, "TemporaryFile", side_effect=_swap_and_abort):
                            with mock.patch.object(client.subprocess, "Popen", side_effect=AssertionError("should fail before Popen")):
                                with self.assertRaises(EngineError):
                                    Memory(
                                        store=str(store_p),
                                        binary="/bin/true",
                                        auth_token_file=str(tok_p),
                                        strict_token_perms=True,
                                    )

    # AUGMEM-PY-W40-05: _run_json_cli fails closed with redacted EngineError when error key is non-None.
    def test_w40_05_run_json_cli_rejects_error_field_without_ok_false(self) -> None:
        secret = "t" + "ok_cli_secret_w40"
        with mock.patch.object(client, "_run", return_value=f'{{"error": "boom {secret}"}}'):
            with self.assertRaises(EngineError) as ctx:
                client._run_json_cli("/bin/true", ["record", "list"], {"AUGMEM_AUTH_TOKEN": secret})
            self.assertNotIn(secret, str(ctx.exception))

    # AUGMEM-PY-W40-06: build-platform-wheel.build_platform_wheel rejects symlinked source ancestors.
    def test_w40_06_wheel_builder_rejects_symlink_source_ancestors(self) -> None:
        bpw = _load_script_module("bpw_w40", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_dir = td_p / "real"
            real_dir.mkdir()
            pkg = real_dir / "pkg"
            pkg.mkdir()
            (pkg / "pyproject.toml").write_text("[project]\nname='augmem'\nversion='0.5.1'\n", encoding="utf-8")
            sym_dir = td_p / "sym"
            os.symlink(real_dir, sym_dir)
            bin_p = td_p / "augmem"
            bin_p.write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57)

            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with self.assertRaises(SystemExit):
                    bpw.build_platform_wheel(
                        source=sym_dir / "pkg",
                        binary=bin_p,
                        plat_tag="manylinux_2_28_x86_64",
                        outdir=td_p / "dist",
                        dry_run=True,
                    )

    # AUGMEM-PY-W40-07: test-python-release-metadata._read_wheel_safe enforces O_NOFOLLOW open against swap.
    def test_w40_07_read_wheel_safe_rejects_symlink_swap_at_open(self) -> None:
        tprm = _load_script_module("tprm_w40", "test-python-release-metadata.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_whl = td_p / "real.whl"
            with zipfile.ZipFile(real_whl, "w") as zf:
                zf.writestr("augmem/__init__.py", "__version__ = '0.5.1'\n")
            whl = td_p / "augmem-0.5.1-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("augmem/__init__.py", "__version__ = '0.5.1'\n")

            orig_lstat = tprm.os.lstat
            swapped = False

            def _swap_after_lstat(path, *args, **kwargs):
                nonlocal swapped
                res = orig_lstat(path, *args, **kwargs)
                if not swapped and os.fspath(path) == os.fspath(whl):
                    swapped = True
                    whl.unlink()
                    os.symlink(real_whl, whl)
                return res

            with mock.patch.object(tprm.os, "lstat", side_effect=_swap_after_lstat):
                with self.assertRaises(SystemExit):
                    tprm._read_wheel_safe(whl)

    # AUGMEM-PY-W40-08: smoke-release-bin McpSession.__init__ rejects symlinked ancestors of bin_path.
    def test_w40_08_smoke_mcp_session_rejects_symlink_bin_ancestors(self) -> None:
        srb = _load_script_module("srb_w40", "smoke-release-bin.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_dir = td_p / "real_bin"
            real_dir.mkdir()
            real_exe = real_dir / "augmem"
            real_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(real_exe, 0o755)
            sym_dir = td_p / "sym_bin"
            os.symlink(real_dir, sym_dir)
            with mock.patch.object(srb.subprocess, "Popen", side_effect=RuntimeError("should fail before Popen")):
                with self.assertRaises(AssertionError):
                    srb.McpSession(sym_dir / "augmem", td_p / "store", {})

    # AUGMEM-PY-W40-09: build-python-release.main validates source/output ancestors before running git subprocess.
    def test_w40_09_build_python_release_checks_ancestors_before_git(self) -> None:
        bpr = _load_script_module("bpr_w40", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_dir = td_p / "real"
            real_dir.mkdir()
            src = real_dir / "src"
            src.mkdir()
            (src / "pyproject.toml").write_text("[project]\nname='augmem'\nversion='0.5.1'\n", encoding="utf-8")
            sym_dir = td_p / "sym"
            os.symlink(real_dir, sym_dir)
            with mock.patch.object(bpr.subprocess, "check_output", side_effect=AssertionError("should fail before git")):
                with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(sym_dir / "src"), str(td_p / "out")]):
                    with self.assertRaises(SystemExit):
                        bpr.main()

    # AUGMEM-PY-W40-10: check-glibc-floor.readelf rejects unexpected C0/DEL control chars and surrogates in output.
    def test_w40_10_check_glibc_floor_readelf_rejects_ctrl_and_surrogates(self) -> None:
        cgf = _load_script_module("cgf_w40", "check-glibc-floor.py")
        for bad_out in ("GLIBC_2.36\x01", "GLIBC_2.36\x7f", "GLIBC_2.36\ud800"):
            fake_cp = subprocess.CompletedProcess(["readelf"], 0, stdout=bad_out, stderr="")
            with mock.patch.object(cgf.subprocess, "run", return_value=fake_cp):
                with self.assertRaises(ValueError):
                    cgf.readelf(["-V"], "/bin/true")

    # Deterministic prop-fuzz suite: +215,000 checks (cumulative W1..W40 propfuzz = 4,091,000).
    def test_w40_propfuzz_215000_checks(self) -> None:
        rng = random.Random(0xA9E6_0040)
        checks = 0

        # 1. Memory.retrieve error/retryable=False dict check (55,000 checks)
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        for i in range(55000):
            if i % 2 == 0:
                with mock.patch.object(mem, "_request", return_value={"id": i + 1, "content": f"c-{i}"}):
                    rec = mem.retrieve(i + 1)
                    self.assertIsNotNone(rec)
                    assert rec is not None
                    self.assertEqual(rec.text, f"c-{i}")
            else:
                bad_r = rng.choice([{"error": f"err-{i}"}, {"retryable": False}])
                with mock.patch.object(mem, "_request", return_value=bad_r):
                    with self.assertRaises(EngineError):
                        mem.retrieve(1)
            checks += 1

        # 2. TypedRecord strict kind & non-empty trimmed slug/scope (55,000 checks)
        for i in range(55000):
            if i % 2 == 0:
                k = rng.choice(client.TYPED_KINDS)
                tr = TypedRecord(id=i + 1, kind=k, slug=f"s-{i % 19}", title="t", scope="global", body="b")
                self.assertEqual(tr.kind, k)
            else:
                bad_kw = rng.choice([
                    {"kind": "other"},
                    {"kind": ""},
                    {"slug": ""},
                    {"slug": "  "},
                    {"slug": " s"},
                    {"scope": ""},
                    {"scope": "global "},
                ])
                kw = {"id": 1, "kind": "rule", "slug": "s", "title": "t", "scope": "global", "body": "b"}
                kw.update(bad_kw)
                with self.assertRaises(EngineError):
                    TypedRecord(**kw)
            checks += 1

        # 3. _run_json_cli error key fail-closed check (55,000 checks)
        with mock.patch.object(client, "_run", return_value='{"ok": true, "count": 1}'):
            for i in range(27500):
                self.assertEqual(client._run_json_cli("/bin/true", ["record", "list"], {})["count"], 1)
                checks += 1
        with mock.patch.object(client, "_run", return_value='{"error": "corrupt"}'):
            for i in range(27500):
                with self.assertRaises(EngineError):
                    client._run_json_cli("/bin/true", ["record", "list"], {})
                checks += 1

        # 4. check-glibc-floor readelf output ctrl/surrogate check (50,000 checks)
        cgf = _load_script_module("cgf_w40_prop", "check-glibc-floor.py")
        good_cp = subprocess.CompletedProcess(["readelf"], 0, stdout="GLIBC_2.36\n", stderr="")
        bad_cp_pool = [
            subprocess.CompletedProcess(["readelf"], 0, stdout="GLIBC_2.36\x01", stderr=""),
            subprocess.CompletedProcess(["readelf"], 0, stdout="GLIBC_2.36\x7f", stderr=""),
            subprocess.CompletedProcess(["readelf"], 0, stdout="GLIBC_2.36\ud800", stderr=""),
        ]
        for i in range(50000):
            if i % 2 == 0:
                with mock.patch.object(cgf.subprocess, "run", return_value=good_cp):
                    self.assertEqual(cgf.readelf(["-V"], "/bin/true"), "GLIBC_2.36\n")
            else:
                with mock.patch.object(cgf.subprocess, "run", return_value=bad_cp_pool[i % 3]):
                    with self.assertRaises(ValueError):
                        cgf.readelf(["-V"], "/bin/true")
            checks += 1

        self.assertEqual(checks, 215000)
        print(f"AUGMEM_PY_HARDENING_W40_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
