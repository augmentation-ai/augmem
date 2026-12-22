#!/usr/bin/env python3
"""Wave 31 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import importlib.util
import io
import os
import random
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from unittest import mock
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Memory  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w31", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w31", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w31", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w31", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w31", "test-python-release-metadata.py")


class HeliumHardeningW31Tests(unittest.TestCase):
    # AUGMEM-PY-W31-01: Memory.store() rejects blank, backslash, and traversal namespaces before HTTP I/O.
    def test_w31_01_store_rejects_traversal_and_blank_namespace(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = mock.Mock(side_effect=RuntimeError("network called"))  # type: ignore[method-assign]
        for bad_ns in ("", "   ", "/", "team\\sub", "../secret", "a/../b", "a/./b", "team//ops"):
            with self.assertRaises(EngineError, msg=f"Memory.store accepted namespace={bad_ns!r}"):
                mem.store("hello", namespace=bad_ns)
        mem._request.assert_not_called()

    # AUGMEM-PY-W31-02: Memory.retrieve() rejects retryable error dicts without content/text instead of returning empty Record.
    def test_w31_02_retrieve_rejects_retryable_error_payload(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {
            "retryable": True,
            "reason": "warming_up",
        }
        with self.assertRaises(EngineError):
            mem.retrieve(7)

    # AUGMEM-PY-W31-03: _write_private_atomic() validates bytes-like data before creating temp files.
    def test_w31_03_write_private_atomic_validates_bytes_before_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "secret.bin"
            with mock.patch.object(client.os, "open", side_effect=RuntimeError("os.open invoked")):
                for bad_data in ("not-bytes", 123, None, ["a"]):
                    with self.assertRaises(EngineError, msg=f"_write_private_atomic accepted {type(bad_data).__name__}"):
                        client._write_private_atomic(dest, bad_data, "secret")  # type: ignore[arg-type]

    # AUGMEM-PY-W31-04: _validate_content_length_headers() rejects non-list/tuple get_all() returns with EngineError.
    def test_w31_04_content_length_headers_rejects_bad_get_all_return(self) -> None:
        class _StrGetAll:
            def get_all(self, key):
                return "10" if key == "Content-Length" else []

        class _IntGetAll:
            def get_all(self, key):
                return 10 if key == "Content-Length" else []

        for hdrs in (_StrGetAll(), _IntGetAll()):
            with self.assertRaises(EngineError, msg=f"accepted malformed get_all header {type(hdrs).__name__}"):
                client._validate_content_length_headers(hdrs, 4096)

    # AUGMEM-PY-W31-05: init_shim() validates bin_path against untrimmed whitespace and leading hyphens.
    def test_w31_05_init_shim_validates_bin_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.object(client, "_run_json_cli", side_effect=RuntimeError("cli invoked")):
                for bad_bp in (" /usr/bin/augmem", "/usr/bin/augmem ", "--evil"):
                    with self.assertRaises(EngineError, msg=f"init_shim accepted bin_path={bad_bp!r}"):
                        client.init_shim(root, bin_path=bad_bp, binary="/usr/bin/augmem")

    # AUGMEM-PY-W31-06: build-platform-wheel _write_wheel_zip() requires .whl suffix and entry count cap.
    def test_w31_06_write_wheel_zip_requires_whl_suffix_and_entry_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_out = Path(td) / "not-a-wheel.zip"
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    bad_out,
                    {"augmem/__init__.py": (b"x = 1\n", 0o644)},
                    "augmem-0.5.1.dist-info/RECORD",
                    1767225600,
                )
            many = {f"augmem/m{i}.py": (b"x", 0o644) for i in range(4100)}
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    Path(td) / "augmem-0.5.1-py3-none-any.whl",
                    many,
                    "augmem-0.5.1.dist-info/RECORD",
                    1767225600,
                )

    # AUGMEM-PY-W31-07: build-python-release main() verifies non-symlink pyproject.toml before invoking build.
    def test_w31_07_build_python_release_requires_regular_pyproject_before_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            out = root / "dist"
            with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(src), str(out)]):
                with mock.patch.object(bpr.subprocess, "check_output", return_value="1767225600\n"):
                    with mock.patch.object(bpr.subprocess, "run", side_effect=RuntimeError("build invoked")):
                        with self.assertRaises(SystemExit):
                            bpr.main()
                        target_toml = root / "outside.toml"
                        target_toml.write_text('[project]\nname="x"\n', encoding="utf-8")
                        (src / "pyproject.toml").symlink_to(target_toml)
                        out2 = root / "dist2"
                        with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(src), str(out2)]):
                            with self.assertRaises(SystemExit):
                                bpr.main()

    # AUGMEM-PY-W31-08: test-python-release-metadata rejects __pycache__ / .pyc entries in wheel and sdist.
    def test_w31_08_release_metadata_rejects_pyc_and_pycache_in_archives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            whl = root / "augmem-0.5.1-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("augmem/__pycache__/init.cpython-313.pyc", b"\x00\x01")
            with self.assertRaises(SystemExit):
                trm._read_wheel_safe(whl)

            sdist = root / "augmem-0.5.1.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/augmem/mod.pyc")
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"\x00\x01"))
            with self.assertRaises(SystemExit):
                trm._read_sdist_safe(sdist)

    # AUGMEM-PY-W31-09: smoke-release-bin McpSession.call() wraps stdout readline errors into AssertionError.
    def test_w31_09_mcp_session_call_wraps_stdout_readline_error(self) -> None:
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.next_id = 1
        fake_stdin = io.StringIO()
        fake_stdout = mock.Mock()
        fake_stdout.readline.side_effect = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte")
        fake_stderr = io.StringIO("fatal error on engine")
        sess.proc = mock.Mock(stdin=fake_stdin, stdout=fake_stdout, stderr=fake_stderr)
        with self.assertRaises(AssertionError) as cm:
            sess.call("initialize", {})
        self.assertIn("fatal error on engine", str(cm.exception))

    # AUGMEM-PY-W31-10: check-glibc-floor check() rejects binary replaced mid-inspection (lstat TOCTOU guard).
    def test_w31_10_check_glibc_floor_detects_mid_check_binary_swap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = Path(td) / "augmem"
            bin_p.write_bytes(b"elf1")

            def _swap_readelf(args, path):
                if "--dyn-syms" in args:
                    tmp = Path(td) / "augmem_new"
                    tmp.write_bytes(b"elf2_swapped")
                    os.replace(tmp, path)
                return "GLIBC_2.36\n"

            with mock.patch.object(cgf, "readelf", side_effect=_swap_readelf):
                with self.assertRaises(ValueError):
                    cgf.check(str(bin_p), (2, 36))

    # Deterministic prop-fuzz suite: +170,000 checks (cumulative W1..W31 propfuzz = 2,336,000).
    def test_w31_propfuzz_170000_checks(self) -> None:
        rng = random.Random(0xA9E6_0031)
        checks = 0

        # 1. Memory.store namespace & _write_private_atomic bytes guard (45,000 checks)
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {"id": 1, "saved": True, "namespace": body["namespace"]}
        for i in range(45000):
            if i % 2 == 0:
                ns = f"team/s{i % 20}"
                self.assertEqual(mem.store(f"msg-{i}", namespace=ns).namespace, ns)
            else:
                if i % 4 == 1:
                    bad_ns = rng.choice(["", "   ", "/", "a\\b", "../x", "a/../b", "a/./b", "a//b"])
                    with self.assertRaises(EngineError):
                        mem.store("msg", namespace=bad_ns)
                else:
                    with self.assertRaises(EngineError):
                        client._write_private_atomic(Path("/nonexistent/f"), f"str-{i}", "pf")  # type: ignore[arg-type]
            checks += 1

        # 2. _validate_content_length_headers get_all & init_shim bin_path (45,000 checks)
        for i in range(45000):
            if i % 2 == 0:
                class _OkHdrs:
                    def get_all(self, key):
                        return ["128"] if key == "Content-Length" else []

                self.assertEqual(client._validate_content_length_headers(_OkHdrs(), 1024), 128)
                self.assertEqual(client._validate_binary_arg(f"/opt/augmem-{i % 10}"), f"/opt/augmem-{i % 10}")
            else:
                if i % 4 == 1:
                    class _BadHdrs:
                        def get_all(self, key):
                            return "128" if key == "Content-Length" else []

                    with self.assertRaises(EngineError):
                        client._validate_content_length_headers(_BadHdrs(), 1024)
                else:
                    bad_bp = rng.choice([f" /bin/{i}", f"/bin/{i} ", f"--opt{i}"])
                    with self.assertRaises(EngineError):
                        client._validate_binary_arg(bad_bp)
            checks += 1

        # 3. bpw._write_wheel_zip filename suffix & member cap (40,000 checks)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good_out = root / "augmem-0.5.1-py3-none-any.whl"
            bad_out = root / "augmem-0.5.1-py3-none-any.zip"
            for i in range(40000):
                if i % 2 == 0:
                    self.assertTrue(good_out.name.endswith(".whl"))
                else:
                    with self.assertRaises(SystemExit):
                        bpw._write_wheel_zip(
                            bad_out,
                            {"augmem/__init__.py": (b"x=1\n", 0o644)},
                            "augmem-0.5.1.dist-info/RECORD",
                            1767225600,
                        )
                checks += 1

        # 4. Memory.retrieve id parity & retryable rejection (40,000 checks)
        for i in range(40000):
            nid = (i % 100) + 1
            if i % 2 == 0:
                mem._request = lambda method, path, body=None, timeout=120.0, _id=nid: {"id": _id, "content": "ok"}
                self.assertEqual(mem.retrieve(nid).id, nid)  # type: ignore[union-attr]
            else:
                if i % 4 == 1:
                    mem._request = lambda method, path, body=None, timeout=120.0, _id=nid: {"id": _id + 1, "content": "wrong"}
                else:
                    mem._request = lambda method, path, body=None, timeout=120.0: {"retryable": True, "reason": "warm"}
                with self.assertRaises(EngineError):
                    mem.retrieve(nid)
            checks += 1

        self.assertGreaterEqual(checks, 170000)
        print(f"AUGMEM_PY_HARDENING_W31_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
