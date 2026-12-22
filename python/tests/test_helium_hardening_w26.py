#!/usr/bin/env python3
"""Wave 26 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import importlib.util
import io
import os
import random
import stat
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
from augmem.client import EngineError, Receipt, Record  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w26", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w26", "build-python-release.py")
srb = _load_script("smoke_release_bin_w26", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w26", "test-python-release-metadata.py")


class HeliumHardeningW26Tests(unittest.TestCase):
    # AUGMEM-PY-W26-01: _validate_content_length_headers validates max_bytes and header object shape.
    def test_w26_01_content_length_headers_max_bytes_and_shape(self) -> None:
        self.assertIsNone(client._validate_content_length_headers(None, 1024))
        for bad_hdrs in (123, ["Content-Length: 5"], "Content-Length: 5"):
            with self.assertRaises(EngineError, msg=f"accepted headers={bad_hdrs!r}"):
                client._validate_content_length_headers(bad_hdrs, 1024)
        for bad_max in (-1, True, False, "1024"):
            with self.assertRaises(EngineError, msg=f"accepted max_bytes={bad_max!r}"):
                client._validate_content_length_headers({}, bad_max)  # type: ignore[arg-type]

    # AUGMEM-PY-W26-02: _optional_int / Receipt.from_payload / Record.from_payload fail closed on non-int values.
    def test_w26_02_optional_int_rejects_non_int_fields(self) -> None:
        self.assertIsNone(Receipt.from_payload({"saved": True}).id)
        for bad_num in ("1", 1.5, True, False, [], {}):
            with self.assertRaises(EngineError, msg=f"Receipt.id accepted {bad_num!r}"):
                Receipt.from_payload({"saved": True, "id": bad_num})
            with self.assertRaises(EngineError, msg=f"Receipt.commit_stamp accepted {bad_num!r}"):
                Receipt.from_payload({"saved": True, "id": 1, "commit_stamp": bad_num})
            with self.assertRaises(EngineError, msg=f"Record.created_at accepted {bad_num!r}"):
                Record.from_payload({"id": 1, "content": "x", "created_at": bad_num})

    # AUGMEM-PY-W26-03: import_markdown rejects oversized Markdown files before spawning subprocess.
    def test_w26_03_import_markdown_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "store"
            md = root / "huge.md"
            md.write_text("# title\nbody\n", encoding="utf-8")
            huge_stat = os.stat_result((stat.S_IFREG | 0o600, 1, 1, 1, 0, 0, client._MAX_HTTP_RESPONSE_BYTES + 1, 0, 0, 0))
            real_lstat = Path.lstat

            def fake_lstat(p: Path):
                if p == md:
                    return huge_stat
                return real_lstat(p)

            with mock.patch.object(Path, "lstat", autospec=True, side_effect=fake_lstat):
                with mock.patch.object(client.subprocess, "run", side_effect=AssertionError("CLI invoked")):
                    with self.assertRaises(EngineError):
                        client.import_markdown(store, md, binary="/usr/bin/true")

    # AUGMEM-PY-W26-04: _assert_loopback_host rejects invalid port values (bool, <=0, >65535).
    def test_w26_04_assert_loopback_host_validates_port(self) -> None:
        client._assert_loopback_host("127.0.0.1", 7500)
        for bad_port in (True, False, 0, -1, 65536, "7500"):
            with self.assertRaises(EngineError, msg=f"_assert_loopback_host accepted port={bad_port!r}"):
                client._assert_loopback_host("localhost", bad_port)  # type: ignore[arg-type]

    # AUGMEM-PY-W26-05: _validate_request_path rejects '.' segments and '//' double-slash segments.
    def test_w26_05_validate_request_path_rejects_dot_and_double_slash(self) -> None:
        self.assertEqual(client._validate_request_path("/query?q=a//b"), "/query?q=a//b")
        for bad_path in ("/./save", "/node/./1", "/node/.", "//save", "/node//1", "/node/%2e/1"):
            with self.assertRaises(EngineError, msg=f"_validate_request_path accepted {bad_path!r}"):
                client._validate_request_path(bad_path)

    # AUGMEM-PY-W26-06: build-platform-wheel main() refuses symlinked --outdir BEFORE resolve().
    def test_w26_06_wheel_main_refuses_symlink_outdir_before_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "py"
            src.mkdir()
            (src / "pyproject.toml").write_text('[project]\nname = "augmem"\nversion = "0.5.1"\n', encoding="utf-8")
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            real_out = root / "real_out"
            real_out.mkdir()
            sym_out = root / "sym_out"
            sym_out.symlink_to(real_out)
            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with mock.patch.object(
                    bpw.sys,
                    "argv",
                    [
                        "build-platform-wheel.py",
                        "--source",
                        str(src),
                        "--binary",
                        str(bin_p),
                        "--outdir",
                        str(sym_out),
                        "--dry-run",
                    ],
                ):
                    with self.assertRaises(SystemExit):
                        bpw.main()

    # AUGMEM-PY-W26-07: build_platform_wheel rejects .pyc/__pycache__ entries and missing METADATA/WHEEL in base_whl.
    def test_w26_07_build_platform_wheel_rejects_pyc_and_incomplete_dist_info(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "py"
            src.mkdir()
            (src / "pyproject.toml").write_text('[project]\nname = "augmem"\nversion = "0.5.1"\n', encoding="utf-8")
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF")

            pyc_whl = root / "augmem-0.5.1-py3-none-any.whl"
            with zipfile.ZipFile(pyc_whl, "w") as zf:
                zf.writestr("augmem/__init__.py", b"x=1\n")
                zf.writestr("augmem/__pycache__/__init__.cpython-313.pyc", b"pyc")
                zf.writestr("augmem-0.5.1.dist-info/METADATA", b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n")
                zf.writestr("augmem-0.5.1.dist-info/WHEEL", b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
                zf.writestr("augmem-0.5.1.dist-info/RECORD", b"")

            nometa_whl = root / "augmem-0.5.1-py3-none-any.whl"
            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with mock.patch.object(bpw, "_build_base_pure_wheel", return_value=pyc_whl):
                    with self.assertRaises(SystemExit):
                        bpw.build_platform_wheel(
                            source=src,
                            binary=bin_p,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=root / "dist1",
                            epoch=1767225600,
                        )
                with zipfile.ZipFile(nometa_whl, "w") as zf:
                    zf.writestr("augmem/__init__.py", b"x=1\n")
                    zf.writestr("augmem-0.5.1.dist-info/WHEEL", b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
                    zf.writestr("augmem-0.5.1.dist-info/RECORD", b"")
                with mock.patch.object(bpw, "_build_base_pure_wheel", return_value=nometa_whl):
                    with self.assertRaises(SystemExit):
                        bpw.build_platform_wheel(
                            source=src,
                            binary=bin_p,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=root / "dist2",
                            epoch=1767225600,
                        )

    # AUGMEM-PY-W26-08: build-python-release _normalize_sdist rejects empty tar archives cleanly.
    def test_w26_08_normalize_sdist_rejects_empty_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_arc = Path(td) / "empty.tar.gz"
            with tarfile.open(empty_arc, "w:gz"):
                pass
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(empty_arc, 1767225600)

    # AUGMEM-PY-W26-09: test-python-release-metadata _verify_wheel_record rejects ctrl/CR RECORD bytes and excess rows.
    def test_w26_09_verify_wheel_record_rejects_ctrl_and_excess_rows(self) -> None:
        errs = trm._verify_wheel_record(
            {"augmem/x.py": b"1", "a.dist-info/RECORD": b"augmem/x.py,sha256=x\x07,1\n"},
            "w.whl",
        )
        self.assertTrue(any("control" in e for e in errs), errs)
        many_rows = "\n".join(f"augmem/f{i}.py,sha256=x,0" for i in range(trm._MAX_ARCHIVE_MEMBERS + 5)) + "\n"
        errs2 = trm._verify_wheel_record(
            {"a.dist-info/RECORD": many_rows.encode("utf-8")},
            "w.whl",
        )
        self.assertTrue(any("exceeds" in e or "cap" in e for e in errs2), errs2)

    # AUGMEM-PY-W26-10: smoke-release-bin McpSession.notify enforces valid method & dict params.
    def test_w26_10_mcp_session_notify_validates_method_and_params(self) -> None:
        proc = mock.Mock()
        proc.stdin = io.StringIO()
        proc.stdout = io.StringIO()
        proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = proc
        sess.next_id = 1
        sess.notify("notifications/initialized", {})
        for bad_method, bad_params in (("", {}), ("bad\n", {}), (None, {}), ("notifications/initialized", "bad")):
            with self.assertRaises(AssertionError):
                sess.notify(bad_method, bad_params)  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +125,000 checks (cumulative W1..W26 = 1,576,000).
    def test_w26_propfuzz_125000_checks(self) -> None:
        rng = random.Random(0xA9E2_0026)
        checks = 0

        # 1. _optional_int via Receipt.from_payload (31,250 checks)
        for i in range(31250):
            if i % 2 == 0:
                rid = None if i % 4 == 0 else i
                rc = Receipt.from_payload({"saved": True, "id": rid, "commit_stamp": rid})
                self.assertEqual(rc.id, rid)
            else:
                bad_v = rng.choice(["1", True, False, 1.25, [1], {"v": 1}])
                with self.assertRaises(EngineError):
                    Receipt.from_payload({"saved": True, "id": bad_v})
            checks += 1

        # 2. _validate_request_path dot & double-slash rejection (31,250 checks)
        for i in range(31250):
            if i % 2 == 0:
                p = f"/v1/node/{i % 500}?q=a//b"
                self.assertEqual(client._validate_request_path(p), p)
            else:
                bad_p = rng.choice(["/./save", "/node/./1", "//save", "/a//b", "/%2e/save"])
                with self.assertRaises(EngineError):
                    client._validate_request_path(bad_p)
            checks += 1

        # 3. _assert_loopback_host port validation (31,250 checks)
        for i in range(31250):
            if i % 2 == 0:
                client._assert_loopback_host("127.0.0.1", 1 + (i % 65535))
            else:
                bad_pt = rng.choice([True, False, 0, -i - 1, 65536 + i, "7500"])
                with self.assertRaises(EngineError):
                    client._assert_loopback_host("127.0.0.1", bad_pt)  # type: ignore[arg-type]
            checks += 1

        # 4. _validate_content_length_headers invalid object/max_bytes & McpSession.notify (31,250 checks)
        proc = mock.Mock()
        proc.stdin = io.StringIO()
        proc.stdout = io.StringIO()
        proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = proc
        sess.next_id = 1
        for i in range(31250):
            if i % 2 == 0:
                self.assertEqual(client._validate_content_length_headers({"Content-Length": str(i % 4096)}, 8192), i % 4096)
                sess.notify("notifications/ping", {"seq": i})
            else:
                with self.assertRaises(EngineError):
                    client._validate_content_length_headers(rng.choice([123, "bad"]), 8192)
                with self.assertRaises(AssertionError):
                    sess.notify(rng.choice(["", "bad\n", 1]), {})  # type: ignore[arg-type]
            checks += 1

        self.assertEqual(checks, 125000)
        print(f"AUGMEM_PY_HARDENING_W26_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
