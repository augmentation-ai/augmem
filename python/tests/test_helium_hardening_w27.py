#!/usr/bin/env python3
"""Wave 27 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import base64
import hashlib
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
from augmem.client import EngineError, Memory, Receipt, TypedMatch, TypedRecord  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w27", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w27", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w27", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w27", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w27", "test-python-release-metadata.py")


class HeliumHardeningW27Tests(unittest.TestCase):
    # AUGMEM-PY-W27-01: Receipt.from_payload fails closed on non-string non-None namespace fields.
    def test_w27_01_receipt_from_payload_rejects_non_str_namespace(self) -> None:
        self.assertEqual(Receipt.from_payload({"saved": True, "namespace": None}, namespace="ok").namespace, "ok")
        for bad_ns in (123, True, ["ns"], {"ns": 1}):
            with self.assertRaises(EngineError, msg=f"Receipt accepted raw namespace={bad_ns!r}"):
                Receipt.from_payload({"saved": True, "namespace": bad_ns})
            with self.assertRaises(EngineError, msg=f"Receipt accepted arg namespace={bad_ns!r}"):
                Receipt.from_payload({"saved": True}, namespace=bad_ns)  # type: ignore[arg-type]

    # AUGMEM-PY-W27-02: _run wraps ValueError from subprocess.run in EngineError cleanly.
    def test_w27_02_run_wraps_subprocess_value_error(self) -> None:
        with mock.patch.object(client.subprocess, "run", side_effect=ValueError("bad pipe/fd")):
            with self.assertRaises(EngineError):
                client._run("/usr/bin/augmem", ["--help"], {})

    # AUGMEM-PY-W27-03: _read_stderr_tail rejects bool max_bytes (True == 1).
    def test_w27_03_read_stderr_tail_rejects_bool_max_bytes(self) -> None:
        buf = io.StringIO("stderr diagnostic output")
        self.assertEqual(client._read_stderr_tail(buf, max_bytes=True), "")
        self.assertEqual(client._read_stderr_tail(buf, max_bytes=False), "")
        self.assertEqual(client._read_stderr_tail(buf, max_bytes=6), "output")

    # AUGMEM-PY-W27-04: Memory._request rejects blank or non-ASCII mutated _auth_token before HTTP I/O.
    def test_w27_04_request_rejects_blank_or_non_ascii_auth_token(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        for bad_tok in ("", "   ", "tok\u00e9", "tok\u2028bad"):
            mem._auth_token = bad_tok
            with mock.patch.object(client._OPENER, "open", side_effect=AssertionError("network reached")):
                with self.assertRaises(EngineError, msg=f"Memory._request accepted _auth_token={bad_tok!r}"):
                    mem._request("GET", "/health")

    # AUGMEM-PY-W27-05: TypedRecord and TypedMatch __post_init__ reject embedded NUL bytes.
    def test_w27_05_typed_record_and_match_reject_nul(self) -> None:
        ok_rec = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b", triggers=["ok"])
        ok_match = TypedMatch(record=ok_rec, matched_triggers=["ok"], matched_discriminating_tokens=["tok"])
        self.assertEqual(ok_match.record.id, 1)
        for bad_field in ("kind", "slug", "title", "scope"):
            kw = dict(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
            kw[bad_field] = "bad\x00val"
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted NUL in {bad_field}"):
                TypedRecord(**kw)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b", triggers=["a\x00b"])
        with self.assertRaises(EngineError):
            TypedMatch(record=ok_rec, matched_triggers=["a\x00b"])
        with self.assertRaises(EngineError):
            TypedMatch(record=ok_rec, matched_discriminating_tokens=["a\x00b"])

    # AUGMEM-PY-W27-06: build-platform-wheel _rewrite_wheel_metadata rejects duplicate/malformed Wheel-Version.
    def test_w27_06_rewrite_wheel_metadata_rejects_dup_and_bad_wheel_version(self) -> None:
        for bad_txt in (
            "Wheel-Version: 1.0\nWheel-Version: 2.0\nGenerator: g\nRoot-Is-Purelib: true\n",
            "Wheel-Version: v1.0\nGenerator: g\nRoot-Is-Purelib: true\n",
            "Wheel-Version: 1\nGenerator: g\nRoot-Is-Purelib: true\n",
        ):
            with self.assertRaises(SystemExit, msg=f"accepted bad WHEEL text: {bad_txt!r}"):
                bpw._rewrite_wheel_metadata(bad_txt, "manylinux_2_28_x86_64")

    # AUGMEM-PY-W27-07: build-python-release main() refuses symlinked output.parent before mkdir.
    def test_w27_07_build_python_release_refuses_symlink_output_parent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            real_parent = root / "real_parent"
            real_parent.mkdir()
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_parent)
            out = sym_parent / "dist"
            with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(src), str(out)]):
                with mock.patch.object(bpr.subprocess, "check_output", return_value="1767225600\n"):
                    with mock.patch.object(bpr.subprocess, "run", side_effect=AssertionError("build invoked")):
                        with self.assertRaises(SystemExit):
                            bpr.main()
            self.assertFalse((real_parent / "dist").exists())

    # AUGMEM-PY-W27-08: test-python-release-metadata check() verifies WHEEL Tag matches archive filename tag.
    def test_w27_08_release_metadata_wheel_tag_filename_parity(self) -> None:
        lic_bytes = (REPO_ROOT / "LICENSE").read_bytes()
        meta_bytes = (
            "Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n"
            f"Summary: {trm.SUMMARY}\nAuthor-email: {trm.CONTACT}\nMaintainer-email: {trm.CONTACT}\n"
            f"Keywords: {trm.KEYWORDS}\n"
            + "".join(f"Project-URL: {u}\n" for u in trm.URLS)
            + "".join(f"Classifier: {c}\n" for c in trm.CLASSIFIERS)
            + "\nbody\n"
        ).encode("utf-8")
        spoof_wheel_bytes = b"Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            entries = {
                "augmem/__init__.py": b"__version__ = '0.5.1'\n",
                "augmem-0.5.1.dist-info/METADATA": meta_bytes,
                "augmem-0.5.1.dist-info/WHEEL": spoof_wheel_bytes,
                "augmem-0.5.1.dist-info/licenses/LICENSE": lic_bytes,
            }
            rec_lines = []
            for k, v in sorted(entries.items()):
                dg = base64.urlsafe_b64encode(hashlib.sha256(v).digest()).rstrip(b"=").decode("ascii")
                rec_lines.append(f"{k},sha256={dg},{len(v)}")
            rec_lines.append("augmem-0.5.1.dist-info/RECORD,,")
            entries["augmem-0.5.1.dist-info/RECORD"] = ("\n".join(rec_lines) + "\n").encode("utf-8")

            # Filename claims manylinux_2_28_x86_64 while WHEEL declares py3-none-any.
            with zipfile.ZipFile(dist / "augmem-0.5.1-py3-none-manylinux_2_28_x86_64.whl", "w") as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            with tarfile.open(dist / "augmem-0.5.1.tar.gz", "w:gz") as tf:
                for k, v in (("augmem-0.5.1/PKG-INFO", meta_bytes), ("augmem-0.5.1/LICENSE", lic_bytes)):
                    ti = tarfile.TarInfo(k)
                    ti.size = len(v)
                    tf.addfile(ti, io.BytesIO(v))
            with self.assertRaises(SystemExit):
                trm.check(dist)

    # AUGMEM-PY-W27-09: smoke-release-bin McpSession.__init__ refuses symlink or non-executable binary.
    def test_w27_09_mcp_session_init_refuses_symlink_and_nonexec_bin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_bin = root / "real_augmem"
            real_bin.write_bytes(b"bin")
            real_bin.chmod(0o755)
            sym_bin = root / "sym_augmem"
            sym_bin.symlink_to(real_bin)
            nonexec_bin = root / "noexec_augmem"
            nonexec_bin.write_bytes(b"bin")
            nonexec_bin.chmod(0o644)
            with mock.patch.object(srb.subprocess, "Popen", side_effect=RuntimeError("Popen invoked")):
                with self.assertRaises(AssertionError):
                    srb.McpSession(sym_bin, root / "st1", {})
                if os.name == "posix":
                    with self.assertRaises(AssertionError):
                        srb.McpSession(nonexec_bin, root / "st2", {})

    # AUGMEM-PY-W27-10: check-glibc-floor _ver_key rejects empty, bool, non-int, and negative tuples.
    def test_w27_10_check_glibc_floor_ver_key_validation(self) -> None:
        self.assertEqual(cgf._ver_key((2, 36, 0)), (2, 36))
        for bad_ver in ((), (True, 36), (2, -1), (2, 1, 2, 3, 4, 5, 6), "2.36"):
            with self.assertRaises(ValueError, msg=f"_ver_key accepted {bad_ver!r}"):
                cgf._ver_key(bad_ver)  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +130,000 checks (cumulative W1..W27 = 1,706,000).
    def test_w27_propfuzz_130000_checks(self) -> None:
        rng = random.Random(0xA9E2_0027)
        checks = 0

        # 1. Receipt.from_payload namespace validation & _read_stderr_tail bool guard (32,500 checks)
        buf = io.StringIO("ok")
        for i in range(32500):
            if i % 2 == 0:
                self.assertEqual(Receipt.from_payload({"saved": True, "namespace": f"ns/{i % 19}"}).namespace, f"ns/{i % 19}")
                self.assertEqual(client._read_stderr_tail(buf, max_bytes=False), "")
            else:
                bad_ns = rng.choice([123, True, False, ["a"], {"a": 1}])
                with self.assertRaises(EngineError):
                    Receipt.from_payload({"saved": True, "namespace": bad_ns})
                self.assertEqual(client._read_stderr_tail(buf, max_bytes=True), "")
            checks += 1

        # 2. TypedRecord / TypedMatch NUL guard (32,500 checks)
        ok_rec = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
        for i in range(32500):
            if i % 2 == 0:
                tr = TypedRecord(id=i + 1, kind="skill", slug=f"s-{i}", title="t", scope="g", body="b", triggers=["k"])
                self.assertEqual(tr.slug, f"s-{i}")
            else:
                fld = rng.choice(["kind", "slug", "title", "scope"])
                with self.assertRaises(EngineError):
                    TypedRecord(id=1, **{**{"kind": "rule", "slug": "s", "title": "t", "scope": "g"}, fld: "a\x00b"}, body="b")
                with self.assertRaises(EngineError):
                    TypedMatch(record=ok_rec, matched_triggers=["x\x00y"])
            checks += 1

        # 3. bpw._rewrite_wheel_metadata Wheel-Version checks (32,500 checks)
        for i in range(32500):
            if i % 2 == 0:
                out = bpw._rewrite_wheel_metadata(f"Wheel-Version: 1.{i % 5}\nRoot-Is-Purelib: true\nTag: py3-none-any\n", "manylinux_2_28_x86_64")
                self.assertIn(f"Wheel-Version: 1.{i % 5}", out)
            else:
                bad_w = rng.choice([
                    "Wheel-Version: 1.0\nWheel-Version: 1.1\nRoot-Is-Purelib: true\n",
                    "Wheel-Version: v1.0\nRoot-Is-Purelib: true\n",
                    "Wheel-Version: 1\nRoot-Is-Purelib: true\n",
                ])
                with self.assertRaises(SystemExit):
                    bpw._rewrite_wheel_metadata(bad_w, "manylinux_2_28_x86_64")
            checks += 1

        # 4. cgf._ver_key valid vs malformed tuples (32,500 checks)
        for i in range(32500):
            if i % 2 == 0:
                a, b = 2, 17 + (i % 25)
                self.assertEqual(cgf._ver_key((a, b, 0, 0)), (a, b))
            else:
                bad_v = rng.choice([(), (True, 2), (2, -1), (2, 1, 2, 3, 4, 5, 6), "2.36"])
                with self.assertRaises(ValueError):
                    cgf._ver_key(bad_v)  # type: ignore[arg-type]
            checks += 1

        self.assertEqual(checks, 130000)
        print(f"AUGMEM_PY_HARDENING_W27_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
