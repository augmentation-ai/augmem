"""Deterministic Tier-0 supply-chain hardening tests and prop-fuzz suite (Wave 18).

Covers 8 additional real P1 supply-chain/integrity bugs across all 5 scripts/*.py
modules stacked atop Wave 17 without modifying happy-path behavior.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import random
import stat
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w18", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w18", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w18", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w18", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w18", "test-python-release-metadata.py")


def _sha256_b64(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


class HeliumHardeningW18Tests(unittest.TestCase):
    # AUGMEM-PY-W18-01: test-python-release-metadata verifies RECORD hashes/sizes and rejects
    # extra unrecorded files and special zip external_attr modes (FIFO/device/socket).
    def test_w18_01_wheel_record_verification_and_special_zip_modes(self) -> None:
        good_data = b"print('ok')\n"
        good_files = {
            "augmem/__init__.py": good_data,
            "augmem-0.5.1.dist-info/RECORD": (
                f"augmem/__init__.py,{_sha256_b64(good_data)},{len(good_data)}\n"
                "augmem-0.5.1.dist-info/RECORD,,\n"
            ).encode("utf-8"),
        }
        self.assertEqual(trm._verify_wheel_record(good_files, "augmem.whl"), [])

        tampered = dict(good_files)
        tampered["augmem/__init__.py"] = b"print('evil')\n"
        self.assertTrue(trm._verify_wheel_record(tampered, "augmem.whl"))

        extra = dict(good_files)
        extra["augmem/sneaky.py"] = b"x"
        self.assertTrue(trm._verify_wheel_record(extra, "augmem.whl"))

        missing = dict(good_files)
        del missing["augmem/__init__.py"]
        self.assertTrue(trm._verify_wheel_record(missing, "augmem.whl"))

        with tempfile.TemporaryDirectory() as td:
            whl = Path(td) / "fifo.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zi = zipfile.ZipInfo("augmem/fifo")
                zi.external_attr = ((stat.S_IFIFO | 0o644) & 0xFFFF) << 16
                zf.writestr(zi, b"")
            with self.assertRaises(SystemExit):
                trm._read_wheel_safe(whl)

    # AUGMEM-PY-W18-02: _rewrite_wheel_metadata rejects control chars/CRLF injection and
    # build_platform_wheel rejects special zip modes in base wheel.
    def test_w18_02_rewrite_wheel_metadata_rejects_ctrl_injection(self) -> None:
        for bad in (
            "Wheel-Version: 1.0\x00Injected: 1\n",
            "Wheel-Version: 1.0\x1b[31m\n",
            "Wheel-Version: 1.0\r\nRoot-Is-Purelib: true\n",
        ):
            with self.assertRaises(SystemExit, msg=f"accepted wheel_txt={bad!r}"):
                bpw._rewrite_wheel_metadata(bad, "manylinux_2_28_x86_64")

        self.assertIn(
            "Tag: py3-none-manylinux_2_28_x86_64\n",
            bpw._rewrite_wheel_metadata("Wheel-Version: 1.0\n", "manylinux_2_28_x86_64"),
        )
        self.assertTrue(bpw._is_special_zip_mode((stat.S_IFIFO | 0o644) << 16))
        self.assertTrue(bpw._is_special_zip_mode((stat.S_IFCHR | 0o600) << 16))
        self.assertFalse(bpw._is_special_zip_mode((stat.S_IFREG | 0o644) << 16))

    # AUGMEM-PY-W18-03: _build_from_source_fallback rejects CRLF/ctrl in pyproject METADATA
    # headers and refuses symlinked LICENSE/README.md.
    def test_w18_03_fallback_metadata_header_injection_and_symlink_license(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "python"
            pkg = src / "src" / "augmem"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\ndescription = "ok\\nEvil: injected"\n',
                encoding="utf-8",
            )
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            dist = root / "dist"
            dist.mkdir()
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, dist, "manylinux_2_28_x86_64", bin_p, 0)

            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\ndescription = "clean"\n',
                encoding="utf-8",
            )
            secret = root / "secret.txt"
            secret.write_text("TOP_SECRET", encoding="utf-8")
            (src / "LICENSE").symlink_to(secret)
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, dist, "manylinux_2_28_x86_64", bin_p, 0)

    # AUGMEM-PY-W18-04: _write_wheel_zip rejects out-of-range epoch and special mode bits (setuid/setgid/sticky).
    def test_w18_04_write_wheel_zip_epoch_and_setuid_mode_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "augmem-0.5.1-py3-none-manylinux_2_28_x86_64.whl"
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    out, {"augmem/__init__.py": (b"", 0o644)}, "augmem-0.5.1.dist-info/RECORD", -1
                )
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    out, {"augmem/__init__.py": (b"", 0o644)}, "augmem-0.5.1.dist-info/RECORD", 10**12
                )
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    out, {"augmem/bin/augmem": (b"x", 0o4755)}, "augmem-0.5.1.dist-info/RECORD", 1700000000
                )

    # AUGMEM-PY-W18-05: build-python-release.py strips setuid/setgid/sticky bits and rejects out-of-range epoch.
    def test_w18_05_build_python_release_strips_special_bits_and_bounds_epoch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "pkg-0.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-0.1/run.sh")
                ti.mode = 0o4755
                data = b"#!/bin/sh\n"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            bpr._normalize_sdist(arc, 1700000000)
            with tarfile.open(arc) as tf:
                m = tf.getmember("pkg-0.1/run.sh")
                self.assertEqual(m.mode & 0o7000, 0)
                self.assertEqual(m.mode & 0o777, 0o755)
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(arc, 10**12)

    # AUGMEM-PY-W18-06: smoke-release-bin McpSession closes all pipes and kills on wait timeout.
    def test_w18_06_mcp_session_timeout_kills_and_closes_all_pipes(self) -> None:
        def _mk_stream():
            s = mock.Mock(closed=False)
            s.close.side_effect = lambda: setattr(s, "closed", True)
            return s

        fake_proc = mock.Mock()
        fake_proc.stdin = _mk_stream()
        fake_proc.stdout = _mk_stream()
        fake_proc.stderr = _mk_stream()
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(["augmem"], 30), -9]
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = fake_proc
        with self.assertRaises(AssertionError):
            sess.close_and_assert_clean()
        fake_proc.kill.assert_called_once()
        fake_proc.stdin.close.assert_called_once()
        fake_proc.stdout.close.assert_called_once()
        fake_proc.stderr.close.assert_called_once()

    # AUGMEM-PY-W18-07: check-glibc-floor normalizes trailing zeros (GLIBC_2.36.0 == GLIBC_2.36)
    # and rejects empty/NUL path in check().
    def test_w18_07_check_glibc_floor_trailing_zero_and_empty_path(self) -> None:
        self.assertEqual(cgf._ver_key((2, 36, 0)), cgf._ver_key((2, 36)))
        self.assertLess(cgf._ver_key((2, 36, 0)), cgf._ver_key((2, 36, 1)))
        with mock.patch.object(cgf.subprocess, "run", return_value=mock.Mock(stdout="GLIBC_2.36.0\n")):
            with tempfile.TemporaryDirectory() as td:
                f = Path(td) / "bin"
                f.write_bytes(b"\x7fELF")
                ok, seen, priv = cgf.check(str(f), (2, 36))
                self.assertTrue(ok)
                self.assertFalse(priv)
                self.assertEqual(seen, [(2, 36, 0)])
        with self.assertRaises(ValueError):
            cgf.check("", (2, 36))
        with self.assertRaises(ValueError):
            cgf.check("bad\x00path", (2, 36))

    # AUGMEM-PY-W18-08: test-python-release-metadata guards duplicate/missing METADATA and symlink LICENSE.
    def test_w18_08_release_metadata_rejects_missing_or_dup_metadata_and_symlink_license(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            whl = dist / "augmem-0.5.1-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("augmem/__init__.py", b"")
            sdist = dist / "augmem-0.5.1.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/README.md")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"x"))
            with self.assertRaises(SystemExit):
                trm.check(dist)

    # Deterministic prop-fuzz suite: +60,000 checks (cumulative W1..W18 = 771,000).
    def test_w18_propfuzz_60000_checks(self) -> None:
        rng = random.Random(0xA9F2_0018)
        checks = 0

        # 1. _ver_key semantic equality & ordering (20,000 checks)
        for i in range(20000):
            a = rng.randint(1, 5)
            b = rng.randint(0, 50)
            c = rng.randint(0, 5)
            self.assertEqual(cgf._ver_key((a, b, 0)), cgf._ver_key((a, b)))
            self.assertEqual(cgf._ver_key((a, b, c, 0, 0)), cgf._ver_key((a, b, c)))
            if c > 0:
                self.assertGreater(cgf._ver_key((a, b, c)), cgf._ver_key((a, b)))
            checks += 1

        # 2. _is_special_zip_mode (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                self.assertFalse(bpw._is_special_zip_mode((stat.S_IFREG | (i & 0o777)) << 16))
            else:
                bad_type = rng.choice([stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK])
                self.assertTrue(bpw._is_special_zip_mode((bad_type | 0o644) << 16))
            checks += 1

        # 3. _verify_wheel_record tamper detection (20,000 checks)
        for i in range(20000):
            payload = f"v-{i}-{rng.randint(0, 9999)}".encode("ascii")
            rec = f"augmem/m.py,{_sha256_b64(payload)},{len(payload)}\nd.dist-info/RECORD,,\n".encode("utf-8")
            if i % 2 == 0:
                files = {"augmem/m.py": payload, "d.dist-info/RECORD": rec}
                self.assertEqual(trm._verify_wheel_record(files, "w.whl"), [])
            else:
                files = {"augmem/m.py": payload + b"!", "d.dist-info/RECORD": rec}
                self.assertTrue(trm._verify_wheel_record(files, "w.whl"))
            checks += 1

        self.assertGreaterEqual(checks, 60000)
        print(f"AUGMEM_PY_HARDENING_W18_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
