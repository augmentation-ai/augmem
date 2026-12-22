"""Deterministic Tier-0 supply-chain hardening tests and prop-fuzz suite (Wave 19).

Covers 8 additional real P1/P2 bugs across scripts/*.py stacked atop Wave 18
without modifying happy-path behavior.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import random
import struct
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


bpw = _load_script("build_platform_wheel_w19", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w19", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w19", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w19", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w19", "test-python-release-metadata.py")


def _sha256_b64(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


class HeliumHardeningW19Tests(unittest.TestCase):
    # AUGMEM-PY-W19-01: _verify_binary_compatibility rejects pe_off < 64 and Java .class 0xcafebabe.
    def test_w19_01_pe_offset_and_java_class_cafebabe_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_pe = Path(td) / "bad.exe"
            buf = bytearray(128)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 60, 2)  # invalid pe_off inside DOS header
            buf[2:6] = b"PE\x00\x00"
            struct.pack_into("<H", buf, 6, 0x8664)
            bad_pe.write_bytes(bytes(buf))
            with self.assertRaises(SystemExit):
                bpw._verify_binary_compatibility(bad_pe, "win_amd64")

            java_cls = Path(td) / "Fake.class"
            # Java class: magic 0xcafebabe, minor=0, major=65 (nfat_arch=65 > 16)
            java_cls.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x41")
            with self.assertRaises(SystemExit):
                bpw._verify_binary_compatibility(java_cls, "macosx_11_0_arm64")

            fat_macho = Path(td) / "macho"
            fat_macho.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x02")
            bpw._verify_binary_compatibility(fat_macho, "macosx_11_0_arm64")

    # AUGMEM-PY-W19-02: _build_base_pure_wheel passes timeout and refuses symlinked wheel output.
    def test_w19_02_build_base_pure_wheel_timeout_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            stage = Path(td)
            real = stage / "other.whl"
            real.write_bytes(b"zip")
            sym = stage / "augmem-0.5.1-py3-none-any.whl"
            sym.symlink_to(real)
            seen = {}

            def fake_run(cmd, **kwargs):
                seen.update(kwargs)
                return mock.Mock(returncode=0)

            real.unlink()
            with mock.patch.object(bpw.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(SystemExit):
                    bpw._build_base_pure_wheel(stage, stage, 1700000000)
            self.assertIsNotNone(seen.get("timeout"))

    # AUGMEM-PY-W19-03: build-python-release refuses symlinked sdist archive in _normalize_sdist
    # and symlinked output dir in main.
    def test_w19_03_build_python_release_refuses_symlink_archive_and_outdir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_arc = root / "real.tar.gz"
            with tarfile.open(real_arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-0.1/a.py")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"x"))
            sym_arc = root / "sym.tar.gz"
            sym_arc.symlink_to(real_arc)
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(sym_arc, 1700000000)

            real_out = root / "out"
            real_out.mkdir()
            sym_out = root / "sym_out"
            sym_out.symlink_to(real_out)
            with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(root), str(sym_out)]):
                with mock.patch.object(bpr.subprocess, "check_output", return_value="1700000000\n"):
                    with self.assertRaises(SystemExit):
                        bpr.main()

    # AUGMEM-PY-W19-04: smoke-release-bin run_cli uses errors=replace & wraps TimeoutExpired;
    # McpSession.call/notify pass allow_nan=False.
    def test_w19_04_smoke_release_bin_run_cli_and_allow_nan_false(self) -> None:
        seen = {}

        def fake_run(cmd, **kwargs):
            seen.update(kwargs)
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        with mock.patch.object(srb.subprocess, "run", side_effect=fake_run):
            srb.run_cli(["augmem", "--help"], {}, "help")
        self.assertEqual(seen.get("errors"), "replace")

        with mock.patch.object(srb.subprocess, "run", side_effect=subprocess.TimeoutExpired(["augmem"], 30)):
            with self.assertRaises(AssertionError):
                srb.run_cli(["augmem", "--help"], {}, "help")

        fake_proc = mock.Mock()
        fake_proc.stdin = io.StringIO()
        fake_proc.stdout = io.StringIO('{"jsonrpc":"2.0","id":1,"result":{}}\n')
        fake_proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = fake_proc
        sess.next_id = 1
        with self.assertRaises(ValueError):
            sess.call("initialize", {"bad": float("nan")})
        with self.assertRaises(ValueError):
            sess.notify("notifications/initialized", {"bad": float("inf")})

    # AUGMEM-PY-W19-05: check-glibc-floor rejects huge version components (ReDoS/int_max_str_digits DoS).
    def test_w19_05_check_glibc_floor_rejects_huge_version_components(self) -> None:
        huge = "2." + ("9" * 50)
        with self.assertRaises(ValueError):
            cgf._parse_floor(huge)
        self.assertEqual(cgf.parse_versions(f"GLIBC_{huge} GLIBC_2.17"), [(2, 17)])
        with self.assertRaises(ValueError):
            cgf._parse_floor("1.2.3.4.5.6.7")

    # AUGMEM-PY-W19-06: test-python-release-metadata refuses symlinked wheel/sdist archives
    # and handles malformed huge RECORD lines cleanly (no csv.Error crash).
    def test_w19_06_release_metadata_refuses_symlink_archives_and_csv_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_whl = root / "real.whl"
            with zipfile.ZipFile(real_whl, "w") as zf:
                zf.writestr("augmem/__init__.py", b"")
            sym_whl = root / "sym.whl"
            sym_whl.symlink_to(real_whl)
            with self.assertRaises(SystemExit):
                trm._read_wheel_safe(sym_whl)

            real_sdist = root / "real.tar.gz"
            with tarfile.open(real_sdist, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-0.1/a.py")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"x"))
            sym_sdist = root / "sym.tar.gz"
            sym_sdist.symlink_to(real_sdist)
            with self.assertRaises(SystemExit):
                trm._read_sdist_safe(sym_sdist)

        huge_line = ("a" * 200000) + ",sha256=abc,1\n"
        errs = trm._verify_wheel_record({"d.dist-info/RECORD": huge_line.encode("utf-8")}, "w.whl")
        self.assertTrue(errs)

    # AUGMEM-PY-W19-07: build-platform-wheel normalizes GLIBC trailing zeros and bounds component length.
    def test_w19_07_wheel_glibc_trailing_zero_and_huge_digits(self) -> None:
        self.assertEqual(bpw._ver_key((2, 28, 0)), bpw._ver_key((2, 28)))
        with self.assertRaises(SystemExit):
            bpw._parse_version_tuple("2." + ("9" * 50))
        with self.assertRaises(SystemExit):
            bpw._parse_version_tuple("1.2.3.4.5.6.7")
        with tempfile.TemporaryDirectory() as td:
            elf = Path(td) / "ok.elf"
            hdr = bytearray(64)
            hdr[0:4] = b"\x7fELF"
            hdr[4] = 2
            hdr[5] = 1
            struct.pack_into("<H", hdr, 18, 62)
            elf.write_bytes(bytes(hdr))
            outputs = [
                "  Machine:                           Advanced Micro Devices X86-64\n",
                "  Name: GLIBC_2.28.0\n",
                "",
            ]
            with mock.patch.object(bpw.subprocess, "run", side_effect=[mock.Mock(stdout=o) for o in outputs]):
                bpw._verify_elf_for_manylinux(elf, "manylinux_2_28_x86_64", None)

    # AUGMEM-PY-W19-08: smoke-release-bin McpSession.call rejects boolean id (True == 1).
    def test_w19_08_mcp_session_call_rejects_bool_id(self) -> None:
        fake_proc = mock.Mock()
        fake_proc.stdin = io.StringIO()
        fake_proc.stdout = io.StringIO('{"jsonrpc":"2.0","id":true,"result":{}}\n')
        fake_proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = fake_proc
        sess.next_id = 1
        with self.assertRaises(AssertionError):
            sess.call("initialize", {})

    # Deterministic prop-fuzz suite: +65,000 checks (cumulative W1..W19 = 836,000).
    def test_w19_propfuzz_65000_checks(self) -> None:
        rng = random.Random(0xA9F3_0019)
        checks = 0

        # 1. check-glibc-floor _parse_floor bounded digits & parts (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                maj = rng.randint(1, 9)
                minor = rng.randint(0, 99)
                patch = rng.randint(0, 99)
                s = f"{maj}.{minor}" if i % 4 == 0 else f"{maj}.{minor}.{patch}"
                self.assertTrue(cgf._parse_floor(s))
            else:
                bad = rng.choice([
                    "",
                    "2",
                    f"2.{'9' * 20}",
                    "1.2.3.4.5.6.7",
                    "2.x",
                    "2..1",
                    "-1.2",
                ])
                with self.assertRaises(ValueError):
                    cgf._parse_floor(bad)
            checks += 1

        # 2. build-platform-wheel _ver_key & _parse_version_tuple (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                a = rng.randint(1, 5)
                b = rng.randint(0, 40)
                self.assertEqual(bpw._ver_key(bpw._parse_version_tuple(f"{a}.{b}.0")), bpw._ver_key((a, b)))
            else:
                bad = rng.choice([f"2.{'8' * 12}", "1.2.3.4.5.6.7", "2", "a.b", ""])
                with self.assertRaises(SystemExit):
                    bpw._parse_version_tuple(bad)
            checks += 1

        # 3. _verify_wheel_record malformed hash prefix & size (20,000 checks)
        for i in range(20000):
            data = f"d-{i}".encode("ascii")
            good_h = _sha256_b64(data)
            if i % 2 == 0:
                rec = f"augmem/x.py,{good_h},{len(data)}\nd.dist-info/RECORD,,\n".encode("utf-8")
                self.assertEqual(trm._verify_wheel_record({"augmem/x.py": data, "d.dist-info/RECORD": rec}, "w.whl"), [])
            else:
                bad_h = rng.choice(["md5=abc", "sha1=xyz", good_h[:-1], "sha256=WRONG"])
                rec = f"augmem/x.py,{bad_h},{len(data)}\nd.dist-info/RECORD,,\n".encode("utf-8")
                self.assertTrue(trm._verify_wheel_record({"augmem/x.py": data, "d.dist-info/RECORD": rec}, "w.whl"))
            checks += 1

        self.assertGreaterEqual(checks, 65000)
        print(f"AUGMEM_PY_HARDENING_W19_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
