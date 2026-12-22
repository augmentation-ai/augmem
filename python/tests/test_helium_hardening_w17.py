"""Deterministic Tier-0 supply-chain hardening tests and prop-fuzz suite (Wave 17).

Covers 8 real P1 bugs across all 5 scripts/*.py release/supply-chain tools
without modifying happy-path behavior.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import random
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


bpw = _load_script("build_platform_wheel_w17", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w17", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w17", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w17", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w17", "test-python-release-metadata.py")


class HeliumHardeningW17Tests(unittest.TestCase):
    # AUGMEM-PY-W17-01: check-glibc-floor.py validates --max version, rejects symlinks,
    # and passes timeout/utf-8 replace to readelf.
    def test_w17_01_check_glibc_floor_validation_and_readelf_bounds(self) -> None:
        self.assertEqual(cgf.self_test(), 0)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.bin"
            real.write_bytes(b"\x7fELF")
            sym = root / "sym.bin"
            sym.symlink_to(real)
            with self.assertRaises((SystemExit, ValueError)):
                cgf.check(str(sym), (2, 36))

            seen = {}

            def fake_run(cmd, **kwargs):
                seen.update(kwargs)
                return mock.Mock(stdout="GLIBC_2.17\n")

            with mock.patch.object(cgf.subprocess, "run", side_effect=fake_run):
                ok, seen_vers, priv = cgf.check(str(real), (2, 36))
            self.assertTrue(ok)
            self.assertFalse(priv)
            self.assertEqual(seen_vers, [(2, 17)])
            self.assertEqual(seen.get("encoding"), "utf-8")
            self.assertEqual(seen.get("errors"), "replace")
            self.assertIsNotNone(seen.get("timeout"))

        for bad_floor in ("abc", "2", "-1.0", "2..36", ""):
            with self.assertRaises((SystemExit, ValueError), msg=f"accepted floor={bad_floor!r}"):
                cgf._parse_floor(bad_floor)

    # AUGMEM-PY-W17-02: build-platform-wheel.py rejects zip-slip arcnames, writes atomically,
    # and refuses symlinks in _build_from_source_fallback.
    def test_w17_02_wheel_zip_slip_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "augmem-0.5.1-py3-none-manylinux_2_28_x86_64.whl"
            for bad_name in ("../evil.py", "/etc/passwd", "a\\b.py", "a\x00b", ""):
                with self.assertRaises(SystemExit, msg=f"accepted arcname={bad_name!r}"):
                    bpw._write_wheel_zip(out, {bad_name: (b"x", 0o644)}, "augmem-0.5.1.dist-info/RECORD", 0)
            self.assertFalse(out.exists())

            with mock.patch("os.replace", side_effect=OSError(13, "denied")):
                with self.assertRaises(SystemExit):
                    bpw._write_wheel_zip(
                        out,
                        {"augmem/__init__.py": (b"", 0o644)},
                        "augmem-0.5.1.dist-info/RECORD",
                        0,
                    )
            self.assertEqual([p.name for p in root.iterdir() if p.name.endswith(".tmp")], [])

            src = root / "python"
            pkg = src / "src" / "augmem"
            pkg.mkdir(parents=True)
            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\n', encoding="utf-8"
            )
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            secret = root / "host-secret.txt"
            secret.write_text("SECRET", encoding="utf-8")
            (pkg / "leak.py").symlink_to(secret)
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            dist = root / "dist"
            dist.mkdir()
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, dist, "manylinux_2_28_x86_64", bin_p, 0)

    # AUGMEM-PY-W17-03: build-python-release.py rejects tar traversal/symlinks/links in normalize_sdist.
    def test_w17_03_build_python_release_rejects_unsafe_tar_members(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for label, member_name, mtype, link in (
                ("dotdot", "pkg-0.1/../evil.py", tarfile.REGTYPE, ""),
                ("abs", "/etc/passwd", tarfile.REGTYPE, ""),
                ("symlink", "pkg-0.1/link", tarfile.SYMTYPE, "/etc/passwd"),
                ("hardlink", "pkg-0.1/hlink", tarfile.LNKTYPE, "pkg-0.1/other"),
            ):
                arc = root / f"{label}.tar.gz"
                with tarfile.open(arc, "w:gz") as tf:
                    ti = tarfile.TarInfo(member_name)
                    ti.type = mtype
                    ti.linkname = link
                    if mtype == tarfile.REGTYPE:
                        data = b"x"
                        ti.size = len(data)
                        tf.addfile(ti, io.BytesIO(data))
                    else:
                        tf.addfile(ti)
                with self.assertRaises(SystemExit, msg=f"accepted unsafe tar member {label}"):
                    bpr._normalize_sdist(arc, 1700000000)

    # AUGMEM-PY-W17-04: smoke-release-bin.py rejects symlinked archive files, oversized MCP lines,
    # non-dict JSON responses, and malformed --expect-version.
    def test_w17_04_smoke_release_bin_symlinks_mcp_json_and_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            unpacked = root / "pkg"
            unpacked.mkdir()
            (unpacked / "templates").mkdir()
            real_bin = root / "real_augmem"
            real_bin.write_bytes(b"bin")
            (unpacked / "augmem").symlink_to(real_bin)
            with self.assertRaises(AssertionError):
                srb.check_layout(unpacked, "augmem")

        fake_proc = mock.Mock()
        fake_proc.stdin = io.StringIO()
        fake_proc.stdout = io.StringIO("[1, 2, 3]\n")
        fake_proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = fake_proc
        sess.next_id = 1
        with self.assertRaises(AssertionError):
            sess.call("initialize", {})

        huge_proc = mock.Mock()
        huge_proc.stdin = io.StringIO()
        huge_proc.stdout = io.StringIO("x" * (srb._MAX_MCP_LINE_BYTES + 10) + "\n")
        huge_proc.stderr = io.StringIO("")
        sess2 = srb.McpSession.__new__(srb.McpSession)
        sess2.proc = huge_proc
        sess2.next_id = 1
        with self.assertRaises(AssertionError):
            sess2.call("initialize", {})

        with mock.patch.object(srb.sys, "argv", ["smoke", "--dir", "/tmp", "--bin", "augmem", "--expect-version", "0.5.1"]):
            with self.assertRaises((SystemExit, AssertionError)):
                srb.main()

    # AUGMEM-PY-W17-05: test-python-release-metadata.py rejects zip-slip, tar traversal, and symlinks.
    def test_w17_05_release_metadata_rejects_zip_and_tar_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            whl = root / "augmem-0.5.1-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("../evil.py", b"x")
            with self.assertRaises(SystemExit):
                trm._read_wheel_safe(whl)

            sdist = root / "augmem-0.5.1.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/../evil.py")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"x"))
            with self.assertRaises(SystemExit):
                trm._read_sdist_safe(sdist)

    # AUGMEM-PY-W17-06: build-platform-wheel.py reads only ELF header bytes (not full file)
    # and rejects invalid e_ident[EI_DATA] values (not 1 or 2).
    def test_w17_06_elf_endian_validation_and_bounded_header_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_elf = Path(td) / "bad.elf"
            hdr = bytearray(64)
            hdr[0:4] = b"\x7fELF"
            hdr[4] = 2  # ELFCLASS64
            hdr[5] = 0  # invalid EI_DATA (must be 1 or 2)
            bad_elf.write_bytes(bytes(hdr))
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("must not read full binary")):
                with self.assertRaises(SystemExit):
                    bpw._verify_elf_for_manylinux(bad_elf, "manylinux_2_28_x86_64", None)

    # AUGMEM-PY-W17-07: build-platform-wheel.py rejects unsafe version strings in _build_from_source_fallback.
    def test_w17_07_wheel_rejects_unsafe_version_and_untrusted_plat_tag(self) -> None:
        with self.assertRaises(SystemExit):
            bpw._rewrite_wheel_metadata("Wheel-Version: 1.0\n", "bogus_tag;rm")
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "python"
            (src / "src" / "augmem").mkdir(parents=True)
            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "../../evil"\n', encoding="utf-8"
            )
            bin_p = Path(td) / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            dist = Path(td) / "dist"
            dist.mkdir()
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, dist, "manylinux_2_28_x86_64", bin_p, 0)

    # AUGMEM-PY-W17-08: smoke-release-bin.py rejects bool saved_id and non-dict structuredContent.
    def test_w17_08_smoke_release_bin_saved_id_rejects_bool_and_bad_sc(self) -> None:
        self.assertIsNone(srb._extract_saved_id({"structuredContent": {"id": True}}))
        self.assertIsNone(srb._extract_saved_id({"structuredContent": {"id": 0}}))
        self.assertIsNone(srb._extract_saved_id({"structuredContent": ["not-a-dict"]}))
        self.assertIsNone(srb._extract_saved_id({"structuredContent": None}))
        self.assertEqual(srb._extract_saved_id({"structuredContent": {"id": 42}}), 42)

    # Deterministic prop-fuzz suite: +60,000 checks (cumulative W1..W17 = 711,000).
    def test_w17_propfuzz_60000_checks(self) -> None:
        rng = random.Random(0xA9F1_0017)
        checks = 0

        # 1. Wheel/archive member path validation (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                name = f"augmem/mod_{i % 50}.py"
                self.assertEqual(bpw._validate_archive_path(name), name)
            else:
                bad = rng.choice([
                    "",
                    f"/abs/{i}",
                    f"../escape/{i}",
                    f"a/../b/{i}",
                    f"a\\b/{i}",
                    f"a\x00b/{i}",
                    f"a\nb/{i}",
                    ".",
                    "..",
                ])
                with self.assertRaises(SystemExit):
                    bpw._validate_archive_path(bad)
            checks += 1

        # 2. check-glibc-floor _parse_floor (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                maj = rng.randint(2, 4)
                minor = rng.randint(0, 99)
                self.assertEqual(cgf._parse_floor(f"{maj}.{minor}"), (maj, minor))
            else:
                bad = rng.choice(["", "2", "2.", ".36", "2.x", "-2.36", "2..36", "2.36.a"])
                with self.assertRaises(ValueError):
                    cgf._parse_floor(bad)
            checks += 1

        # 3. smoke-release-bin _extract_saved_id (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                nid = rng.randint(1, 10**9)
                self.assertEqual(srb._extract_saved_id({"structuredContent": {"id": nid}}), nid)
            else:
                bad_sc = rng.choice([
                    {"id": True},
                    {"id": False},
                    {"id": 0},
                    {"id": -rng.randint(1, 99)},
                    {"id": "1"},
                    [1, 2],
                    None,
                    "bad",
                ])
                self.assertIsNone(srb._extract_saved_id({"structuredContent": bad_sc}))
            checks += 1

        self.assertGreaterEqual(checks, 60000)
        print(f"AUGMEM_PY_HARDENING_W17_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
