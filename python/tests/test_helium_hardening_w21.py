"""Deterministic Tier-0 SDK and supply-chain hardening tests and prop-fuzz suite (Wave 21).

Covers 8 additional real P1/P2 bugs across src/augmem/client.py and scripts/*.py
stacked atop Wave 20 without modifying happy-path behavior.
Pushes cumulative Track 9 prop-fuzz checks past 1,000,000 (+100,000 checks).
"""
from __future__ import annotations

import importlib.util
import io
import random
import struct
import subprocess
import tempfile
import unittest
from email.parser import BytesParser
from pathlib import Path
from unittest import mock

from augmem import client as ac

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w21", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w21", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w21", "check-glibc-floor.py")
trm = _load_script("test_python_release_metadata_w21", "test-python-release-metadata.py")


class HeliumHardeningW21Tests(unittest.TestCase):
    # AUGMEM-PY-W21-01: Memory._wait_ready() rejects truthy non-bool 'alive' values (e.g. "false", 1).
    def test_w21_01_wait_ready_requires_boolean_true_alive(self) -> None:
        for bad_alive in ("false", "true", 1, [True], {"ok": True}):
            mem = ac.Memory.__new__(ac.Memory)
            mem._proc = None
            mem._stderr = None
            mem._auth_token = None
            with mock.patch.object(mem, "_request", return_value={"alive": bad_alive}):
                with self.assertRaises(ac.EngineError, msg=f"accepted alive={bad_alive!r}"):
                    mem._wait_ready(ac.time.monotonic() + 1.0)

        mem = ac.Memory.__new__(ac.Memory)
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        with mock.patch.object(mem, "_request", return_value={"alive": True}):
            mem._wait_ready(ac.time.monotonic() + 1.0)

    # AUGMEM-PY-W21-02: Memory.__init__ validates explicit auth_token_file even when auth_token is set,
    # and cleans up port_dir + stderr if subprocess.Popen raises ValueError.
    def test_w21_02_memory_init_validates_auth_token_file_and_popen_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            with self.assertRaises(ac.EngineError):
                ac.Memory(
                    store=str(store),
                    binary="/bin/true",
                    auth_token="tok-ok",
                    auth_token_file="bad\x00path",
                )

            closed = {"called": False}

            def _fake_popen(*args, **kwargs):
                raise ValueError("embedded null byte")

            orig_close = ac.Memory.close

            def _spy_close(self):
                closed["called"] = True
                return orig_close(self)

            with mock.patch.object(ac, "_ensure_profile", return_value={}):
                with mock.patch.object(ac, "_bootstrap_store"):
                    with mock.patch.object(ac, "_supports_port_file", return_value=True):
                        with mock.patch.object(ac.subprocess, "Popen", side_effect=_fake_popen):
                            with mock.patch.object(ac.Memory, "close", _spy_close):
                                with self.assertRaises(ac.EngineError):
                                    ac.Memory(
                                        store=str(store),
                                        binary="/bin/true",
                                        auth_token="tok-ok",
                                    )
            self.assertTrue(closed["called"])

    # AUGMEM-PY-W21-03: Memory.__init__ rejects empty/ctrl/NUL/non-string explicit binary up front.
    def test_w21_03_memory_init_validates_explicit_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            meta = Path(str(store) + ".augmem")
            for bad_bin in ("", "   ", "aug\x00mem", "aug\nmem", "aug\ud800mem", 123):
                with self.assertRaises(ac.EngineError, msg=f"accepted binary={bad_bin!r}"):
                    ac.Memory(store=str(store), binary=bad_bin)  # type: ignore[arg-type]
                self.assertFalse(meta.exists())

    # AUGMEM-PY-W21-04: check-glibc-floor separates readelf -V and --dyn-syms with newline so
    # adjacent tokens cannot splice and hide GLIBC_2.39 or GLIBC_PRIVATE.
    def test_w21_04_check_glibc_floor_newline_separates_readelf_sections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            elf = Path(td) / "splice.elf"
            elf.write_bytes(b"\x7fELF")
            # No trailing newline on -V output; without "\n", tokens splice together.
            with mock.patch.object(
                cgf,
                "readelf",
                side_effect=["GLIBC_2.17", "GLIBC_2.39"],
            ):
                ok, seen, priv = cgf.check(str(elf), (2, 36))
            self.assertFalse(ok)
            self.assertEqual(seen, [(2, 17), (2, 39)])
            self.assertFalse(priv)

            with mock.patch.object(
                cgf,
                "readelf",
                side_effect=["GLIBC_2.17", "GLIBC_PRIVATE"],
            ):
                ok2, _seen2, priv2 = cgf.check(str(elf), (2, 36))
            self.assertFalse(ok2)
            self.assertTrue(priv2)

    # AUGMEM-PY-W21-05: build-platform-wheel bounds GLIBC_TAG_RE, checks EI_CLASS, and joins
    # readelf -V and --dyn-syms with a newline.
    def test_w21_05_wheel_glibc_regex_bound_ei_class_and_newline_join(self) -> None:
        huge = "GLIBC_2." + ("9" * 40) + " GLIBC_2.17"
        matches = [m.group(1) for m in bpw.GLIBC_TAG_RE.finditer(huge)]
        self.assertEqual(matches, ["2.17"])

        with tempfile.TemporaryDirectory() as td:
            bad_cls = Path(td) / "badcls.elf"
            hdr = bytearray(64)
            hdr[0:4] = b"\x7fELF"
            hdr[4] = 9  # invalid EI_CLASS
            hdr[5] = 1
            struct.pack_into("<H", hdr, 18, 62)
            bad_cls.write_bytes(bytes(hdr))
            with self.assertRaises(SystemExit):
                bpw._verify_elf_for_manylinux(bad_cls, "manylinux_2_28_x86_64", None)

            good_elf = Path(td) / "splice.elf"
            hdr[4] = 2
            good_elf.write_bytes(bytes(hdr))
            outputs = [
                "  Machine:                           Advanced Micro Devices X86-64\n",
                "GLIBC_2.17",  # no trailing newline
                "GLIBC_2.39",
            ]
            with mock.patch.object(bpw.subprocess, "run", side_effect=[mock.Mock(stdout=o) for o in outputs]):
                with self.assertRaises(SystemExit):
                    bpw._verify_elf_for_manylinux(good_elf, "manylinux_2_28_x86_64", None)

    # AUGMEM-PY-W21-06: build-platform-wheel _write_wheel_zip refuses pre-existing symlink temp file
    # (without unlinking it) and refuses symlinked/directory out_wheel target.
    def test_w21_06_write_wheel_zip_refuses_symlink_tmp_and_out_wheel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "augmem-0.5.1-py3-none-manylinux_2_28_x86_64.whl"
            victim = root / "victim.txt"
            victim.write_text("KEEP_SAFE", encoding="utf-8")
            tmp_path = out.parent / f".{out.name}.{bpw.os.getpid()}.tmp"
            tmp_path.symlink_to(victim)

            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    out, {"augmem/__init__.py": (b"", 0o644)}, "augmem-0.5.1.dist-info/RECORD", 1700000000
                )
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_SAFE")
            self.assertTrue(tmp_path.is_symlink())
            tmp_path.unlink()

            sym_out = root / "sym.whl"
            sym_out.symlink_to(victim)
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    sym_out, {"augmem/__init__.py": (b"", 0o644)}, "augmem-0.5.1.dist-info/RECORD", 1700000000
                )
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_SAFE")

    # AUGMEM-PY-W21-07: build-python-release main() wraps malformed/timeout git show cleanly
    # and rejects non-digit/huge timestamps.
    def test_w21_07_build_python_release_git_epoch_errors_exit_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            for side_eff in (
                subprocess.TimeoutExpired(["git"], 30),
                "not-a-timestamp\n",
                ("9" * 5000) + "\n",
            ):
                with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(root), str(out)]):
                    if isinstance(side_eff, Exception):
                        with mock.patch.object(bpr.subprocess, "check_output", side_effect=side_eff):
                            with self.assertRaises(SystemExit):
                                bpr.main()
                    else:
                        with mock.patch.object(bpr.subprocess, "check_output", return_value=side_eff):
                            with self.assertRaises(SystemExit):
                                bpr.main()

    # AUGMEM-PY-W21-08: test-python-release-metadata checks wheel/sdist Metadata-Version, Name,
    # and Version presence and normalized parity.
    def test_w21_08_release_metadata_identity_parity(self) -> None:
        def _parse(txt: bytes):
            return BytesParser().parsebytes(txt, headersonly=True)

        w_ok = _parse(b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n\n")
        s_ok = _parse(b"Metadata-Version: 2.1\nName: AugMem\nVersion: 0.5.1\n\n")
        self.assertEqual(trm._check_meta_identity_parity(w_ok, s_ok, "w.whl", "s.tar.gz"), [])

        w_bad_ver = _parse(b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.2\n\n")
        self.assertTrue(trm._check_meta_identity_parity(w_bad_ver, s_ok, "w.whl", "s.tar.gz"))

        w_bad_name = _parse(b"Metadata-Version: 2.1\nName: other\nVersion: 0.5.1\n\n")
        self.assertTrue(trm._check_meta_identity_parity(w_bad_name, s_ok, "w.whl", "s.tar.gz"))

        w_missing = _parse(b"Metadata-Version: 2.1\nName: augmem\n\n")
        self.assertTrue(trm._check_meta_identity_parity(w_missing, s_ok, "w.whl", "s.tar.gz"))

        w_dup = _parse(b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\nVersion: 0.5.1\n\n")
        self.assertTrue(trm._check_meta_identity_parity(w_dup, s_ok, "w.whl", "s.tar.gz"))

    # Deterministic prop-fuzz suite: +100,000 checks (cumulative W1..W21 = 1,001,000).
    def test_w21_propfuzz_100000_checks(self) -> None:
        rng = random.Random(0xA9F5_0021)
        checks = 0

        # 1. _validate_binary_arg (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                val = f"/opt/bin/augmem_{rng.randint(0, 999)}"
                self.assertEqual(ac._validate_binary_arg(val), val)
            else:
                bad = rng.choice(["", "   ", "a\x00b", "a\rb", "a\nb", "a\ud800b", 42, None])
                with self.assertRaises(ac.EngineError):
                    ac._validate_binary_arg(bad)  # type: ignore[arg-type]
            checks += 1

        # 2. bpw.GLIBC_TAG_RE bounded match & safety (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                a = rng.randint(1, 5)
                b = rng.randint(0, 99)
                tok = f"GLIBC_{a}.{b}"
                self.assertEqual([m.group(1) for m in bpw.GLIBC_TAG_RE.finditer(tok)], [f"{a}.{b}"])
            else:
                bad = rng.choice([
                    f"GLIBC_2.{'9' * rng.randint(10, 30)}",
                    "GLIBC_1.2.3.4.5.6.7",
                    "GLIBC_2",
                    "GLIBCXX_3.4.30",
                ])
                self.assertEqual(list(bpw.GLIBC_TAG_RE.finditer(bad)), [])
            checks += 1

        # 3. _wait_ready boolean 'alive' contract (25,000 checks)
        mem = ac.Memory.__new__(ac.Memory)
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        for i in range(25000):
            if i % 2 == 0:
                with mock.patch.object(mem, "_request", return_value={"alive": True}):
                    mem._wait_ready(ac.time.monotonic() + 1.0)
            else:
                bad_v = rng.choice(["false", "true", 1, 2, [1], {"a": 1}])
                with mock.patch.object(mem, "_request", return_value={"alive": bad_v}):
                    with self.assertRaises(ac.EngineError):
                        mem._wait_ready(ac.time.monotonic() + 1.0)
            checks += 1

        # 4. trm._check_meta_identity_parity (25,000 checks)
        for i in range(25000):
            ver = f"{rng.randint(0, 3)}.{rng.randint(0, 9)}.{rng.randint(0, 9)}"
            if i % 2 == 0:
                w = BytesParser().parsebytes(
                    f"Metadata-Version: 2.1\nName: aug-mem\nVersion: {ver}\n\n".encode("ascii"),
                    headersonly=True,
                )
                s = BytesParser().parsebytes(
                    f"Metadata-Version: 2.1\nName: aug_mem\nVersion: {ver}\n\n".encode("ascii"),
                    headersonly=True,
                )
                self.assertEqual(trm._check_meta_identity_parity(w, s, "w.whl", "s.tar.gz"), [])
            else:
                w = BytesParser().parsebytes(
                    f"Metadata-Version: 2.1\nName: aug-mem\nVersion: {ver}\n\n".encode("ascii"),
                    headersonly=True,
                )
                s = BytesParser().parsebytes(
                    f"Metadata-Version: 2.1\nName: aug-mem\nVersion: {ver}.1\n\n".encode("ascii"),
                    headersonly=True,
                )
                self.assertTrue(trm._check_meta_identity_parity(w, s, "w.whl", "s.tar.gz"))
            checks += 1

        self.assertGreaterEqual(checks, 100000)
        print(f"AUGMEM_PY_HARDENING_W21_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
