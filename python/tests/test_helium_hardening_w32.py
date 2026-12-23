#!/usr/bin/env python3
"""Wave 32 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import importlib.util
import io
import os
import random
import sys
import tarfile
import tempfile
from pathlib import Path
from unittest import mock
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Hit, Memory, Record, TypedRecord  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w32", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w32", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w32", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w32", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w32", "test-python-release-metadata.py")


class HeliumHardeningW32Tests(unittest.TestCase):
    # AUGMEM-PY-W32-01: Memory.context() rejects retryable error dicts without context payload.
    def test_w32_01_context_rejects_retryable_error_payload(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {
            "retryable": True,
            "reason": "warming_up",
        }
        with self.assertRaises(EngineError):
            mem.context("deploy checklist", k=3)

    # AUGMEM-PY-W32-02: Memory() rejects specifying both store= and url= simultaneously.
    def test_w32_02_memory_init_rejects_both_store_and_url(self) -> None:
        with mock.patch.object(Memory, "_wait_ready", side_effect=RuntimeError("_wait_ready invoked")):
            with self.assertRaises(EngineError):
                Memory(store="/tmp/some-store", url="http://127.0.0.1:7500", startup_timeout=0.5)

    # AUGMEM-PY-W32-03: Hit, Record, and TypedRecord reject embedded NUL bytes in text/content/body.
    def test_w32_03_hit_record_typed_record_reject_nul_in_text_body(self) -> None:
        with self.assertRaises(EngineError):
            Hit(id=1, score=0.5, text="bad\x00hit", namespace="ns")
        with self.assertRaises(EngineError):
            Record(id=1, text="bad\x00text", namespace="ns")
        with self.assertRaises(EngineError):
            Record(id=1, text="", content="bad\x00content", namespace="ns")
        with self.assertRaises(EngineError):
            TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="bad\x00body")

    # AUGMEM-PY-W32-04: default_engine_env() rejects leading/trailing whitespace in models_dir and overrides.
    def test_w32_04_default_engine_env_rejects_untrimmed_whitespace(self) -> None:
        with self.assertRaises(EngineError):
            client.default_engine_env(" /tmp/models ")
        with mock.patch.dict(os.environ, {"AUGMEM_ENCODER": " nomic "}):
            with self.assertRaises(EngineError):
                client.default_engine_env("/tmp/models")

    # AUGMEM-PY-W32-05: _find_binary() skips symlinks returned by shutil.which().
    def test_w32_05_find_binary_skips_symlink_from_which(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "pkg"
            pkg.mkdir()
            fake_file = pkg / "client.py"
            fake_file.write_text("# stub\n", encoding="utf-8")
            real_bin = root / "real_augmem"
            real_bin.write_bytes(b"bin")
            real_bin.chmod(0o755)
            sym_bin = root / "sym_augmem"
            sym_bin.symlink_to(real_bin)
            orig_exec_reg = client._is_executable_regular
            with mock.patch.object(client, "__file__", str(fake_file)):
                with mock.patch.object(client.sys, "prefix", str(root / "no-venv")):
                    with mock.patch.object(
                        client,
                        "_is_executable_regular",
                        side_effect=lambda p: orig_exec_reg(p) if str(p).startswith(str(root)) else False,
                    ):
                        with mock.patch.dict(os.environ, {}, clear=True):
                            with mock.patch.object(client.shutil, "which", return_value=str(sym_bin)):
                                with self.assertRaises(EngineError):
                                    client._find_binary()

    # AUGMEM-PY-W32-06: build-platform-wheel _ver_key validates tuple arity, types, and range.
    def test_w32_06_wheel_ver_key_validation(self) -> None:
        self.assertEqual(bpw._ver_key((2, 28, 0)), (2, 28))
        for bad_ver in ((), (2,), (True, 28), (2, -1), (2, 100_000_000), (2, 3, 4, 5, 6, 7, 8)):
            with self.assertRaises(SystemExit, msg=f"bpw._ver_key accepted {bad_ver!r}"):
                bpw._ver_key(bad_ver)  # type: ignore[arg-type]

    # AUGMEM-PY-W32-07: build-python-release _normalize_sdist requires .tar.gz suffix and gzip compression.
    def test_w32_07_normalize_sdist_requires_tar_gz_and_gzip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plain_tar = root / "augmem-0.5.1.tar.gz"
            with tarfile.open(plain_tar, "w") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                data = b"Name: augmem\n"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(plain_tar, 1767225600)

            bad_suffix = root / "augmem-0.5.1.tgz"
            with tarfile.open(bad_suffix, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                data = b"Name: augmem\n"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(bad_suffix, 1767225600)

    # AUGMEM-PY-W32-08: test-python-release-metadata _validate_metadata_bytes rejects UTF-8 BOM and line-0 fold.
    def test_w32_08_validate_metadata_bytes_rejects_bom_and_leading_fold(self) -> None:
        trm._validate_metadata_bytes(b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n", "METADATA")
        for bad_bytes in (
            "\ufeffMetadata-Version: 2.1\nName: augmem\n".encode("utf-8"),
            b" Name: augmem\nVersion: 0.5.1\n",
            b"\tVersion: 0.5.1\nName: augmem\n",
        ):
            with self.assertRaises(SystemExit, msg=f"_validate_metadata_bytes accepted {bad_bytes!r}"):
                trm._validate_metadata_bytes(bad_bytes, "METADATA")

    # AUGMEM-PY-W32-09: smoke-release-bin rejects non-str readline response and leading-hyphen/space bin names.
    def test_w32_09_mcp_call_non_str_line_and_bin_name_hyphen(self) -> None:
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.next_id = 1
        fake_stdout = mock.Mock()
        fake_stdout.readline.return_value = b'{"jsonrpc":"2.0"}\n'
        sess.proc = mock.Mock(stdin=io.StringIO(), stdout=fake_stdout, stderr=io.StringIO("err"))
        with self.assertRaises(AssertionError):
            sess.call("initialize", {})
        for bad_bn in ("-augmem", "aug mem", "aug\tmem"):
            with self.assertRaises(AssertionError, msg=f"_validate_bin_name accepted {bad_bn!r}"):
                srb._validate_bin_name(bad_bn)

    # AUGMEM-PY-W32-10: check-glibc-floor _parse_floor rejects zero major and leading-zero components.
    def test_w32_10_parse_floor_rejects_zero_major_and_leading_zeros(self) -> None:
        self.assertEqual(cgf._parse_floor("2.0"), (2, 0))
        self.assertEqual(cgf._parse_floor("2.36"), (2, 36))
        for bad_fl in ("0.1", "0.36", "02.36", "2.036", "2.36.00"):
            with self.assertRaises(ValueError, msg=f"_parse_floor accepted {bad_fl!r}"):
                cgf._parse_floor(bad_fl)

    # Deterministic prop-fuzz suite: +175,000 checks (cumulative W1..W32 propfuzz = 2,511,000).
    def test_w32_propfuzz_175000_checks(self) -> None:
        rng = random.Random(0xA9E6_0032)
        checks = 0

        # 1. Hit/Record/TypedRecord body NUL & Memory.context retryable (45,000 checks)
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        for i in range(45000):
            if i % 2 == 0:
                self.assertEqual(Hit(id=i + 1, score=0.5, text=f"clean-{i}", namespace="ns").id, i + 1)
                self.assertEqual(Record(id=i + 1, text=f"clean-{i}", namespace="ns").id, i + 1)
                mem._request = lambda method, path, body=None, timeout=120.0: {"context": "ok"}
                self.assertEqual(mem.context("q")["context"], "ok")
            else:
                if i % 4 == 1:
                    mem._request = lambda method, path, body=None, timeout=120.0: {"retryable": True, "reason": "warm"}
                    with self.assertRaises(EngineError):
                        mem.context("q")
                else:
                    cls_pick = i % 3
                    with self.assertRaises(EngineError):
                        if cls_pick == 0:
                            Hit(id=1, score=0.5, text=f"x\x00{i}", namespace="ns")
                        elif cls_pick == 1:
                            Record(id=1, text=f"x\x00{i}", namespace="ns")
                        else:
                            TypedRecord(id=1, kind="rule", slug="s", title="t", scope="g", body=f"x\x00{i}")
            checks += 1

        # 2. bpw._ver_key validation (45,000 checks)
        for i in range(45000):
            if i % 2 == 0:
                a, b = 2 + (i % 4), 10 + (i % 30)
                self.assertEqual(bpw._ver_key((a, b, 0)), (a, b))
            else:
                bad_v = rng.choice([(), (2,), (True, 28), (2, -i - 1), (2, 100_000_001)])
                with self.assertRaises(SystemExit):
                    bpw._ver_key(bad_v)  # type: ignore[arg-type]
            checks += 1

        # 3. trm._validate_metadata_bytes BOM/fold & srb._validate_bin_name (45,000 checks)
        for i in range(45000):
            if i % 2 == 0:
                trm._validate_metadata_bytes(b"Metadata-Version: 2.1\nName: augmem\n", "pf")
                self.assertEqual(srb._validate_bin_name(f"augmem_{i % 20}"), f"augmem_{i % 20}")
            else:
                if i % 4 == 1:
                    bad_m = rng.choice(["\ufeffName: augmem\n".encode("utf-8"), b" Name: augmem\n", b"\tVersion: 1\n"])
                    with self.assertRaises(SystemExit):
                        trm._validate_metadata_bytes(bad_m, "pf")
                else:
                    bad_b = rng.choice([f"-aug{i}", f"aug {i}", f"aug\t{i}"])
                    with self.assertRaises(AssertionError):
                        srb._validate_bin_name(bad_b)
            checks += 1

        # 4. cgf._parse_floor zero major & leading-zero components (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                maj, min_v = 1 + (i % 5), i % 40
                self.assertEqual(cgf._parse_floor(f"{maj}.{min_v}"), (maj, min_v))
            else:
                bad_s = rng.choice(["0.1", "0.36", f"0{1 + (i % 9)}.36", f"2.0{1 + (i % 9)}"])
                with self.assertRaises(ValueError):
                    cgf._parse_floor(bad_s)
            checks += 1

        self.assertGreaterEqual(checks, 175000)
        print(f"AUGMEM_PY_HARDENING_W32_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
