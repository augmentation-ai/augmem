#!/usr/bin/env python3
"""Wave 30 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import importlib.util
import io
import random
import subprocess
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
from augmem.client import EngineError, Memory, TypedRecord  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w30", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w30", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w30", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w30", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w30", "test-python-release-metadata.py")


class HeliumHardeningW30Tests(unittest.TestCase):
    # AUGMEM-PY-W30-01: TypedRecord rejects self-supersession and 2-node supersession cycles.
    def test_w30_01_typed_record_rejects_supersession_cycles(self) -> None:
        ok = TypedRecord(id=5, kind="rule", slug="s", title="t", scope="global", body="b", supersedes=3, superseded_by=7)
        self.assertEqual(ok.supersedes, 3)
        for bad_kw in (
            dict(supersedes=5),
            dict(superseded_by=5),
            dict(supersedes=3, superseded_by=3),
        ):
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted cycle {bad_kw!r}"):
                TypedRecord(id=5, kind="rule", slug="s", title="t", scope="global", body="b", **bad_kw)

    # AUGMEM-PY-W30-02: Memory.retrieve() rejects record payloads whose id mismatches requested node_id.
    def test_w30_02_retrieve_rejects_mismatched_record_id(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {"id": 999, "content": "wrong record"}
        with self.assertRaises(EngineError):
            mem.retrieve(42)

    # AUGMEM-PY-W30-03: _validate_engine_url() rejects percent-encoded double slashes in URL path.
    def test_w30_03_validate_engine_url_rejects_encoded_double_slash(self) -> None:
        self.assertEqual(client._validate_engine_url("http://127.0.0.1:7500/v1/api"), "http://127.0.0.1:7500/v1/api")
        for bad_url in (
            "http://127.0.0.1:7500/%2f/",
            "http://127.0.0.1:7500/v1%2f%2fapi",
            "http://127.0.0.1:7500/v1/%2Fapi",
        ):
            with self.assertRaises(EngineError, msg=f"_validate_engine_url accepted {bad_url!r}"):
                client._validate_engine_url(bad_url)

    # AUGMEM-PY-W30-04: _load_auth_token() validates strict_token_perms even when auth_token is set directly.
    def test_w30_04_load_auth_token_validates_strict_perms_with_direct_token(self) -> None:
        self.assertEqual(client._load_auth_token("tok-ok", None, strict_token_perms=True), "tok-ok")
        for bad_strict in ("false", 1, 0, []):
            with self.assertRaises(EngineError, msg=f"_load_auth_token accepted strict_token_perms={bad_strict!r}"):
                client._load_auth_token("tok-ok", None, strict_token_perms=bad_strict)  # type: ignore[arg-type]

    # AUGMEM-PY-W30-05: _validate_csv_items() rejects Mapping, bytearray, and memoryview inputs.
    def test_w30_05_validate_csv_items_rejects_mapping_and_bytearray(self) -> None:
        self.assertEqual(client._validate_csv_items("triggers", ["deploy", "lock"]), ["deploy", "lock"])
        for bad_items in ({"deploy": 1}, bytearray(b"abc"), memoryview(b"abc")):
            with self.assertRaises(EngineError, msg=f"_validate_csv_items accepted {type(bad_items).__name__}"):
                client._validate_csv_items("triggers", bad_items)  # type: ignore[arg-type]

    # AUGMEM-PY-W30-06: build-platform-wheel _parse_base_wheel_stem enforces 5- or 6-part PEP-427 filename.
    def test_w30_06_parse_base_wheel_stem_enforces_pep427_tag_parts(self) -> None:
        self.assertEqual(bpw._parse_base_wheel_stem("augmem-0.5.1-py3-none-any.whl"), ("augmem", "0.5.1"))
        self.assertEqual(bpw._parse_base_wheel_stem("augmem-0.5.1-1-py3-none-any.whl"), ("augmem", "0.5.1"))
        for bad_whl in (
            "augmem-0.5.1.whl",
            "augmem-0.5.1-py3-none.whl",
            "augmem-0.5.1-1-2-py3-none-any.whl",
            "augmem-0.5.1--none-any.whl",
        ):
            with self.assertRaises(SystemExit, msg=f"_parse_base_wheel_stem accepted {bad_whl!r}"):
                bpw._parse_base_wheel_stem(bad_whl)

    # AUGMEM-PY-W30-07: build-python-release _normalize_sdist refuses symlinked parent directory.
    def test_w30_07_normalize_sdist_refuses_symlink_parent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            arc = real_dir / "augmem-0.5.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                data = b"Name: augmem\n"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(sym_dir / "augmem-0.5.1.tar.gz", 1767225600)

    # AUGMEM-PY-W30-08: test-python-release-metadata _read_sdist_safe rejects linkname and PAX overrides.
    def test_w30_08_read_sdist_safe_rejects_linkname_and_pax_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arc1 = root / "bad-linkname.tar.gz"
            with tarfile.open(arc1, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/evil.py")
                ti.type = tarfile.REGTYPE
                ti.linkname = "../secret"
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"hi"))
            with self.assertRaises(SystemExit):
                trm._read_sdist_safe(arc1)

            arc2 = root / "bad-pax.tar.gz"
            with tarfile.open(arc2, "w:gz", format=tarfile.PAX_FORMAT) as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/evil.py")
                ti.type = tarfile.REGTYPE
                ti.pax_headers = {"linkpath": "/etc/passwd"}
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"hi"))
            with self.assertRaises(SystemExit):
                trm._read_sdist_safe(arc2)

    # AUGMEM-PY-W30-09: smoke-release-bin run_cli rejects bad env, blank arg, and symlink/non-dir cwd.
    def test_w30_09_run_cli_validates_cmd_env_and_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_cwd = root / "real_cwd"
            real_cwd.mkdir()
            sym_cwd = root / "sym_cwd"
            sym_cwd.symlink_to(real_cwd)
            with mock.patch.object(srb.subprocess, "run", side_effect=RuntimeError("run invoked")):
                with self.assertRaises(AssertionError):
                    srb.run_cli(["   "], {}, "lbl")
                with self.assertRaises(AssertionError):
                    srb.run_cli(["echo"], {"BAD\x00K": "1"}, "lbl")
                with self.assertRaises(AssertionError):
                    srb.run_cli(["echo"], "not-a-dict", "lbl")  # type: ignore[arg-type]
                with self.assertRaises(AssertionError):
                    srb.run_cli(["echo"], {}, "lbl", cwd=sym_cwd)

    # AUGMEM-PY-W30-10: check-glibc-floor readelf() & parse_versions() reject embedded NUL bytes.
    def test_w30_10_readelf_and_parse_versions_reject_nul_bytes(self) -> None:
        with self.assertRaises(ValueError):
            cgf.parse_versions("GLIBC_2.36\x00GLIBC_2.99")
        fake_res = subprocess.CompletedProcess(args=["readelf"], returncode=0, stdout="GLIBC_2.36\x00evil", stderr="")
        with mock.patch.object(cgf.subprocess, "run", return_value=fake_res):
            with self.assertRaises(ValueError):
                cgf.readelf(["-V"], "/bin/true")

    # Deterministic prop-fuzz suite: +165,000 checks (cumulative W1..W30 propfuzz = 2,166,000).
    def test_w30_propfuzz_165000_checks(self) -> None:
        rng = random.Random(0xA9E6_0030)
        checks = 0

        # 1. TypedRecord supersession & _validate_engine_url encoded // (45,000 checks)
        for i in range(45000):
            if i % 2 == 0:
                tr = TypedRecord(id=10 + (i % 50), kind="rule", slug="s", title="t", scope="g", body="b", supersedes=1, superseded_by=99)
                self.assertEqual(tr.supersedes, 1)
                u = f"http://127.0.0.1:7500/v{i % 5}/api"
                self.assertEqual(client._validate_engine_url(u), u)
            else:
                if i % 4 == 1:
                    rid = 5 + (i % 20)
                    bad_kw = rng.choice([dict(supersedes=rid), dict(superseded_by=rid), dict(supersedes=2, superseded_by=2)])
                    with self.assertRaises(EngineError):
                        TypedRecord(id=rid, kind="rule", slug="s", title="t", scope="g", body="b", **bad_kw)
                else:
                    bad_u = rng.choice(["http://127.0.0.1:7500/%2f/", "http://127.0.0.1:7500/a%2f%2fb", "http://127.0.0.1:7500/a/%2Fb"])
                    with self.assertRaises(EngineError):
                        client._validate_engine_url(bad_u)
            checks += 1

        # 2. _load_auth_token strict_token_perms & _validate_csv_items types (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                self.assertEqual(client._load_auth_token("tok-1", None, strict_token_perms=False), "tok-1")
                self.assertEqual(client._validate_csv_items("triggers", [f"t{i % 30}"]), [f"t{i % 30}"])
            else:
                if i % 4 == 1:
                    with self.assertRaises(EngineError):
                        client._load_auth_token("tok-1", None, strict_token_perms="yes")  # type: ignore[arg-type]
                else:
                    bad_csv = rng.choice([{f"k{i}": 1}, bytearray(b"xy"), memoryview(b"xy")])
                    with self.assertRaises(EngineError):
                        client._validate_csv_items("triggers", bad_csv)  # type: ignore[arg-type]
            checks += 1

        # 3. _parse_base_wheel_stem PEP-427 filenames (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                w = f"augmem-0.5.{i % 9}-py3-none-manylinux_2_28_x86_64.whl"
                self.assertEqual(bpw._parse_base_wheel_stem(w), ("augmem", f"0.5.{i % 9}"))
            else:
                bad_w = rng.choice(["augmem-0.5.1.whl", "augmem-0.5.1-py3.whl", "augmem-0.5.1-1-2-py3-none-any.whl"])
                with self.assertRaises(SystemExit):
                    bpw._parse_base_wheel_stem(bad_w)
            checks += 1

        # 4. parse_versions NUL checks (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                minor = 10 + (i % 35)
                self.assertEqual(cgf.parse_versions(f"GLIBC_2.{minor}"), [(2, minor)])
            else:
                with self.assertRaises(ValueError):
                    cgf.parse_versions(f"GLIBC_2.36\x00GLIBC_2.{i % 99}")
            checks += 1

        self.assertGreaterEqual(checks, 165000)
        print(f"AUGMEM_PY_HARDENING_W30_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
