import importlib.util
import io
import os
from pathlib import Path
import random
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import augmem.client as client
from augmem import EngineError, Memory

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW35Tests(unittest.TestCase):
    # AUGMEM-PY-W35-01: Memory._normalize_project_param rejects leading '/' and whitespace-only segments.
    def test_w35_01_normalize_project_param_rejects_leading_slash_and_ws_segments(self) -> None:
        for bad_proj in ("/alpha", "project:/alpha", "alpha/ /beta", "project:alpha/ /beta"):
            with self.assertRaises(EngineError, msg=f"_normalize_project_param accepted {bad_proj!r}"):
                Memory._normalize_project_param(bad_proj)

    # AUGMEM-PY-W35-02: Memory.__init__ rejects blank/whitespace/ctrl Nomic compatibility profile & BLAKE3 pin.
    def test_w35_02_memory_init_rejects_blank_nomic_profile_or_pin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            for bad_pair in (
                {"AUGMEM_NOMIC_COMPATIBILITY": "", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "a" * 64},
                {"AUGMEM_NOMIC_COMPATIBILITY": "   ", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "a" * 64},
                {"AUGMEM_NOMIC_COMPATIBILITY": "/tmp/p.json", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "   "},
                {"AUGMEM_NOMIC_COMPATIBILITY": "/tmp/p\nbad", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "a" * 64},
            ):
                with mock.patch.object(client, "_ensure_profile", side_effect=AssertionError("should fail before _ensure_profile")):
                    with mock.patch.object(client, "_bootstrap_store", side_effect=AssertionError("should fail before _bootstrap_store")):
                        with mock.patch.object(client.subprocess, "Popen", side_effect=AssertionError("should fail before spawn")):
                            with self.assertRaises(EngineError, msg=f"accepted blank Nomic profile env {bad_pair!r}"):
                                Memory(store=str(store), binary="/bin/true", extra_env=bad_pair)

    # AUGMEM-PY-W35-03: _validate_path_arg rejects leading/trailing whitespace in path arguments.
    def test_w35_03_validate_path_arg_rejects_untrimmed_whitespace(self) -> None:
        for bad_p in (" /tmp/store", "/tmp/store ", "\t/tmp/store", Path(" /tmp/store ")):
            with self.assertRaises(EngineError, msg=f"_validate_path_arg accepted {bad_p!r}"):
                client._validate_path_arg("store", bad_p)

    # AUGMEM-PY-W35-04: _parse_port_text rejects octal-looking leading-zero port numbers.
    def test_w35_04_parse_port_text_rejects_leading_zero_ports(self) -> None:
        self.assertEqual(client._parse_port_text("7500"), 7500)
        for bad_port in ("07500", "080", "00001", "00"):
            self.assertIsNone(client._parse_port_text(bad_port), f"accepted leading-zero port {bad_port!r}")

    # AUGMEM-PY-W35-05: _run rejects bytearray, memoryview, and Mapping args collections.
    def test_w35_05_run_rejects_mapping_bytearray_and_memoryview_args(self) -> None:
        for bad_args in ({"--help": "1"}, bytearray(b"--help"), memoryview(b"--help")):
            with self.assertRaises(EngineError, msg=f"_run accepted args={bad_args!r}"):
                client._run("/bin/true", bad_args, {})  # type: ignore[arg-type]

    # AUGMEM-PY-W35-06: build-platform-wheel._validate_outdir_nonsymlink inspects upper existing ancestors.
    def test_w35_06_validate_outdir_rejects_upper_symlink_ancestors(self) -> None:
        bpw = _load_script_module("bpw_w35", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_dir = td_p / "real"
            real_dir.mkdir()
            (real_dir / "existing").mkdir()
            sym_dir = td_p / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(SystemExit):
                bpw._validate_outdir_nonsymlink(sym_dir / "existing" / "dist")

    # AUGMEM-PY-W35-07: test-python-release-metadata._validate_metadata_bytes rejects spaces in header names.
    def test_w35_07_validate_metadata_bytes_rejects_whitespace_in_header_key(self) -> None:
        tprm = _load_script_module("tprm_w35", "test-python-release-metadata.py")
        for bad_hdr in (
            b"Metadata-Version: 2.1\nBad Key: value\n",
            b"Metadata-Version: 2.1\nName : augmem\n",
            b"Metadata-Version: 2.1\nName\t: augmem\n",
        ):
            with self.assertRaises(SystemExit, msg=f"_validate_metadata_bytes accepted {bad_hdr!r}"):
                tprm._validate_metadata_bytes(bad_hdr, "METADATA")

    # AUGMEM-PY-W35-08: smoke-release-bin McpSession.call closes pipes cleanly on JSON-RPC protocol errors.
    def test_w35_08_smoke_mcp_call_closes_pipes_on_protocol_errors(self) -> None:
        srb = _load_script_module("srb_w35", "smoke-release-bin.py")
        sess = srb.McpSession.__new__(srb.McpSession)
        closed = {"pipes": 0}

        class _FakeStream:
            def __init__(self, line: str) -> None:
                self._line = line
                self.closed = False

            def write(self, _s: str) -> int:
                return len(_s)

            def flush(self) -> None:
                return None

            def readline(self, _n: int = -1) -> str:
                return self._line

            def read(self, _n: int = -1) -> str:
                return ""

            def close(self) -> None:
                if not self.closed:
                    self.closed = True
                    closed["pipes"] += 1

        for bad_line in (
            "not-json\n",
            '["array"]\n',
            '{"jsonrpc":"1.0","id":1,"result":{}}\n',
            '{"jsonrpc":"2.0","id":999,"result":{}}\n',
            '{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"boom"}}\n',
            '{"jsonrpc":"2.0","id":1,"result":"not-a-dict"}\n',
        ):
            closed["pipes"] = 0
            sess.next_id = 1
            sess.proc = mock.Mock(
                stdin=_FakeStream(""),
                stdout=_FakeStream(bad_line),
                stderr=_FakeStream(""),
            )
            with self.assertRaises(AssertionError):
                sess.call("initialize", {})
            self.assertEqual(closed["pipes"], 3)

    # AUGMEM-PY-W35-09: build-python-release._validate_tar_member rejects .pyc and __pycache__ entries.
    def test_w35_09_validate_tar_member_rejects_pyc_and_pycache(self) -> None:
        bpr = _load_script_module("bpr_w35", "build-python-release.py")
        for bad_name in (
            "pkg/augmem/__pycache__/client.cpython-313.pyc",
            "pkg/augmem/__pycache__",
            "pkg/augmem/mod.pyc",
        ):
            ti = tarfile.TarInfo(bad_name)
            ti.size = 0 if bad_name.endswith("__pycache__") else 4
            if bad_name.endswith("__pycache__"):
                ti.type = tarfile.DIRTYPE
            with self.assertRaises(SystemExit, msg=f"_validate_tar_member accepted {bad_name!r}"):
                bpr._validate_tar_member(ti)

    # AUGMEM-PY-W35-10: check-glibc-floor.readelf rejects non-option positional arguments in args.
    def test_w35_10_readelf_rejects_non_option_args(self) -> None:
        cgf = _load_script_module("cgf_w35", "check-glibc-floor.py")
        for bad_args in (["positional"], ["--"], ["-"]):
            with mock.patch.object(cgf.subprocess, "run", side_effect=AssertionError("should not run readelf")):
                with self.assertRaises(ValueError, msg=f"readelf accepted args={bad_args!r}"):
                    cgf.readelf(bad_args, "/bin/sh")

    # Deterministic prop-fuzz suite: +190,000 checks (cumulative W1..W35 propfuzz = 3,066,000).
    def test_w35_propfuzz_190000_checks(self) -> None:
        rng = random.Random(0xA9E6_0035)
        tprm = _load_script_module("tprm_w35_pf", "test-python-release-metadata.py")
        cgf = _load_script_module("cgf_w35_pf", "check-glibc-floor.py")
        checks = 0

        # 1. _normalize_project_param + _validate_path_arg untrimmed rejection (47,500 checks)
        for i in range(47500):
            if i % 2 == 0:
                proj = f"org/proj-{i % 19}"
                self.assertEqual(Memory._normalize_project_param(f"project:{proj}"), proj)
                p = client._validate_path_arg("store", f"/tmp/aug-{i % 17}")
                self.assertEqual(p.name, f"aug-{i % 17}")
            else:
                if i % 4 == 1:
                    bad_p = rng.choice(["/alpha", "project:/alpha", "a/ /b", "project:a/ /b"])
                    with self.assertRaises(EngineError):
                        Memory._normalize_project_param(bad_p)
                else:
                    bad_path = rng.choice([" /tmp/a", "/tmp/a ", "\t/tmp/b", "/tmp/b\t"])
                    with self.assertRaises(EngineError):
                        client._validate_path_arg("store", bad_path)
            checks += 1

        # 2. _parse_port_text + _run args type rejection (47,500 checks)
        for i in range(47500):
            if i % 2 == 0:
                port = 1024 + (i % 60000)
                self.assertEqual(client._parse_port_text(str(port)), port)
            else:
                if i % 4 == 1:
                    bad_pt = rng.choice(["07500", "080", "01", "00002", "065535"])
                    self.assertIsNone(client._parse_port_text(bad_pt))
                else:
                    bad_a = rng.choice([{"k": "v"}, bytearray(b"a"), memoryview(b"a")])
                    with self.assertRaises(EngineError):
                        client._run("/bin/true", bad_a, {})  # type: ignore[arg-type]
            checks += 1

        # 3. _validate_metadata_bytes header key whitespace rejection (47,500 checks)
        for i in range(47500):
            if i % 2 == 0:
                ok_m = f"Metadata-Version: 2.1\nName: augmem\nSummary: ok-{i % 11}\n".encode("utf-8")
                tprm._validate_metadata_bytes(ok_m, "METADATA")
            else:
                bad_m = rng.choice([
                    b"Metadata-Version: 2.1\nBad Key: 1\n",
                    b"Metadata-Version: 2.1\nName : augmem\n",
                    b"Metadata-Version: 2.1\nName\t: augmem\n",
                ])
                with self.assertRaises(SystemExit):
                    tprm._validate_metadata_bytes(bad_m, "METADATA")
            checks += 1

        # 4. check-glibc-floor readelf flag validation (47,500 checks)
        with mock.patch.object(cgf.subprocess, "run") as m_run:
            m_run.return_value = mock.Mock(stdout="GLIBC_2.36")
            for i in range(47500):
                if i % 2 == 0:
                    flag = "-V" if i % 4 == 0 else "--dyn-syms"
                    self.assertEqual(cgf.readelf([flag], "/bin/sh"), "GLIBC_2.36")
                else:
                    bad_arg = rng.choice([["positional"], ["--"], ["-"], ["foo"]])
                    with self.assertRaises(ValueError):
                        cgf.readelf(bad_arg, "/bin/sh")
                checks += 1

        self.assertGreaterEqual(checks, 190000)
        print(f"AUGMEM_PY_HARDENING_W35_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
