import importlib.util
import io
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

import augmem.client as client
from augmem import EngineError, Hit, Memory, Receipt, Record, TypedMatch, TypedRecord

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW34Tests(unittest.TestCase):
    # AUGMEM-PY-W34-01: Memory.store rejects empty, whitespace-only, and untrimmed actor strings.
    def test_w34_01_store_rejects_empty_and_untrimmed_actor(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {"id": 1, "saved": True, "namespace": body["namespace"]}

        for bad_actor in ("", "   ", "\t", " bot", "bot "):
            with self.assertRaises(EngineError, msg=f"Memory.store accepted actor={bad_actor!r}"):
                mem.store("hello", actor=bad_actor)

    # AUGMEM-PY-W34-02: Memory.context rejects non-mapping, non-string payloads from /context.
    def test_w34_02_context_rejects_scalar_or_list_payloads(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None

        for bad_payload in (123, True, 3.14, ["not-a-dict"]):
            with mock.patch.object(mem, "_request", return_value=bad_payload):
                with self.assertRaises(EngineError, msg=f"Memory.context accepted payload={bad_payload!r}"):
                    mem.context("query")

    # AUGMEM-PY-W34-03: export_markdown refuses out target resolving to the store path itself before spawning CLI.
    def test_w34_03_export_markdown_refuses_out_equal_to_store(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store_file = Path(td) / "store.dbf"
            store_file.write_bytes(b"sqlite")
            with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should not spawn CLI")):
                with self.assertRaises(EngineError):
                    client.export_markdown(store_file, out=store_file, binary="/bin/true")

    # AUGMEM-PY-W34-04: Hit, Receipt, Record, TypedRecord, TypedMatch validate JSON finiteness/str-keys on raw mapping.
    def test_w34_04_dataclasses_reject_nonfinite_and_nonstr_raw(self) -> None:
        tr_ok = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="g", body="b")
        bad_raws = [
            {"x": float("nan")},
            {"x": float("inf")},
            {"bad": "surrogate\ud800"},
            {1: "non-str-key"},
        ]
        for bad_raw in bad_raws:
            with self.assertRaises(EngineError):
                Hit(id=1, score=0.5, text="ok", raw=bad_raw)  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                Receipt(id=1, saved=True, raw=bad_raw)  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                Record(id=1, text="ok", raw=bad_raw)  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                TypedRecord(id=1, kind="rule", slug="s", title="t", scope="g", body="b", raw=bad_raw)  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                TypedMatch(record=tr_ok, raw=bad_raw)  # type: ignore[arg-type]

    # AUGMEM-PY-W34-05: _validate_request_path rejects ';' params and '%2f'/'%2F' encoded slashes in path segments.
    def test_w34_05_validate_request_path_rejects_semicolon_and_encoded_slash(self) -> None:
        for bad_path in ("/node/1;role=admin", "/node;matrix/1", "/node%2f1", "/node%2F1?k=5"):
            with self.assertRaises(EngineError, msg=f"_validate_request_path accepted {bad_path!r}"):
                client._validate_request_path(bad_path)

    # AUGMEM-PY-W34-06: build-platform-wheel._rewrite_wheel_metadata rejects indented lines and whitespace in header keys.
    def test_w34_06_rewrite_wheel_metadata_rejects_leading_space_and_bad_header_name(self) -> None:
        bpw = _load_script_module("bpw_w34", "build-platform-wheel.py")
        bad_key = "Wheel-Version: 1.0\nRoot Is-Purelib: true\nTag: py3-none-any\n"
        with self.assertRaises(SystemExit):
            bpw._rewrite_wheel_metadata(bad_key, "manylinux_2_28_x86_64")

        indented = "Wheel-Version: 1.0\n  Root-Is-Purelib: true\nTag: py3-none-any\n"
        with self.assertRaises(SystemExit):
            bpw._rewrite_wheel_metadata(indented, "manylinux_2_28_x86_64")

    # AUGMEM-PY-W34-07: test-python-release-metadata._read_wheel_safe checks directory entries before skipping them.
    def test_w34_07_read_wheel_safe_rejects_traversal_dir_entry(self) -> None:
        tprm = _load_script_module("tprm_w34", "test-python-release-metadata.py")
        with tempfile.TemporaryDirectory() as td:
            whl = Path(td) / "augmem-0.5.1-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("../escape/", b"")
                zf.writestr("augmem/__init__.py", b"__version__ = '0.5.1'\n")
            with self.assertRaises(SystemExit):
                tprm._read_wheel_safe(whl)

    # AUGMEM-PY-W34-08: smoke-release-bin.run_cli enforces trimmed non-hyphen cmd[0] and bounded NUL-free stdout.
    def test_w34_08_run_cli_validates_cmd0_and_stdout_bounds(self) -> None:
        srb = _load_script_module("srb_w34", "smoke-release-bin.py")
        for bad_cmd0 in (" /bin/augmem", "/bin/augmem ", "-evil", " --help"):
            with self.assertRaises(AssertionError, msg=f"run_cli accepted cmd[0]={bad_cmd0!r}"):
                srb.run_cli([bad_cmd0, "--version"], {"PATH": "/bin"}, "cmd0 check")

        fake_proc = subprocess.CompletedProcess(
            args=["/bin/augmem", "--version"],
            returncode=0,
            stdout="augmem 0.5.1\x00evil",
            stderr="",
        )
        with mock.patch.object(srb.subprocess, "run", return_value=fake_proc):
            with self.assertRaises(AssertionError):
                srb.run_cli(["/bin/augmem", "--version"], {"PATH": "/bin"}, "nul stdout")

        huge_proc = subprocess.CompletedProcess(
            args=["/bin/augmem", "--help"],
            returncode=0,
            stdout="x" * (srb._MAX_CLI_STDOUT_BYTES + 1),
            stderr="",
        )
        with mock.patch.object(srb.subprocess, "run", return_value=huge_proc):
            with self.assertRaises(AssertionError):
                srb.run_cli(["/bin/augmem", "--help"], {"PATH": "/bin"}, "huge stdout")

    # AUGMEM-PY-W34-09: build-python-release rejects untrimmed CLI args and output dir inside source checkout.
    def test_w34_09_build_python_release_rejects_untrimmed_cli_and_overlapping_outdir(self) -> None:
        bpr = _load_script_module("bpr_w34", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "src"
            src.mkdir()
            (src / "pyproject.toml").write_text("[project]\nname='augmem'\nversion='0.5.1'\n", encoding="utf-8")

            with mock.patch.object(sys, "argv", ["build-python-release.py", f" {src} ", str(td_p / "out")]):
                with self.assertRaises(SystemExit):
                    bpr.main()

            out_inside_src = src / "dist"
            with mock.patch.object(sys, "argv", ["build-python-release.py", str(src), str(out_inside_src)]):
                with mock.patch.object(bpr.subprocess, "check_output", return_value="1767225600\n"):
                    with mock.patch.object(bpr.subprocess, "run", side_effect=AssertionError("should not invoke python -m build")):
                        with self.assertRaises(SystemExit):
                            bpr.main()
            self.assertFalse(out_inside_src.exists())

    # AUGMEM-PY-W34-10: check-glibc-floor rejects symlink ancestors and zero-major/leading-zero GLIBC_ tags.
    def test_w34_10_check_glibc_floor_symlink_ancestors_and_malformed_tags(self) -> None:
        cgf = _load_script_module("cgf_w34", "check-glibc-floor.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_dir = td_p / "real"
            real_dir.mkdir()
            bin_p = real_dir / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            sym_dir = td_p / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                cgf.check(str(sym_dir / "augmem"), (2, 36))

        for bad_tag in ("x@GLIBC_0.1", "x@GLIBC_02.36", "x@GLIBC_2.036", "x@GLIBC_0.39.0"):
            with self.assertRaises(ValueError, msg=f"parse_versions accepted {bad_tag!r}"):
                cgf.parse_versions(bad_tag)

    # Deterministic prop-fuzz suite: +185,000 checks (cumulative W1..W34 propfuzz = 2,876,000).
    def test_w34_propfuzz_185000_checks(self) -> None:
        rng = random.Random(0xA9E6_0034)
        bpw = _load_script_module("bpw_w34_pf", "build-platform-wheel.py")
        cgf = _load_script_module("cgf_w34_pf", "check-glibc-floor.py")
        checks = 0

        # 1. Memory.store actor + Memory.context return type (46,250 checks)
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {"id": 1, "saved": True, "namespace": body["namespace"]}
        for i in range(46250):
            if i % 2 == 0:
                self.assertEqual(mem.store(f"ok-{i}", actor=f"agent-{i % 13}").saved, True)
            else:
                bad_a = rng.choice(["", " ", "  bot", "bot  ", "\t"])
                with self.assertRaises(EngineError):
                    mem.store("ok", actor=bad_a)
            checks += 1

        # 2. _validate_request_path ';' & '%2f' + Hit raw _validate_json_finite (46,250 checks)
        for i in range(46250):
            if i % 2 == 0:
                p = f"/query?q=hello%20{i % 29}&k=5"
                self.assertEqual(client._validate_request_path(p), p)
                h = Hit(id=i, score=0.25, text="ok", raw={"k": i})
                self.assertEqual(h.id, i)
            else:
                if i % 4 == 1:
                    bp = rng.choice(["/node/1;a=1", "/save;x", "/node%2f1", "/node%2F2?k=1"])
                    with self.assertRaises(EngineError):
                        client._validate_request_path(bp)
                else:
                    br = rng.choice([{"x": float("nan")}, {"x": float("-inf")}, {1: "k"}])
                    with self.assertRaises(EngineError):
                        Hit(id=1, score=0.1, text="ok", raw=br)  # type: ignore[arg-type]
            checks += 1

        # 3. _rewrite_wheel_metadata whitespace in header key & indentation (46,250 checks)
        for i in range(46250):
            if i % 2 == 0:
                txt = "Wheel-Version: 1.0\nGenerator: wheel\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
                rewritten = bpw._rewrite_wheel_metadata(txt, "manylinux_2_28_x86_64")
                self.assertIn("Root-Is-Purelib: false", rewritten)
            else:
                bad_txt = rng.choice([
                    "Wheel-Version: 1.0\nRoot Is-Purelib: true\nTag: py3-none-any\n",
                    "Wheel-Version: 1.0\n Root-Is-Purelib: true\nTag: py3-none-any\n",
                ])
                with self.assertRaises(SystemExit):
                    bpw._rewrite_wheel_metadata(bad_txt, "manylinux_2_28_x86_64")
            checks += 1

        # 4. check-glibc-floor parse_versions malformed tag rejection (46,250 checks)
        for i in range(46250):
            if i % 2 == 0:
                maj = 2 + (i % 4)
                minor = i % 39
                self.assertEqual(cgf.parse_versions(f"memcpy@GLIBC_{maj}.{minor} (2)"), [(maj, minor)])
            else:
                bad_t = rng.choice(["a@GLIBC_0.1", "b@GLIBC_02.14", "c@GLIBC_2.04", "d@GLIBC_0.39.0"])
                with self.assertRaises(ValueError):
                    cgf.parse_versions(bad_t)
            checks += 1

        self.assertGreaterEqual(checks, 185000)
        print(f"AUGMEM_PY_HARDENING_W34_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
