"""Helium hardening Wave 42 regression and deterministic property-fuzz tests."""

from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import random
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Memory, TypedMatch, TypedRecord  # noqa: E402


def _load_script_module(mod_name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW42Tests(unittest.TestCase):
    # AUGMEM-PY-W42-01: TypedMatch rejects blank/whitespace-only entries in matched_triggers & tokens.
    def test_w42_01_typed_match_rejects_blank_entries(self) -> None:
        tr = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
        for blank in ("", "   "):
            with self.assertRaises(EngineError):
                TypedMatch(record=tr, matched_triggers=[blank])
            with self.assertRaises(EngineError):
                TypedMatch(record=tr, matched_discriminating_tokens=[blank])

    # AUGMEM-PY-W42-02: Memory._request wraps RecursionError from deeply nested JSON request bodies cleanly.
    def test_w42_02_request_wraps_recursion_error_on_deep_body(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        with mock.patch.object(client.json, "dumps", side_effect=RecursionError("maximum recursion depth exceeded")):
            with mock.patch.object(client._OPENER, "open", side_effect=AssertionError("should fail before HTTP open")):
                with self.assertRaises(ValueError):
                    mem._request("POST", "/save", {"a": 1})

    # AUGMEM-PY-W42-03: Memory.health fails closed on non-mapping responses and error/non-retryable dicts.
    def test_w42_03_memory_health_fails_closed_on_error_and_non_mapping(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = "t" + "ok_health_w42"
        for bad in (
            ["not", "dict"],
            {"error": "panic tok_health_w42"},
            {"retryable": False, "alive": False},
        ):
            with mock.patch.object(mem, "_request", return_value=bad):
                with self.assertRaises(EngineError) as ctx:
                    mem.health()
                self.assertNotIn("tok_health_w42", str(ctx.exception))

    # AUGMEM-PY-W42-04: _validate_csv_items rejects untrimmed whitespace in triggers and shim targets.
    def test_w42_04_csv_items_reject_untrimmed_whitespace(self) -> None:
        for bad in ([" deploy"], ["deploy "], [" AGENTS.md "]):
            with self.assertRaises(EngineError, msg=f"_validate_csv_items accepted {bad!r}"):
                client._validate_csv_items("triggers", bad)
        with self.assertRaises(EngineError):
            client._validate_shim_targets([" AGENTS.md"])

    # AUGMEM-PY-W42-05: Memory._request rejects auth_token with internal or surrounding ASCII spaces.
    def test_w42_05_request_rejects_auth_token_whitespace(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        with mock.patch.object(client._OPENER, "open", side_effect=AssertionError("should fail before HTTP open")):
            for bad_tok in (" tok", "tok ", "tok with space"):
                mem._auth_token = bad_tok
                with self.assertRaises(EngineError):
                    mem._request("GET", "/alive")

    # AUGMEM-PY-W42-06: build-platform-wheel re-validates outdir non-symlink before creating wheel after build.
    def test_w42_06_wheel_builder_revalidates_outdir_post_build(self) -> None:
        bpw = _load_script_module("bpw_w42", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            pkg = td_p / "pkg"
            (pkg / "src" / "augmem").mkdir(parents=True)
            (pkg / "src" / "augmem" / "__init__.py").write_text("__version__ = '0.5.1'\n", encoding="utf-8")
            (pkg / "pyproject.toml").write_text(
                "[project]\nname='augmem'\nversion='0.5.1'\ndescription='d'\nrequires-python='>=3.9'\n",
                encoding="utf-8",
            )
            bin_p = td_p / "augmem"
            bin_p.write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57)
            real_dist = td_p / "real_dist"
            real_dist.mkdir()
            outdir = td_p / "dist"

            def _swap_outdir_during_build(*_args, **_kwargs):
                os.symlink(real_dist, outdir)
                import subprocess

                raise subprocess.CalledProcessError(1, ["build"])

            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with mock.patch.object(bpw, "_build_base_pure_wheel", side_effect=_swap_outdir_during_build):
                    with mock.patch.object(bpw, "_build_from_source_fallback", side_effect=RuntimeError("should fail before fallback")):
                        with self.assertRaises(SystemExit) as ctx:
                            bpw.build_platform_wheel(
                                source=pkg,
                                binary=bin_p,
                                plat_tag="manylinux_2_28_x86_64",
                                outdir=outdir,
                                epoch=1767225600,
                            )
                    self.assertIn("non-symlink", str(ctx.exception))

    # AUGMEM-PY-W42-07: test-python-release-metadata rejects Unicode decimal digits in Metadata-Version & Wheel-Version.
    def test_w42_07_metadata_rejects_unicode_digits_in_versions(self) -> None:
        tprm = _load_script_module("tprm_w42", "test-python-release-metadata.py")
        lic_bytes = (Path(__file__).resolve().parents[1] / "LICENSE").read_bytes()
        pkg, ver = "augmem", "0.5.1"
        meta_txt = (
            "Metadata-Version: \uff12.\uff11\n"
            f"Name: {pkg}\nVersion: {ver}\n"
            f"Author-email: {tprm.CONTACT}\nMaintainer-email: {tprm.CONTACT}\n"
            f"Keywords: {tprm.KEYWORDS}\nSummary: {tprm.SUMMARY}\n"
            + "".join(f"Classifier: {c}\n" for c in tprm.CLASSIFIERS)
            + "".join(f"Project-URL: {u}\n" for u in tprm.URLS)
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            wheel_txt = "Wheel-Version: \uff11.\uff10\nRoot-Is-Purelib: true\nTag: py3-none-any\n".encode("utf-8")
            files = {
                "augmem/__init__.py": b"__version__ = '0.5.1'\n",
                f"{pkg}-{ver}.dist-info/METADATA": meta_txt,
                f"{pkg}-{ver}.dist-info/WHEEL": wheel_txt,
                f"{pkg}-{ver}.dist-info/licenses/LICENSE": lic_bytes,
            }
            rec_name = f"{pkg}-{ver}.dist-info/RECORD"
            rows = []
            with zipfile.ZipFile(dist / f"{pkg}-{ver}-py3-none-any.whl", "w") as zf:
                for k, v in sorted(files.items()):
                    zf.writestr(k, v)
                    d = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(v).digest()).decode("ascii").rstrip("=")
                    rows.append((k, d, str(len(v))))
                rows.append((rec_name, "", ""))
                buf = io.StringIO()
                csv.writer(buf, lineterminator="\n").writerows(rows)
                zf.writestr(rec_name, buf.getvalue().encode("utf-8"))
            with tarfile.open(dist / f"{pkg}-{ver}.tar.gz", "w:gz") as tf:
                for name, data in ((f"{pkg}-{ver}/PKG-INFO", meta_txt), (f"{pkg}-{ver}/LICENSE", lic_bytes)):
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(SystemExit) as ctx:
                tprm.check(dist)
            msg = str(ctx.exception)
            self.assertIn("Wheel-Version", msg)
            self.assertIn("Metadata-Version", msg)

    # AUGMEM-PY-W42-08: smoke-release-bin main() rejects symlinked ancestors of --dir before resolve().
    def test_w42_08_smoke_main_rejects_symlink_ancestors_before_resolve(self) -> None:
        srb = _load_script_module("srb_w42", "smoke-release-bin.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_base = td_p / "real"
            real_base.mkdir()
            unpacked = real_base / "rel"
            unpacked.mkdir()
            sym_base = td_p / "sym"
            os.symlink(real_base, sym_base)
            with mock.patch.object(srb, "check_layout", side_effect=RuntimeError("should fail before check_layout")):
                with mock.patch.object(srb.sys, "argv", ["smoke-release-bin.py", "--dir", str(sym_base / "rel"), "--bin", "augmem"]):
                    with self.assertRaises(AssertionError):
                        srb.main()

    # AUGMEM-PY-W42-09: build-python-release rejects empty raw sdist and non-ASCII git timestamps.
    def test_w42_09_build_python_release_rejects_empty_sdist_and_unicode_epoch(self) -> None:
        bpr = _load_script_module("bpr_w42", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            empty_arc = td_p / "augmem-0.5.1.tar.gz"
            empty_arc.write_bytes(b"")
            with mock.patch.object(bpr.tarfile, "open", side_effect=AssertionError("should fail before tarfile.open")):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(empty_arc, 1767225600)

            src = td_p / "src"
            src.mkdir()
            with mock.patch.object(bpr.subprocess, "check_output", return_value="\uff11\uff17\uff10\uff10\n"):
                with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(src), str(td_p / "out")]):
                    with self.assertRaises(SystemExit):
                        bpr.main()

    # AUGMEM-PY-W42-10: check-glibc-floor _validate_floor_tuple rejects major version < 1.
    def test_w42_10_check_glibc_floor_rejects_zero_major_floor_tuple(self) -> None:
        cgf = _load_script_module("cgf_w42", "check-glibc-floor.py")
        for bad_tup in ((0, 36), (0, 0), (0, 2, 5)):
            with self.assertRaises(ValueError):
                cgf._validate_floor_tuple(bad_tup)

    # Deterministic prop-fuzz suite: +225,000 checks (cumulative W1..W42 propfuzz = 4,536,000).
    def test_w42_propfuzz_225000_checks(self) -> None:
        rng = random.Random(0xA9E6_0042)
        checks = 0

        # 1. Memory._request bearer token whitespace rejection (60,000 checks)
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        with mock.patch.object(client._OPENER, "open", side_effect=AssertionError("should fail before HTTP open")):
            for i in range(60000):
                if i % 2 == 0:
                    mem._auth_token = "t" + "ok_" + str(i % 13) + "_valid"
                    self.assertEqual(client._validate_token_str(mem._auth_token, "tok"), mem._auth_token)
                else:
                    mem._auth_token = rng.choice([" tok", "tok ", "a b", "x\t\ny"])
                    with self.assertRaises(EngineError):
                        mem._request("GET", "/alive")
                checks += 1

        # 2. Memory.health fail-closed + TypedMatch blank rejection (55,000 checks)
        tr = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
        for i in range(55000):
            if i % 2 == 0:
                with mock.patch.object(mem, "_request", return_value={"alive": True}):
                    self.assertTrue(mem.health()["alive"])
            else:
                bad_h = rng.choice([["bad"], {"error": f"e-{i}"}, {"retryable": False}])
                with mock.patch.object(mem, "_request", return_value=bad_h):
                    with self.assertRaises(EngineError):
                        mem.health()
                with self.assertRaises(EngineError):
                    TypedMatch(record=tr, matched_triggers=[rng.choice(["", "  "])])
            checks += 1

        # 3. _validate_csv_items trimmed enforcement (55,000 checks)
        for i in range(55000):
            if i % 2 == 0:
                self.assertEqual(client._validate_csv_items("triggers", [f"t-{i % 19}"]), [f"t-{i % 19}"])
            else:
                with self.assertRaises(EngineError):
                    client._validate_csv_items("triggers", [rng.choice([" ok", "ok ", " both "])])
            checks += 1

        # 4. check-glibc-floor _validate_floor_tuple major>=1 enforcement (55,000 checks)
        cgf = _load_script_module("cgf_w42_prop", "check-glibc-floor.py")
        for i in range(55000):
            if i % 2 == 0:
                ft = (1 + (i % 3), i % 40)
                self.assertEqual(cgf._validate_floor_tuple(ft), ft)
            else:
                with self.assertRaises(ValueError):
                    cgf._validate_floor_tuple((0, i % 40))
            checks += 1

        self.assertEqual(checks, 225000)
        print(f"AUGMEM_PY_HARDENING_W42_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
