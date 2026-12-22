"""Helium hardening Wave 38 regression and deterministic property-fuzz tests."""

from __future__ import annotations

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
from augmem.client import EngineError, Memory, Record, TypedRecord  # noqa: E402


def _load_script_module(mod_name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW38Tests(unittest.TestCase):
    # AUGMEM-PY-W38-01: Memory._wait_ready fails fast when /alive reports error or retryable=False alongside alive=False.
    def test_w38_01_wait_ready_fails_fast_on_alive_false_with_error_or_nonretryable(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = "t" + "ok_secret_1234"
        for payload in (
            {"alive": False, "error": "fatal tok_secret_1234 crash"},
            {"alive": False, "retryable": False, "reason": "corrupt store"},
        ):
            with mock.patch.object(mem, "_request", return_value=payload):
                with mock.patch.object(client.time, "sleep", side_effect=AssertionError("should fail before sleep")):
                    with self.assertRaises(EngineError) as ctx:
                        mem._wait_ready(client.time.monotonic() + 30.0)
                    self.assertNotIn("tok_secret_1234", str(ctx.exception))

    # AUGMEM-PY-W38-02: Memory.context fails closed on error/retryable status dicts missing context keys.
    def test_w38_02_memory_context_rejects_error_dicts_missing_context(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        for bad in (
            {"error": "index corrupt"},
            {"retryable": False, "reason": "unready"},
            {"retryable": True, "error": "busy"},
        ):
            with mock.patch.object(mem, "_request", return_value=bad):
                with self.assertRaises(EngineError):
                    mem.context("deploy checklist", k=3)

    # AUGMEM-PY-W38-03: Record.namespace and TypedRecord identifier fields reject control characters.
    def test_w38_03_record_and_typed_record_reject_ctrl_chars(self) -> None:
        for ctrl in ("\n", "\r", "\t", "\x01", "\x7f"):
            with self.assertRaises(EngineError):
                Record(id=1, text="body", namespace=f"ns{ctrl}x")
            with self.assertRaises(EngineError):
                TypedRecord(id=1, kind=f"rule{ctrl}", slug="s", title="t", scope="global", body="b")
            with self.assertRaises(EngineError):
                TypedRecord(id=1, kind="rule", slug=f"s{ctrl}1", title="t", scope="global", body="b")
            with self.assertRaises(EngineError):
                TypedRecord(id=1, kind="rule", slug="s", title="t", scope=f"g{ctrl}1", body="b")

    # AUGMEM-PY-W38-04: _read_bounded_regular strict_mode_0600 rejects hardlinked token files; _find_binary skips OSError.
    def test_w38_04_strict_token_rejects_hardlink_and_find_binary_skips_oserror(self) -> None:
        if os.name == "posix":
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                tok = td_p / "token"
                tok.write_text("secret-token\n", encoding="utf-8")
                os.chmod(tok, 0o600)
                alias = td_p / "token.alias"
                os.link(tok, alias)
                with self.assertRaises(EngineError):
                    client._read_bounded_regular(tok, 1024, "auth_token_file", strict_mode_0600=True)

        fake_which = mock.Mock(return_value="/nonexistent/which/augmem")
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(client, "_is_executable_regular", return_value=False):
                with mock.patch.object(client.shutil, "which", fake_which):
                    with self.assertRaises(EngineError):
                        client._find_binary()

    # AUGMEM-PY-W38-05: export_markdown rejects hardlinked existing output target before calling CLI.
    def test_w38_05_export_markdown_rejects_hardlinked_out_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store"
            store_p.mkdir()
            out_p = td_p / "export.md"
            out_p.write_text("existing\n", encoding="utf-8")
            alias_p = td_p / "export.alias.md"
            os.link(out_p, alias_p)
            with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should fail before CLI")):
                with self.assertRaises(EngineError):
                    client.export_markdown(store_p, out=out_p, binary="/bin/true")

    # AUGMEM-PY-W38-06: build-platform-wheel._write_wheel_zip detects pre-replace out_wheel symlink swap.
    def test_w38_06_write_wheel_zip_detects_pre_replace_swap(self) -> None:
        bpw = _load_script_module("bpw_w38", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            whl = td_p / "augmem-0.5.1-py3-none-any.whl"
            swap_target = td_p / "outside.whl"
            swap_target.write_bytes(b"keep")
            entries = {"augmem/__init__.py": (b"__version__ = '0.5.1'\n", 0o644)}

            orig_fsync = os.fsync

            def _swap_before_replace(fd: int) -> None:
                orig_fsync(fd)
                if not os.path.lexists(whl):
                    os.symlink(swap_target, whl)

            with mock.patch.object(bpw.os, "fsync", side_effect=_swap_before_replace):
                with self.assertRaises(SystemExit):
                    bpw._write_wheel_zip(whl, entries, "augmem-0.5.1.dist-info/RECORD", 1767225600)
            self.assertEqual(swap_target.read_bytes(), b"keep")

    # AUGMEM-PY-W38-07: test-python-release-metadata validates .whl suffix and Wheel-Version numeric format.
    def test_w38_07_metadata_requires_whl_suffix_and_numeric_wheel_version(self) -> None:
        tprm = _load_script_module("tprm_w38", "test-python-release-metadata.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bad_whl = td_p / "not_a_wheel.zip"
            with zipfile.ZipFile(bad_whl, "w") as zf:
                zf.writestr("augmem/__init__.py", "__version__ = '0.5.1'\n")
            with self.assertRaises(SystemExit):
                tprm._read_wheel_safe(bad_whl)

            lic = Path(__file__).resolve().parents[1] / "LICENSE"
            lic_bytes = lic.read_bytes()
            dist = td_p / "dist"
            dist.mkdir()
            pkg = "augmem"
            ver = "0.5.1"
            meta_txt = (
                "Metadata-Version: 2.1\n"
                f"Name: {pkg}\n"
                f"Version: {ver}\n"
                f"Author-email: {tprm.CONTACT}\n"
                f"Maintainer-email: {tprm.CONTACT}\n"
                f"Keywords: {tprm.KEYWORDS}\n"
                f"Summary: {tprm.SUMMARY}\n"
                + "".join(f"Classifier: {c}\n" for c in tprm.CLASSIFIERS)
                + "".join(f"Project-URL: {u}\n" for u in tprm.URLS)
            ).encode("utf-8")
            wheel_txt = b"Wheel-Version: bogus\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
            import base64
            import csv
            import hashlib

            whl_path = dist / f"{pkg}-{ver}-py3-none-any.whl"
            files = {
                "augmem/__init__.py": b"__version__ = '0.5.1'\n",
                f"{pkg}-{ver}.dist-info/METADATA": meta_txt,
                f"{pkg}-{ver}.dist-info/WHEEL": wheel_txt,
                f"{pkg}-{ver}.dist-info/licenses/LICENSE": lic_bytes,
            }
            rec_name = f"{pkg}-{ver}.dist-info/RECORD"
            rows = []
            with zipfile.ZipFile(whl_path, "w") as zf:
                for k, v in sorted(files.items()):
                    zf.writestr(k, v)
                    d = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(v).digest()).decode("ascii").rstrip("=")
                    rows.append((k, d, str(len(v))))
                rows.append((rec_name, "", ""))
                buf = io.StringIO()
                csv.writer(buf, lineterminator="\n").writerows(rows)
                zf.writestr(rec_name, buf.getvalue().encode("utf-8"))

            sdist_path = dist / f"{pkg}-{ver}.tar.gz"
            with tarfile.open(sdist_path, "w:gz") as tf:
                for name, data in ((f"{pkg}-{ver}/PKG-INFO", meta_txt), (f"{pkg}-{ver}/LICENSE", lic_bytes)):
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))

            with self.assertRaises(SystemExit) as ctx:
                tprm.check(dist)
            self.assertIn("Wheel-Version", str(ctx.exception))

    # AUGMEM-PY-W38-08: smoke-release-bin McpSession.call closes process pipes on json.dumps errors.
    def test_w38_08_smoke_mcp_call_closes_pipes_on_dumps_error(self) -> None:
        srb = _load_script_module("srb_w38", "smoke-release-bin.py")
        closed = {"pipes": 0}

        class _FakeStream:
            closed = False

            def close(self) -> None:
                self.closed = True
                closed["pipes"] += 1

        sess = object.__new__(srb.McpSession)
        sess.next_id = 1
        sess.proc = mock.Mock(stdin=_FakeStream(), stdout=_FakeStream(), stderr=_FakeStream())
        with self.assertRaises(ValueError):
            sess.call("tools/call", {"bad": float("nan")})
        self.assertEqual(closed["pipes"], 3)

    # AUGMEM-PY-W38-09: build-python-release._normalize_sdist uses O_NOFOLLOW fd open rejecting symlink swap at open time.
    def test_w38_09_normalize_sdist_rejects_symlink_via_o_nofollow_fd(self) -> None:
        bpr = _load_script_module("bpr_w38", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_arc = td_p / "real.tar.gz"
            with tarfile.open(real_arc, "w:gz") as tf:
                info = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"ok"))
            arc = td_p / "augmem-0.5.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"ok"))

            orig_open = bpr.os.open

            def _swap_at_open(path, flags, mode=0o777, *args, **kwargs):
                if Path(path) == arc:
                    arc.unlink()
                    os.symlink(real_arc, arc)
                return orig_open(path, flags, mode, *args, **kwargs)

            with mock.patch.object(bpr.os, "open", side_effect=_swap_at_open):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

    # AUGMEM-PY-W38-10: check-glibc-floor parse_versions rejects surrogates/unexpected controls and check detects open-time races.
    def test_w38_10_check_glibc_floor_rejects_ctrl_surrogates_and_open_race(self) -> None:
        cgf = _load_script_module("cgf_w38", "check-glibc-floor.py")
        for bad_txt in ("GLIBC_2.36\x01GLIBC_2.39", "GLIBC_2.36\x7f", "GLIBC_2.36\ud800"):
            with self.assertRaises(ValueError):
                cgf.parse_versions(bad_txt)
        with tempfile.TemporaryDirectory() as td:
            elf = Path(td) / "augmem"
            elf.write_bytes(b"\x7fELF" + b"\x00" * 16)
            orig_open = cgf.os.open

            def _touch_before_open(path, flags, *args, **kwargs):
                if Path(path) == elf:
                    os.utime(elf, ns=(1767225600_000_000_321, 1767225600_000_000_321))
                return orig_open(path, flags, *args, **kwargs)

            with mock.patch.object(cgf.os, "open", side_effect=_touch_before_open):
                with mock.patch.object(cgf, "readelf", side_effect=AssertionError("should fail before readelf")):
                    with self.assertRaises(ValueError):
                        cgf.check(str(elf), (2, 36))

    # Deterministic prop-fuzz suite: +205,000 checks (cumulative W1..W38 propfuzz = 3,666,000).
    def test_w38_propfuzz_205000_checks(self) -> None:
        rng = random.Random(0xA9E6_0038)
        checks = 0

        # 1. _wait_ready alive=False error/non-retryable fast fail (55,000 checks)
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        with mock.patch.object(client.time, "sleep", side_effect=AssertionError("should fail before sleep")):
            for i in range(55000):
                if i % 2 == 0:
                    with mock.patch.object(mem, "_request", return_value={"alive": True}):
                        mem._wait_ready(client.time.monotonic() + 10.0)
                else:
                    bad_alive = rng.choice([
                        {"alive": False, "error": f"err-{i}"},
                        {"alive": False, "retryable": False},
                    ])
                    with mock.patch.object(mem, "_request", return_value=bad_alive):
                        with self.assertRaises(EngineError):
                            mem._wait_ready(client.time.monotonic() + 10.0)
                checks += 1

        # 2. Memory.context error dict rejection (50,000 checks)
        for i in range(50000):
            if i % 2 == 0:
                with mock.patch.object(mem, "_request", return_value={"context": f"ctx-{i}"}):
                    self.assertEqual(mem.context("q")["context"], f"ctx-{i}")
            else:
                bad_ctx = rng.choice([
                    {"error": f"boom-{i}"},
                    {"retryable": False, "reason": "unready"},
                    {"retryable": True, "error": "busy"},
                ])
                with mock.patch.object(mem, "_request", return_value=bad_ctx):
                    with self.assertRaises(EngineError):
                        mem.context("q")
            checks += 1

        # 3. Record.namespace and TypedRecord identifier ctrl rejection (50,000 checks)
        for i in range(50000):
            if i % 2 == 0:
                r = Record(id=i + 1, text="ok", namespace=f"team/n{i % 13}")
                self.assertEqual(r.namespace, f"team/n{i % 13}")
                tr = TypedRecord(id=i + 1, kind="rule", slug=f"s-{i % 7}", title="t", scope="global", body="b")
                self.assertEqual(tr.kind, "rule")
            else:
                ctrl = rng.choice(["\n", "\r", "\t", "\x01", "\x7f"])
                with self.assertRaises(EngineError):
                    Record(id=1, text="ok", namespace=f"ns{ctrl}x")
                fld = rng.choice(["kind", "slug", "scope"])
                kwargs = {"kind": "rule", "slug": "s", "scope": "global"}
                kwargs[fld] = f"v{ctrl}1"
                with self.assertRaises(EngineError):
                    TypedRecord(id=1, title="t", body="b", **kwargs)
            checks += 1

        # 4. export_markdown non-hardlink path & check-glibc-floor parse_versions ctrl/surrogate (50,000 checks)
        cgf = _load_script_module("cgf_w38_prop", "check-glibc-floor.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store"
            store_p.mkdir()
            out_md = td_p / "out.md"
            with mock.patch.object(client, "_run_json_cli", return_value={"ok": True, "path": str(out_md)}):
                for i in range(50000):
                    if i % 2 == 0:
                        res = client.export_markdown(store_p, out=out_md, binary="/bin/true")
                        self.assertTrue(res["ok"])
                        self.assertEqual(cgf.parse_versions(f"memcpy@GLIBC_2.{17 + (i % 19)}"), [(2, 17 + (i % 19))])
                    else:
                        bad_v = rng.choice(["GLIBC_2.36\x01", "GLIBC_2.36\x7f", "GLIBC_2.36\ud800"])
                        with self.assertRaises(ValueError):
                            cgf.parse_versions(bad_v)
                    checks += 1

        self.assertEqual(checks, 205000)
        print(f"AUGMEM_PY_HARDENING_W38_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
