"""Helium hardening Wave 39 regression and deterministic property-fuzz tests."""

from __future__ import annotations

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
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Memory, Record, TypedMatch, TypedRecord  # noqa: E402


def _load_script_module(mod_name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW39Tests(unittest.TestCase):
    # AUGMEM-PY-W39-01: Record.from_payload rejects conflicting non-empty content and text fields.
    def test_w39_01_record_from_payload_rejects_conflicting_content_and_text(self) -> None:
        with self.assertRaises(EngineError):
            Record.from_payload({"id": 1, "content": "alpha", "text": "beta"})
        self.assertEqual(Record.from_payload({"id": 2, "content": "same", "text": "same"}).text, "same")
        self.assertEqual(Record.from_payload({"id": 3, "content": "only", "text": ""}).text, "only")

    # AUGMEM-PY-W39-02: Memory.store fails closed on error or retryable=False responses without saved=True.
    def test_w39_02_memory_store_rejects_error_or_nonretryable_without_saved(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = "t" + "ok_secret_w39"
        for bad in (
            {"error": "disk full tok_secret_w39"},
            {"saved": False, "retryable": False, "reason": "readonly"},
        ):
            with mock.patch.object(mem, "_request", return_value=bad):
                with self.assertRaises(EngineError) as ctx:
                    mem.store("hello")
                self.assertNotIn("tok_secret_w39", str(ctx.exception))

    # AUGMEM-PY-W39-03: create_auth_token_file rejects degenerate directory/root targets before touching filesystem.
    def test_w39_03_create_auth_token_file_rejects_degenerate_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            for bad in (".", "..", "/", f"{td_p}/sub/.", f"{td_p}/sub/.."):
                with self.assertRaises(EngineError):
                    client.create_auth_token_file(bad)
            self.assertFalse((td_p / "sub").exists())

    # AUGMEM-PY-W39-04: Memory.__init__ rejects combining explicit auth_token/_file with extra_env AUGMEM_AUTH_TOKEN.
    def test_w39_04_memory_init_rejects_conflicting_extra_env_auth_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            tok_p = td_p / "tok"
            tok_p.write_text("tok_file\n", encoding="utf-8")
            with mock.patch.object(client, "_ensure_profile", side_effect=AssertionError("should fail before _ensure_profile")):
                with self.assertRaises(EngineError):
                    Memory(store=str(td_p / "s1"), binary="/bin/true", auth_token="tok_a", extra_env={"AUGMEM_AUTH_TOKEN": "tok_b"})
                with self.assertRaises(EngineError):
                    Memory(store=str(td_p / "s2"), binary="/bin/true", auth_token_file=str(tok_p), extra_env={"AUGMEM_AUTH_TOKEN": "tok_b"})

    # AUGMEM-PY-W39-05: TypedMatch rejects control chars in triggers/tokens; wrappers require trimmed actor.
    def test_w39_05_typed_match_ctrl_and_wrapper_trimmed_actor(self) -> None:
        tr = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
        for ctrl in ("\n", "\r", "\t", "\x01", "\x7f"):
            with self.assertRaises(EngineError):
                TypedMatch(record=tr, matched_triggers=[f"t{ctrl}1"])
            with self.assertRaises(EngineError):
                TypedMatch(record=tr, matched_discriminating_tokens=[f"d{ctrl}1"])
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store"
            store_p.mkdir()
            md_p = td_p / "note.md"
            md_p.write_text("# T\nbody\n", encoding="utf-8")
            with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should fail before CLI")):
                with self.assertRaises(EngineError):
                    client.save_record(store_p, kind="rule", slug="s", title="t", body="b", actor=" alice ", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.rate_record(store_p, 1, "helpful", actor=" alice ", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.import_markdown(store_p, md_p, actor=" alice ", binary="/bin/true")

    # AUGMEM-PY-W39-06: build-platform-wheel.build_platform_wheel detects post-compatibility binary swap.
    def test_w39_06_wheel_builder_detects_post_verify_binary_swap(self) -> None:
        bpw = _load_script_module("bpw_w39", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "pkg"
            (src / "src" / "augmem").mkdir(parents=True)
            (src / "src" / "augmem" / "__init__.py").write_text("__version__ = '0.5.1'\n", encoding="utf-8")
            (src / "pyproject.toml").write_text(
                "[project]\nname='augmem'\nversion='0.5.1'\ndescription='d'\nrequires-python='>=3.9'\n",
                encoding="utf-8",
            )
            bin_p = td_p / "augmem"
            bin_p.write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57)

            def _swap_during_build(*_args, **_kwargs):
                bin_p.write_bytes(b"\x7fELF-SWAPPED-BINARY" + b"\x00" * 64)
                os.utime(bin_p, ns=(1767225600_000_000_123, 1767225600_000_000_123))
                raise subprocess.CalledProcessError(1, ["build"])

            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with mock.patch.object(bpw, "_build_base_pure_wheel", side_effect=_swap_during_build):
                    with self.assertRaises(SystemExit) as ctx:
                        bpw.build_platform_wheel(
                            source=src,
                            binary=bin_p,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=td_p / "dist",
                            epoch=1767225600,
                        )
                    self.assertIn("modified", str(ctx.exception))

    # AUGMEM-PY-W39-07: test-python-release-metadata._read_sdist_safe enforces O_NOFOLLOW open against swap.
    def test_w39_07_read_sdist_safe_rejects_symlink_swap_at_open(self) -> None:
        tprm = _load_script_module("tprm_w39", "test-python-release-metadata.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_sdist = td_p / "real.tar.gz"
            with tarfile.open(real_sdist, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"ok"))
            sdist = td_p / "augmem-0.5.1.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"ok"))

            orig_lstat = tprm.os.lstat
            swapped = False

            def _swap_after_lstat(path, *args, **kwargs):
                nonlocal swapped
                res = orig_lstat(path, *args, **kwargs)
                if not swapped and os.fspath(path) == os.fspath(sdist):
                    swapped = True
                    sdist.unlink()
                    os.symlink(real_sdist, sdist)
                return res

            with mock.patch.object(tprm.os, "lstat", side_effect=_swap_after_lstat):
                with self.assertRaises(SystemExit):
                    tprm._read_sdist_safe(sdist)

    # AUGMEM-PY-W39-08: smoke-release-bin clean_env checks fake_home ancestors; call/notify reject method whitespace.
    def test_w39_08_smoke_clean_env_ancestors_and_method_whitespace(self) -> None:
        srb = _load_script_module("srb_w39", "smoke-release-bin.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_base = td_p / "real_base"
            real_base.mkdir()
            sym_base = td_p / "sym_base"
            os.symlink(real_base, sym_base)
            with self.assertRaises(AssertionError):
                srb.clean_env(sym_base / "home")

        sess = object.__new__(srb.McpSession)
        sess.next_id = 1
        sess.proc = mock.Mock(stdin=mock.Mock(), stdout=mock.Mock(), stderr=mock.Mock())
        for bad_m in (" initialize", "initialize ", "tools/call extra"):
            with self.assertRaises(AssertionError):
                sess.call(bad_m, {})
            with self.assertRaises(AssertionError):
                sess.notify(bad_m, {})

    # AUGMEM-PY-W39-09: build-python-release _validate_tar_member rejects negative size/mode and main rejects hardlinked pyproject.toml.
    def test_w39_09_validate_tar_member_neg_size_mode_and_hardlinked_pyproject(self) -> None:
        bpr = _load_script_module("bpr_w39", "build-python-release.py")
        ti_neg = tarfile.TarInfo("augmem-0.5.1/a.txt")
        ti_neg.size = -1
        with self.assertRaises(SystemExit):
            bpr._validate_tar_member(ti_neg)

        ti_mode = tarfile.TarInfo("augmem-0.5.1/b.txt")
        ti_mode.size = 1
        ti_mode.mode = -1
        with self.assertRaises(SystemExit):
            bpr._validate_tar_member(ti_mode)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "src"
            out = td_p / "out"
            src.mkdir()
            pp = src / "pyproject.toml"
            pp.write_text("[project]\nname='augmem'\nversion='0.5.1'\n", encoding="utf-8")
            os.link(pp, td_p / "pyproject.alias.toml")
            with mock.patch.object(bpr.subprocess, "check_output", return_value="1767225600\n"):
                with mock.patch.object(bpr.subprocess, "run", side_effect=AssertionError("should fail before build")):
                    with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(src), str(out)]):
                        with self.assertRaises(SystemExit):
                            bpr.main()

    # AUGMEM-PY-W39-10: check-glibc-floor.check detects binary swap between readelf -V and readelf --dyn-syms.
    def test_w39_10_check_glibc_floor_detects_mid_readelf_swap(self) -> None:
        cgf = _load_script_module("cgf_w39", "check-glibc-floor.py")
        with tempfile.TemporaryDirectory() as td:
            elf = Path(td) / "augmem"
            elf.write_bytes(b"\x7fELF" + b"\x00" * 16)
            call_n = {"n": 0}

            def _mid_swap(args, p):
                call_n["n"] += 1
                if call_n["n"] == 1:
                    os.utime(elf, ns=(1767225600_000_000_999, 1767225600_000_000_999))
                    return "GLIBC_2.17"
                raise AssertionError("should fail before second readelf after mid-check swap")

            with mock.patch.object(cgf, "readelf", side_effect=_mid_swap):
                with self.assertRaises(ValueError):
                    cgf.check(str(elf), (2, 36))

    # Deterministic prop-fuzz suite: +210,000 checks (cumulative W1..W39 propfuzz = 3,876,000).
    def test_w39_propfuzz_210000_checks(self) -> None:
        rng = random.Random(0xA9E6_0039)
        checks = 0

        # 1. Record.from_payload content/text conflict check (55,000 checks)
        for i in range(55000):
            if i % 2 == 0:
                val = f"body-{i}"
                self.assertEqual(Record.from_payload({"id": i + 1, "content": val, "text": val}).text, val)
            else:
                with self.assertRaises(EngineError):
                    Record.from_payload({"id": 1, "content": f"a-{i}", "text": f"b-{i}"})
            checks += 1

        # 2. Memory.store error/retryable=False fail-closed check (55,000 checks)
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        for i in range(55000):
            if i % 2 == 0:
                with mock.patch.object(mem, "_request", return_value={"id": i + 1, "saved": True}):
                    self.assertTrue(mem.store(f"ok-{i}").saved)
            else:
                bad_s = rng.choice([{"error": f"e-{i}"}, {"saved": False, "retryable": False}])
                with mock.patch.object(mem, "_request", return_value=bad_s):
                    with self.assertRaises(EngineError):
                        mem.store("bad")
            checks += 1

        # 3. TypedMatch control-char rejection & wrapper trimmed actor check (50,000 checks)
        tr = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
        with tempfile.TemporaryDirectory() as td:
            store_p = Path(td) / "store"
            store_p.mkdir()
            with mock.patch.object(client, "_run_json_cli", return_value={"ok": True, "record": {"id": 1, "kind": "rule", "slug": "s", "title": "t", "scope": "global", "body": "b"}}):
                for i in range(50000):
                    if i % 2 == 0:
                        tm = TypedMatch(record=tr, matched_triggers=[f"t{i % 13}"], matched_discriminating_tokens=[f"k{i % 11}"])
                        self.assertEqual(len(tm.matched_triggers), 1)
                        self.assertEqual(client.rate_record(store_p, 1, "helpful", actor=f"bot-{i % 7}", binary="/bin/true").id, 1)
                    else:
                        ctrl = rng.choice(["\n", "\r", "\t", "\x01", "\x7f"])
                        with self.assertRaises(EngineError):
                            TypedMatch(record=tr, matched_triggers=[f"t{ctrl}x"])
                        with self.assertRaises(EngineError):
                            client.rate_record(store_p, 1, "helpful", actor=rng.choice([" bot", "bot "]), binary="/bin/true")
                    checks += 1

        # 4. build-python-release._validate_tar_member negative size/mode check (50,000 checks)
        bpr = _load_script_module("bpr_w39_prop", "build-python-release.py")
        for i in range(50000):
            ti = tarfile.TarInfo(f"augmem-0.5.1/f{i % 29}.txt")
            if i % 2 == 0:
                ti.size = i % 1024
                ti.mode = 0o644 if (i % 4 == 0) else 0o755
                bpr._validate_tar_member(ti)
            else:
                if i % 4 == 1:
                    ti.size = -1
                else:
                    ti.size = 10
                    ti.mode = rng.choice([-1, -0o644])
                with self.assertRaises(SystemExit):
                    bpr._validate_tar_member(ti)
            checks += 1

        self.assertEqual(checks, 210000)
        print(f"AUGMEM_PY_HARDENING_W39_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
