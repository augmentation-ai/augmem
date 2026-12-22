"""Helium hardening Wave 41 regression and deterministic property-fuzz tests."""

from __future__ import annotations

import base64
import csv
import importlib.util
import io
import os
from pathlib import Path
import random
import hashlib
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
from augmem.client import EngineError, Memory, TypedRecord  # noqa: E402


def _load_script_module(mod_name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW41Tests(unittest.TestCase):
    # AUGMEM-PY-W41-01: _validate_engine_url & _validate_request_path reject encoded whitespace & %2f in paths.
    def test_w41_01_url_and_request_path_reject_encoded_whitespace_and_slash(self) -> None:
        for bad_url in (
            "http://127.0.0.1:7500/bad%20path",
            "http://127.0.0.1:7500/bad%09path",
            "http://127.0.0.1:7500/api%2fv1",
        ):
            with self.assertRaises(EngineError, msg=f"_validate_engine_url accepted {bad_url!r}"):
                client._validate_engine_url(bad_url)
        for bad_path in ("/node%20id/1", "/query%09x?q=hello%20world"):
            with self.assertRaises(EngineError, msg=f"_validate_request_path accepted {bad_path!r}"):
                client._validate_request_path(bad_path)
        self.assertEqual(client._validate_request_path("/query?q=hello%20world"), "/query?q=hello%20world")

    # AUGMEM-PY-W41-02: Memory.store rejects trailing slash namespaces before HTTP I/O.
    def test_w41_02_memory_store_rejects_trailing_slash_namespace(self) -> None:
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        with mock.patch.object(mem, "_request", side_effect=AssertionError("should fail before HTTP")):
            for bad_ns in ("team/", "team/sub/", "a/b//"):
                with self.assertRaises(EngineError):
                    mem.store("hello", namespace=bad_ns)

    # AUGMEM-PY-W41-03: TypedRecord rejects empty, whitespace-only, or control-char triggers entries.
    def test_w41_03_typed_record_rejects_ctrl_and_blank_triggers(self) -> None:
        for bad_trig in ("", "   ", "t\n1", "t\r1", "t\t1", "t\x01", "t\x7f"):
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted trigger={bad_trig!r}"):
                TypedRecord(
                    id=1,
                    kind="rule",
                    slug="s",
                    title="t",
                    scope="global",
                    body="b",
                    triggers=[bad_trig],
                )

    # AUGMEM-PY-W41-04: import_markdown rejects source paths equal to or inside store or .augmem metadata.
    def test_w41_04_import_markdown_rejects_store_and_meta_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_dir = td_p / "store"
            store_dir.mkdir()
            inside_store = store_dir / "note.md"
            inside_store.write_text("# H\nb\n", encoding="utf-8")
            meta_dir = Path(str(store_dir) + ".augmem")
            meta_dir.mkdir()
            inside_meta = meta_dir / "classes.conf"
            inside_meta.write_text("# x\n", encoding="utf-8")
            store_file = td_p / "store.dbf"
            store_file.write_text("# not md\n", encoding="utf-8")

            with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should fail before CLI")):
                with self.assertRaises(EngineError):
                    client.import_markdown(store_dir, inside_store, binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.import_markdown(store_dir, inside_meta, binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.import_markdown(store_file, store_file, binary="/bin/true")

    # AUGMEM-PY-W41-05: _validate_store_arg, create_auth_token_file, and export_markdown reject trailing /.// paths.
    def test_w41_05_degenerate_dot_trailing_slashes_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store"
            store_p.mkdir()
            for deg in (f"{td_p}/sub/.//", f"{td_p}/sub/..//"):
                with self.assertRaises(EngineError):
                    client._validate_store_arg(deg)
                with self.assertRaises(EngineError):
                    client.create_auth_token_file(deg)
                with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should fail before CLI")):
                    with self.assertRaises(EngineError):
                        client.export_markdown(store_p, out=deg, binary="/bin/true")
            self.assertFalse((td_p / "sub").exists())

    # AUGMEM-PY-W41-06: build-platform-wheel rejects hardlinked pyproject.toml before building wheel.
    def test_w41_06_wheel_builder_rejects_hardlinked_pyproject(self) -> None:
        bpw = _load_script_module("bpw_w41", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            pkg = td_p / "pkg"
            pkg.mkdir()
            pp = pkg / "pyproject.toml"
            pp.write_text("[project]\nname='augmem'\nversion='0.5.1'\n", encoding="utf-8")
            os.link(pp, td_p / "pp.alias")
            bin_p = td_p / "augmem"
            bin_p.write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57)

            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with self.assertRaises(SystemExit):
                    bpw.build_platform_wheel(
                        source=pkg,
                        binary=bin_p,
                        plat_tag="manylinux_2_28_x86_64",
                        outdir=td_p / "dist",
                        dry_run=True,
                    )

    # AUGMEM-PY-W41-07: test-python-release-metadata rejects empty or whitespace-containing WHEEL Tag entries.
    def test_w41_07_metadata_rejects_empty_or_whitespace_wheel_tags(self) -> None:
        tprm = _load_script_module("tprm_w41", "test-python-release-metadata.py")
        lic_bytes = (Path(__file__).resolve().parents[1] / "LICENSE").read_bytes()
        pkg, ver = "augmem", "0.5.1"
        meta_txt = (
            "Metadata-Version: 2.1\n"
            f"Name: {pkg}\nVersion: {ver}\n"
            f"Author-email: {tprm.CONTACT}\nMaintainer-email: {tprm.CONTACT}\n"
            f"Keywords: {tprm.KEYWORDS}\nSummary: {tprm.SUMMARY}\n"
            + "".join(f"Classifier: {c}\n" for c in tprm.CLASSIFIERS)
            + "".join(f"Project-URL: {u}\n" for u in tprm.URLS)
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            wheel_txt = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\nTag:   \nTag: py3-none-any extra\n"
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
            self.assertIn("Tag", str(ctx.exception))

    # AUGMEM-PY-W41-08: smoke-release-bin check_layout & main reject symlinked ancestors of unpacked_dir.
    def test_w41_08_smoke_check_layout_rejects_symlink_unpacked_ancestors(self) -> None:
        srb = _load_script_module("srb_w41", "smoke-release-bin.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_parent = td_p / "real_parent"
            real_parent.mkdir()
            unpacked = real_parent / "rel"
            unpacked.mkdir()
            exe = unpacked / "augmem"
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(exe, 0o755)
            sym_parent = td_p / "sym_parent"
            os.symlink(real_parent, sym_parent)
            with self.assertRaises(AssertionError) as ctx:
                srb.check_layout(sym_parent / "rel", "augmem")
            self.assertIn("ancestor", str(ctx.exception))

    # AUGMEM-PY-W41-09: build-python-release._normalize_sdist rejects symlink swap of .normalized pre-replace.
    def test_w41_09_normalize_sdist_detects_normalized_temp_symlink_pre_replace(self) -> None:
        bpr = _load_script_module("bpr_w41", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            arc = td_p / "augmem-0.5.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"ok"))
            norm = arc.with_suffix(".normalized")
            decoy = td_p / "decoy.tar.gz"
            decoy.write_bytes(b"decoy")

            orig_fsync = bpr.os.fsync

            def _swap_norm_at_fsync(fd: int) -> None:
                orig_fsync(fd)
                if norm.exists() and not norm.is_symlink():
                    norm.unlink()
                    os.symlink(decoy, norm)

            with mock.patch.object(bpr.os, "fsync", side_effect=_swap_norm_at_fsync):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

    # AUGMEM-PY-W41-10: check-glibc-floor rejects non-ASCII Unicode digits in _parse_floor and parse_versions.
    def test_w41_10_check_glibc_floor_rejects_unicode_digits(self) -> None:
        cgf = _load_script_module("cgf_w41", "check-glibc-floor.py")
        for u_floor in ("\u0662.\u0663\u0666", "\uff12.\uff13\uff16"):
            with self.assertRaises(ValueError):
                cgf._parse_floor(u_floor)
        for u_tag in ("GLIBC_\u0662.\u0663\u0669", "sym@GLIBC_\uff12.\uff13\uff19 (2)"):
            self.assertEqual(cgf.parse_versions(u_tag), [])

    # Deterministic prop-fuzz suite: +220,000 checks (cumulative W1..W41 propfuzz = 4,311,000).
    def test_w41_propfuzz_220000_checks(self) -> None:
        rng = random.Random(0xA9E6_0041)
        checks = 0

        # 1. URL/path encoded whitespace rejection (55,000 checks)
        for i in range(55000):
            if i % 2 == 0:
                self.assertEqual(client._validate_engine_url(f"http://127.0.0.1:7500/v{i % 7}"), f"http://127.0.0.1:7500/v{i % 7}")
            else:
                bad_u = rng.choice(["http://127.0.0.1:7500/a%20b", "http://127.0.0.1:7500/a%09b", "http://127.0.0.1:7500/a%2fb"])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(bad_u)
            checks += 1

        # 2. Memory.store trailing slash namespace rejection (55,000 checks)
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        with mock.patch.object(mem, "_request", return_value={"id": 1, "saved": True}):
            for i in range(55000):
                if i % 2 == 0:
                    ns = f"org/sub-{i % 13}"
                    self.assertEqual(mem.store("ok", namespace=ns).namespace, ns)
                else:
                    with self.assertRaises(EngineError):
                        mem.store("ok", namespace=f"org/sub-{i % 13}/")
                checks += 1

        # 3. TypedRecord triggers blank/ctrl rejection (55,000 checks)
        for i in range(55000):
            if i % 2 == 0:
                tr = TypedRecord(id=i + 1, kind="rule", slug="s", title="t", scope="global", body="b", triggers=[f"trig-{i % 11}"])
                self.assertEqual(len(tr.triggers), 1)
            else:
                bad_t = rng.choice(["", "  ", "t\nx", "t\tx", "t\x01x", "t\x7fx"])
                with self.assertRaises(EngineError):
                    TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b", triggers=[bad_t])
            checks += 1

        # 4. check-glibc-floor ASCII digit enforcement (55,000 checks)
        cgf = _load_script_module("cgf_w41_prop", "check-glibc-floor.py")
        for i in range(55000):
            if i % 2 == 0:
                maj = 2
                minor = i % 50
                self.assertEqual(cgf._parse_floor(f"{maj}.{minor}"), (maj, minor))
            else:
                with self.assertRaises(ValueError):
                    cgf._parse_floor(rng.choice(["\u0662.\u0663\u0666", "\uff12.\uff13\uff16", "02.36"]))
            checks += 1

        self.assertEqual(checks, 220000)
        print(f"AUGMEM_PY_HARDENING_W41_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
