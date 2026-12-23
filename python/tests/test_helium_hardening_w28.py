#!/usr/bin/env python3
"""Wave 28 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import os
import random
import tarfile
import tempfile
import types
import zipfile
from pathlib import Path
from unittest import mock
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path if "sys" in globals() else False:
    pass

import sys  # noqa: E402

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Hit, Memory, Receipt, Record  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w28", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w28", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w28", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w28", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w28", "test-python-release-metadata.py")


class HeliumHardeningW28Tests(unittest.TestCase):
    # AUGMEM-PY-W28-01: _validate_token_str rejects non-ASCII and internal whitespace tokens.
    def test_w28_01_validate_token_str_rejects_non_ascii_and_inner_whitespace(self) -> None:
        self.assertEqual(client._validate_token_str("tok-ascii_01\r\n", "tok"), "tok-ascii_01")
        for bad_tok in ("tok\u00e9", "tok en", "tok\ten", "tok\u00a0en"):
            with self.assertRaises(EngineError, msg=f"_validate_token_str accepted {bad_tok!r}"):
                client._validate_token_str(bad_tok, "augmem auth_token")

    # AUGMEM-PY-W28-02: _normalize_ns_prefix rejects slash-only and double-slash namespaces.
    def test_w28_02_normalize_ns_prefix_rejects_slash_only_and_double_slash(self) -> None:
        self.assertIsNone(Memory._normalize_ns_prefix(""))
        self.assertIsNone(Memory._normalize_ns_prefix("   "))
        self.assertEqual(Memory._normalize_ns_prefix("team/alpha/"), "team/alpha")
        for bad_ns in ("/", "///", "team//", " / "):
            with self.assertRaises(EngineError, msg=f"_normalize_ns_prefix accepted {bad_ns!r}"):
                Memory._normalize_ns_prefix(bad_ns)

    # AUGMEM-PY-W28-03: _validate_json_finite inspects nested non-dict Mapping objects (MappingProxyType).
    def test_w28_03_validate_json_finite_checks_nested_mapping_proxy(self) -> None:
        for bad_proxy in (
            {"meta": types.MappingProxyType({"bad": float("nan")})},
            {"meta": types.MappingProxyType({"bad": float("inf")})},
            {"meta": types.MappingProxyType({"k\ud800": "ok"})},
            {"meta": types.MappingProxyType({"ok": "v\udfff"})},
        ):
            with self.assertRaises(EngineError, msg=f"_validate_json_finite missed MappingProxyType: {bad_proxy!r}"):
                client._validate_json_finite(bad_proxy, "request body")

    # AUGMEM-PY-W28-04: Receipt, Hit, and Record reject NUL bytes in metadata identifier fields.
    def test_w28_04_receipt_hit_and_record_reject_nul_in_metadata(self) -> None:
        with self.assertRaises(EngineError):
            Receipt(id=1, saved=True, namespace="ns\x00evil")
        with self.assertRaises(EngineError):
            Hit(id=1, score=0.5, text="ok", namespace="ns\x00evil")
        for field_name in ("namespace", "title", "actor"):
            kw = dict(id=1, text="body", namespace="ns", title="t", actor="a")
            kw[field_name] = "bad\x00id"
            with self.assertRaises(EngineError, msg=f"Record accepted NUL in {field_name}"):
                Record(**kw)  # type: ignore[arg-type]

    # AUGMEM-PY-W28-05: Memory(url=...) validates any non-None url instead of ignoring falsy url with store=.
    def test_w28_05_memory_init_validates_non_none_falsy_url(self) -> None:
        with mock.patch.object(client, "_find_binary", side_effect=RuntimeError("_find_binary invoked")):
            for bad_url in ("", 0, [], {}):
                with self.assertRaises(EngineError, msg=f"Memory silently accepted url={bad_url!r}"):
                    Memory(store="/nonexistent/store", url=bad_url)  # type: ignore[arg-type]

    # AUGMEM-PY-W28-06: build-platform-wheel refuses symlinked ancestor before mkdir/resolve.
    def test_w28_06_build_platform_wheel_refuses_symlink_outdir_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            (src / "pyproject.toml").write_text('[project]\nname="augmem"\nversion="0.5.1"\n', encoding="utf-8")
            fake_bin = root / "augmem"
            fake_bin.write_bytes(b"\x7fELF" + b"\x00" * 60)
            real_parent = root / "real_parent"
            real_parent.mkdir()
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_parent)
            out_dir = sym_parent / "sub" / "dist"

            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with self.assertRaises(SystemExit):
                    bpw.build_platform_wheel(
                        source=src,
                        binary=fake_bin,
                        plat_tag="manylinux_2_28_x86_64",
                        outdir=out_dir,
                        epoch=1767225600,
                        dry_run=True,
                    )
                with mock.patch.object(
                    bpw.sys,
                    "argv",
                    [
                        "build-platform-wheel.py",
                        "--source",
                        str(src),
                        "--binary",
                        str(fake_bin),
                        "--plat-tag",
                        "manylinux_2_28_x86_64",
                        "--outdir",
                        str(out_dir),
                        "--dry-run",
                    ],
                ):
                    with self.assertRaises(SystemExit):
                        bpw.main()

    # AUGMEM-PY-W28-07: build-python-release _validate_tar_member rejects linkname and non-zero dir size.
    def test_w28_07_validate_tar_member_rejects_linkname_and_nonzero_dir_size(self) -> None:
        ti_reg = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
        ti_reg.type = tarfile.REGTYPE
        ti_reg.linkname = "../secret"
        with self.assertRaises(SystemExit):
            bpr._validate_tar_member(ti_reg)

        ti_dir = tarfile.TarInfo("augmem-0.5.1/pkg")
        ti_dir.type = tarfile.DIRTYPE
        ti_dir.size = 128
        with self.assertRaises(SystemExit):
            bpr._validate_tar_member(ti_dir)

    # AUGMEM-PY-W28-08: test-python-release-metadata verifies sdist top-level PKG-INFO path matches Name-Version.
    def test_w28_08_release_metadata_sdist_topdir_identity_parity(self) -> None:
        lic_bytes = (REPO_ROOT / "LICENSE").read_bytes()
        meta_bytes = (
            "Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n"
            f"Summary: {trm.SUMMARY}\nAuthor-email: {trm.CONTACT}\nMaintainer-email: {trm.CONTACT}\n"
            f"Keywords: {trm.KEYWORDS}\n"
            + "".join(f"Project-URL: {u}\n" for u in trm.URLS)
            + "".join(f"Classifier: {c}\n" for c in trm.CLASSIFIERS)
            + "\nbody\n"
        ).encode("utf-8")
        wheel_bytes = b"Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            entries = {
                "augmem/__init__.py": b"__version__ = '0.5.1'\n",
                "augmem-0.5.1.dist-info/METADATA": meta_bytes,
                "augmem-0.5.1.dist-info/WHEEL": wheel_bytes,
                "augmem-0.5.1.dist-info/licenses/LICENSE": lic_bytes,
            }
            rec_lines = []
            for k, v in sorted(entries.items()):
                dg = base64.urlsafe_b64encode(hashlib.sha256(v).digest()).rstrip(b"=").decode("ascii")
                rec_lines.append(f"{k},sha256={dg},{len(v)}")
            rec_lines.append("augmem-0.5.1.dist-info/RECORD,,")
            entries["augmem-0.5.1.dist-info/RECORD"] = ("\n".join(rec_lines) + "\n").encode("utf-8")

            with zipfile.ZipFile(dist / "augmem-0.5.1-py3-none-any.whl", "w") as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            # Spoofed sdist top-level directory wrong_pkg-9.9.9/ despite valid outer filename.
            with tarfile.open(dist / "augmem-0.5.1.tar.gz", "w:gz") as tf:
                for k, v in (("wrong_pkg-9.9.9/PKG-INFO", meta_bytes), ("wrong_pkg-9.9.9/LICENSE", lic_bytes)):
                    ti = tarfile.TarInfo(k)
                    ti.size = len(v)
                    tf.addfile(ti, io.BytesIO(v))
            with self.assertRaises(SystemExit):
                trm.check(dist)

    # AUGMEM-PY-W28-09: smoke-release-bin check_layout rejects symlinked required subdirectories.
    def test_w28_09_check_layout_rejects_symlink_subdir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            unpacked = root / "release"
            unpacked.mkdir()
            (unpacked / "augmem").write_bytes(b"bin")
            (unpacked / "augmem").chmod(0o755)
            for rel in (
                "LICENSE",
                "NOTICE",
                "THIRD_PARTY_NOTICES.md",
                "LICENSING.md",
                "PRIVACY.md",
                "plugins/README.md",
                "README.md",
                "CHANGELOG.md",
                "MODELS.md",
                "SECURITY.md",
                "INTEGRATIONS.md",
                "examples/quickstart.py",
                "bench/longmemeval_retrieval.py",
                "python/pyproject.toml",
            ):
                p = unpacked / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("ok\n", encoding="utf-8")
            (unpacked / "templates").mkdir()
            ext_scripts = root / "external_scripts"
            ext_scripts.mkdir()
            (ext_scripts / "fetch-models.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (unpacked / "scripts").symlink_to(ext_scripts)
            with self.assertRaises(AssertionError):
                srb.check_layout(unpacked, "augmem")

    # AUGMEM-PY-W28-10: check-glibc-floor readelf() rejects empty args and whitespace in args.
    def test_w28_10_readelf_rejects_empty_or_whitespace_args(self) -> None:
        with mock.patch.object(cgf.subprocess, "run", side_effect=RuntimeError("subprocess invoked")):
            for bad_args in ([], (), [""], ["   "], ["-V --evil"], ["-V\t-s"]):
                with self.assertRaises(ValueError, msg=f"readelf accepted args={bad_args!r}"):
                    cgf.readelf(bad_args, "/usr/bin/true")  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +135,000 checks (cumulative W1..W28 propfuzz = 1,841,000).
    def test_w28_propfuzz_135000_checks(self) -> None:
        rng = random.Random(0xA9E6_0028)
        checks = 0

        # 1. _validate_token_str valid vs whitespace/non-ASCII (35,000 checks)
        for i in range(35000):
            if i % 2 == 0:
                tok = f"tok-{i}-{rng.randint(100, 999)}"
                self.assertEqual(client._validate_token_str(tok + "\n", "pf"), tok)
            else:
                bad = rng.choice([f"t{i} x", f"t{i}\u00e9", f"t{i}\t1", f"t{i}\u00a0z"])
                with self.assertRaises(EngineError):
                    client._validate_token_str(bad, "pf")
            checks += 1

        # 2. _normalize_ns_prefix & _validate_json_finite MappingProxyType (35,000 checks)
        for i in range(35000):
            if i % 2 == 0:
                ns = f"team/s{i % 300}"
                self.assertEqual(Memory._normalize_ns_prefix(ns + "/"), ns)
                client._validate_json_finite({"m": types.MappingProxyType({"k": i * 0.5})}, "pf")
            else:
                if i % 4 == 1:
                    bad_ns = rng.choice(["/", "///", f"ns{i}//", " / "])
                    with self.assertRaises(EngineError):
                        Memory._normalize_ns_prefix(bad_ns)
                else:
                    bad_v = rng.choice([float("nan"), float("inf"), "x\ud800"])
                    with self.assertRaises(EngineError):
                        client._validate_json_finite({"m": types.MappingProxyType({"v": bad_v})}, "pf")
            checks += 1

        # 3. Receipt/Hit/Record metadata NUL & tar member validation (35,000 checks)
        for i in range(35000):
            if i % 2 == 0:
                r = Record(id=i + 1, text=f"body-{i}", namespace="ns", title="t", actor="a")
                self.assertEqual(r.id, i + 1)
                ti = tarfile.TarInfo(f"augmem-0.5.1/f{i}.py")
                ti.type = tarfile.REGTYPE
                bpr._validate_tar_member(ti)
            else:
                if i % 4 == 1:
                    with self.assertRaises(EngineError):
                        Hit(id=i + 1, score=0.1, text="ok", namespace=f"ns\x00{i}")
                else:
                    ti = tarfile.TarInfo(f"augmem-0.5.1/d{i}")
                    ti.type = tarfile.DIRTYPE if i % 8 == 3 else tarfile.REGTYPE
                    if ti.type == tarfile.DIRTYPE:
                        ti.size = (i % 9) + 1
                    else:
                        ti.linkname = f"link_{i}"
                    with self.assertRaises(SystemExit):
                        bpr._validate_tar_member(ti)
            checks += 1

        # 4. readelf args validation (30,000 checks)
        with mock.patch.object(cgf.subprocess, "run") as m_run:
            m_run.return_value = mock.Mock(stdout="GLIBC_2.36")
            for i in range(30000):
                if i % 2 == 0:
                    arg = "-V" if i % 4 == 0 else "--dyn-syms"
                    self.assertEqual(cgf.readelf([arg], "/bin/sh"), "GLIBC_2.36")
                else:
                    bad_a = rng.choice([[], ["  "], [f"-V {i}"], [f"-V\t{i}"]])
                    with self.assertRaises(ValueError):
                        cgf.readelf(bad_a, "/bin/sh")
                checks += 1

        self.assertGreaterEqual(checks, 135000)
        print(f"AUGMEM_PY_HARDENING_W28_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
