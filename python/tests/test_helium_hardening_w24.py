#!/usr/bin/env python3
"""Wave 24 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import os
import random
import stat
import sys
import tarfile
import tempfile
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Memory, Record  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w24", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w24", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w24", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w24", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w24", "test-python-release-metadata.py")


class _BadPathLike:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def __fspath__(self) -> str:
        raise self._exc


class HeliumHardeningW24Tests(unittest.TestCase):
    # AUGMEM-PY-W24-01: Record.__post_init__ validates namespace, title, and actor are surrogate-free strings.
    def test_w24_01_record_post_init_validates_namespace_title_actor(self) -> None:
        ok = Record(id=1, text="hello", namespace="ns/a", title="t", actor="bot")
        self.assertEqual(ok.namespace, "ns/a")
        for field_name in ("namespace", "title", "actor"):
            for bad_val in (123, ["x"], "bad\ud800val", "bad\udfffval"):
                kw = {"id": 1, "text": "hello", field_name: bad_val}
                with self.assertRaises(EngineError, msg=f"Record accepted {field_name}={bad_val!r}"):
                    Record(**kw)  # type: ignore[arg-type]

    # AUGMEM-PY-W24-02: _write_private_atomic refuses symlink ancestors and invalid permission modes.
    def test_w24_02_write_private_atomic_symlink_ancestors_and_mode_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_sub = root / "real_sub"
            real_sub.mkdir()
            sym_sub = root / "sym_sub"
            sym_sub.symlink_to(real_sub)
            with self.assertRaises(EngineError):
                client._write_private_atomic(sym_sub / "cfg.json", b"{}", "test config")
            for bad_mode in (True, False, -1, 0o1000, "0600"):
                with self.assertRaises(EngineError, msg=f"accepted bad mode={bad_mode!r}"):
                    client._write_private_atomic(real_sub / "cfg.json", b"{}", "test config", mode=bad_mode)  # type: ignore[arg-type]

    # AUGMEM-PY-W24-03: _supports_port_file refuses symlink binaries and _read_bounded_regular
    # refuses negative st_size.
    def test_w24_03_supports_port_file_refuses_symlink_and_negative_st_size(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_bin = root / "real_augmem"
            real_bin.write_text("#!/bin/sh\necho --port-file\n", encoding="utf-8")
            real_bin.chmod(0o755)
            sym_bin = root / "sym_augmem"
            sym_bin.symlink_to(real_bin)
            with mock.patch.object(
                client.subprocess,
                "run",
                side_effect=AssertionError("subprocess.run invoked for symlink binary"),
            ):
                self.assertFalse(client._supports_port_file(str(sym_bin)))

            reg = root / "neg.bin"
            reg.write_bytes(b"ok")
            fake_stat = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_size=-5)
            with mock.patch.object(client.os, "fstat", return_value=fake_stat):
                with self.assertRaises(EngineError):
                    client._read_bounded_regular(reg, 64, "neg file")

    # AUGMEM-PY-W24-04: _validate_path_arg and Memory.__init__ wrap PathLike __fspath__ ValueError/OSError in EngineError.
    def test_w24_04_pathlike_fspath_errors_wrapped_in_engine_error(self) -> None:
        for exc in (ValueError("bad pathlike"), OSError("io pathlike")):
            bad_p = _BadPathLike(exc)
            with self.assertRaises(EngineError):
                client._validate_path_arg("store", bad_p)  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                Memory(url="http://127.0.0.1:7500", auth_token="secret" + "-tok", auth_token_file=bad_p)  # type: ignore[arg-type]

    # AUGMEM-PY-W24-05: Memory._request rejects non-transient 4xx HTTP status even with {"retryable": true}.
    def test_w24_05_request_refuses_fatal_4xx_retryable_flag(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None

        for status in (400, 401, 403, 404, 422):
            err = urllib.error.HTTPError(
                "http://127.0.0.1:7500/save",
                status,
                "Err",
                {},
                io.BytesIO(b'{"retryable": true, "saved": false}'),
            )
            with mock.patch.object(client._OPENER, "open", side_effect=err):
                with self.assertRaises(EngineError, msg=f"accepted retryable on HTTP {status}"):
                    mem._request("POST", "/save", {"content": "x"})

        for transient in (408, 429, 502, 503):
            ok_err = urllib.error.HTTPError(
                "http://127.0.0.1:7500/save",
                transient,
                "Transient",
                {},
                io.BytesIO(b'{"retryable": true, "saved": false}'),
            )
            with mock.patch.object(client._OPENER, "open", side_effect=ok_err):
                self.assertEqual(
                    mem._request("POST", "/save", {"content": "x"}),
                    {"retryable": True, "saved": False},
                )

    # AUGMEM-PY-W24-06: build-platform-wheel validates package name/version BEFORE --dry-run return.
    def test_w24_06_build_platform_wheel_dry_run_validates_pkg_and_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            src = root / "py"
            src.mkdir()
            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                for bad_name, bad_ver in (
                    ("../../evil", "0.5.1"),
                    ("augmem", "../pwn"),
                    ("aug/mem", "0.5.1"),
                ):
                    (src / "pyproject.toml").write_text(
                        f'[project]\nname = "{bad_name}"\nversion = "{bad_ver}"\n',
                        encoding="utf-8",
                    )
                    with self.assertRaises(SystemExit, msg=f"dry-run accepted {bad_name!r}/{bad_ver!r}"):
                        bpw.build_platform_wheel(
                            source=src,
                            binary=bin_p,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=root / "dist",
                            dry_run=True,
                        )

    # AUGMEM-PY-W24-07: build-python-release _normalize_sdist rejects truncated tar extraction (len != size).
    def test_w24_07_normalize_sdist_rejects_truncated_member_size(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arc = root / "src.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-1.0/README.md")
                ti.size = 5
                tf.addfile(ti, io.BytesIO(b"hello"))

            fake_ti = tarfile.TarInfo("pkg-1.0/README.md")
            fake_ti.size = 100  # claims 100 bytes but extractfile yields 5
            fake_tar = mock.MagicMock()
            fake_tar.__enter__.return_value = fake_tar
            fake_tar.__iter__.return_value = iter([fake_ti])
            fake_tar.__exit__.return_value = False
            fake_tar.extractfile.return_value = io.BytesIO(b"short")
            with mock.patch.object(bpr.tarfile, "open", return_value=fake_tar):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

    # AUGMEM-PY-W24-08: test-python-release-metadata rejects split .dist-info prefixes and zip/tar size mismatch.
    def test_w24_08_release_metadata_rejects_split_dist_info_and_size_mismatch(self) -> None:
        lic_bytes = (REPO_ROOT / "LICENSE").read_bytes()
        meta_bytes = (
            "Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n"
            f"Summary: {trm.SUMMARY}\nAuthor-email: {trm.CONTACT}\nMaintainer-email: {trm.CONTACT}\n"
            f"Keywords: {trm.KEYWORDS}\n"
            + "".join(f"Project-URL: {u}\n" for u in trm.URLS)
            + "".join(f"Classifier: {c}\n" for c in trm.CLASSIFIERS)
            + "\nbody\n"
        ).encode("utf-8")
        wheel_bytes = (
            b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-manylinux_2_28_x86_64\n"
        )
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            entries = {
                "augmem/__init__.py": b"__version__ = '0.5.1'\n",
                "augmem-0.5.1.dist-info/METADATA": meta_bytes,
                "evil-0.5.1.dist-info/WHEEL": wheel_bytes,
                "augmem-0.5.1.dist-info/licenses/LICENSE": lic_bytes,
            }
            rec_lines = []
            for k, v in sorted(entries.items()):
                dg = base64.urlsafe_b64encode(hashlib.sha256(v).digest()).rstrip(b"=").decode("ascii")
                rec_lines.append(f"{k},sha256={dg},{len(v)}")
            rec_lines.append("augmem-0.5.1.dist-info/RECORD,,")
            entries["augmem-0.5.1.dist-info/RECORD"] = ("\n".join(rec_lines) + "\n").encode("utf-8")

            whl = dist / "augmem-0.5.1-py3-none-manylinux_2_28_x86_64.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            sdist = dist / "augmem-0.5.1.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                for k, v in (
                    ("augmem-0.5.1/PKG-INFO", meta_bytes),
                    ("augmem-0.5.1/LICENSE", lic_bytes),
                ):
                    ti = tarfile.TarInfo(k)
                    ti.size = len(v)
                    tf.addfile(ti, io.BytesIO(v))
            with self.assertRaises(SystemExit):
                trm.check(dist)

            fake_ti = tarfile.TarInfo("augmem-0.5.1/README.md")
            fake_ti.size = 50
            fake_tar = mock.MagicMock()
            fake_tar.__enter__.return_value = fake_tar
            fake_tar.__iter__.return_value = iter([fake_ti])
            fake_tar.__exit__.return_value = False
            fake_tar.extractfile.return_value = io.BytesIO(b"short")
            with mock.patch.object(trm.tarfile, "open", return_value=fake_tar):
                with self.assertRaises(SystemExit):
                    trm._read_sdist_safe(sdist)

    # AUGMEM-PY-W24-09: smoke-release-bin check_layout rejects symlink unpacked_dir directly and
    # McpSession.close_and_assert_clean converts stdin.close OSError cleanly to AssertionError.
    def test_w24_09_smoke_check_layout_symlink_dir_and_close_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(AssertionError):
                srb.check_layout(sym_dir, "augmem")

        proc = mock.Mock()
        proc.stdin = mock.Mock()
        proc.stdin.closed = False
        proc.stdin.close.side_effect = BrokenPipeError("broken on close")
        proc.stdout = io.StringIO("")
        proc.stderr = io.StringIO("eof")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = proc
        sess.next_id = 1
        with self.assertRaises(AssertionError):
            sess.close_and_assert_clean()

    # AUGMEM-PY-W24-10: check-glibc-floor parse_versions rejects non-str and oversized text.
    def test_w24_10_check_glibc_floor_parse_versions_bounds(self) -> None:
        self.assertEqual(cgf.parse_versions("GLIBC_2.36"), [(2, 36)])
        for bad_txt in (None, b"GLIBC_2.36", 123, "A" * (cgf._MAX_READELF_BYTES + 1)):
            with self.assertRaises(ValueError, msg=f"parse_versions accepted {type(bad_txt).__name__}"):
                cgf.parse_versions(bad_txt)  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +115,000 checks (cumulative W1..W24 = 1,331,000).
    def test_w24_propfuzz_115000_checks(self) -> None:
        rng = random.Random(0xA9E2_0024)
        checks = 0

        # 1. Record.__post_init__ namespace/title/actor strictness (28,750 checks)
        for i in range(28750):
            if i % 2 == 0:
                r = Record(id=i, text=f"v-{i}", namespace=f"ns/{i % 17}", title="t", actor="a")
                self.assertEqual(r.id, i)
            else:
                fn = rng.choice(["namespace", "title", "actor"])
                bad = rng.choice([123, ["x"], {"a": 1}, "bad\ud800s", "bad\udfffs"])
                with self.assertRaises(EngineError):
                    Record(id=1, text="ok", **{fn: bad})  # type: ignore[arg-type]
            checks += 1

        # 2. _write_private_atomic permission mode bounds & PathLike fspath wrap (28,750 checks)
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "ok.txt"
            for i in range(28750):
                if i % 2 == 0:
                    p = client._validate_path_arg("p", Path(td) / f"f{i % 29}")
                    self.assertTrue(str(p).endswith(f"f{i % 29}"))
                else:
                    with self.assertRaises(EngineError):
                        bad_m = rng.choice([True, False, -1, 0o1000, "600"])
                        client._write_private_atomic(dest, b"x", "lbl", mode=bad_m)  # type: ignore[arg-type]
                checks += 1

        # 3. _ARCHIVE_NAME_RE & _ARCHIVE_VERSION_RE wheel identity parity (28,750 checks)
        for i in range(28750):
            if i % 2 == 0:
                nm = f"augmem_pkg_{i % 31}"
                vr = f"0.{i % 10}.{i % 7}"
                self.assertIsNotNone(bpw._ARCHIVE_NAME_RE.fullmatch(nm))
                self.assertIsNotNone(bpw._ARCHIVE_VERSION_RE.fullmatch(vr))
            else:
                bad_n = rng.choice(["../evil", "aug-mem", "AugMem", "aug/mem", ""])
                self.assertIsNone(bpw._ARCHIVE_NAME_RE.fullmatch(bad_n))
            checks += 1

        # 4. cgf.parse_versions valid vs bad-type checks (28,750 checks)
        for i in range(28750):
            if i % 2 == 0:
                a = 2
                b = 17 + (i % 25)
                self.assertEqual(cgf.parse_versions(f"sym@GLIBC_{a}.{b} (2)"), [(a, b)])
            else:
                bad_v = rng.choice([None, b"GLIBC_2.36", i, ["GLIBC_2.36"]])
                with self.assertRaises(ValueError):
                    cgf.parse_versions(bad_v)  # type: ignore[arg-type]
            checks += 1

        self.assertEqual(checks, 115000)
        print(f"AUGMEM_PY_HARDENING_W24_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
