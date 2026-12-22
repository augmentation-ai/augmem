#!/usr/bin/env python3
"""Wave 29 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import random
import sys
import tarfile
import tempfile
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
from augmem.client import EngineError, Memory  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w29", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w29", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w29", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w29", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w29", "test-python-release-metadata.py")


class HeliumHardeningW29Tests(unittest.TestCase):
    # AUGMEM-PY-W29-01: Memory._normalize_project_param rejects slash-only project IDs.
    def test_w29_01_normalize_project_param_rejects_slash_only(self) -> None:
        self.assertIsNone(Memory._normalize_project_param("global"))
        self.assertIsNone(Memory._normalize_project_param("project:"))
        self.assertEqual(Memory._normalize_project_param("project:team/alpha"), "team/alpha")
        for bad_proj in ("/", "project:/", "  /  ", "project: / "):
            with self.assertRaises(EngineError, msg=f"_normalize_project_param accepted {bad_proj!r}"):
                Memory._normalize_project_param(bad_proj)

    # AUGMEM-PY-W29-02: _validate_json_finite rejects non-string mapping keys (prevents JSON key coercion).
    def test_w29_02_validate_json_finite_rejects_non_str_keys(self) -> None:
        client._validate_json_finite({"ok": [{"nested": 1}]}, "request body")
        for bad_key in (1, True, None, 1.5):
            with self.assertRaises(EngineError, msg=f"_validate_json_finite accepted key={bad_key!r}"):
                client._validate_json_finite({"meta": {bad_key: "val"}}, "request body")  # type: ignore[dict-item]

    # AUGMEM-PY-W29-03: _validate_content_length_headers checks callable methods and lowercase Mapping keys.
    def test_w29_03_content_length_headers_callable_and_case_insensitive_mapping(self) -> None:
        class _BadHdrs:
            get = 123

        with self.assertRaises(EngineError):
            client._validate_content_length_headers(_BadHdrs(), 4096)
        with self.assertRaises(EngineError):
            client._validate_content_length_headers({"content-length": "99999"}, 1024)
        with self.assertRaises(EngineError):
            client._validate_content_length_headers({"content-length": "10", "transfer-encoding": "chunked"}, 1024)
        self.assertEqual(client._validate_content_length_headers({"content-length": "42"}, 1024), 42)

    # AUGMEM-PY-W29-04: _validate_env_mapping rejects blank and whitespace-containing env var keys.
    def test_w29_04_validate_env_mapping_rejects_whitespace_in_keys(self) -> None:
        client._validate_env_mapping({"AUGMEM_OK_1": "ok"}, "env")
        for bad_key in ("   ", "FOO BAR", "FOO\tBAR", " AUGMEM"):
            with self.assertRaises(EngineError, msg=f"_validate_env_mapping accepted {bad_key!r}"):
                client._validate_env_mapping({bad_key: "v"}, "env")

    # AUGMEM-PY-W29-05: _validate_binary_arg rejects leading/trailing whitespace and leading hyphen paths.
    def test_w29_05_validate_binary_arg_rejects_untrimmed_and_hyphen_prefix(self) -> None:
        self.assertEqual(client._validate_binary_arg("/usr/bin/augmem"), "/usr/bin/augmem")
        for bad_bin in (" /usr/bin/augmem", "/usr/bin/augmem ", "-augmem", "--help"):
            with self.assertRaises(EngineError, msg=f"_validate_binary_arg accepted {bad_bin!r}"):
                client._validate_binary_arg(bad_bin)

    # AUGMEM-PY-W29-06: build-platform-wheel _rewrite_wheel_metadata rejects invalid Root-Is-Purelib and empty Tag.
    def test_w29_06_rewrite_wheel_metadata_rejects_bad_root_and_empty_tag(self) -> None:
        for bad_txt in (
            "Wheel-Version: 1.0\nRoot-Is-Purelib: maybe\n",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: 1\n",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag:   \n",
        ):
            with self.assertRaises(SystemExit, msg=f"accepted bad WHEEL metadata: {bad_txt!r}"):
                bpw._rewrite_wheel_metadata(bad_txt, "manylinux_2_28_x86_64")

    # AUGMEM-PY-W29-07: build-python-release _validate_tar_member rejects pax linkpath/type overrides.
    def test_w29_07_validate_tar_member_rejects_pax_linkpath_and_type(self) -> None:
        ti1 = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
        ti1.type = tarfile.REGTYPE
        ti1.pax_headers = {"linkpath": "/etc/passwd"}
        with self.assertRaises(SystemExit):
            bpr._validate_tar_member(ti1)

        ti2 = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
        ti2.type = tarfile.REGTYPE
        ti2.pax_headers = {"type": "symlink"}
        with self.assertRaises(SystemExit):
            bpr._validate_tar_member(ti2)

    # AUGMEM-PY-W29-08: test-python-release-metadata check() rejects sdist files outside single top-level dir.
    def test_w29_08_release_metadata_rejects_stray_topdir_members_in_sdist(self) -> None:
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
            with tarfile.open(dist / "augmem-0.5.1.tar.gz", "w:gz") as tf:
                for k, v in (
                    ("augmem-0.5.1/PKG-INFO", meta_bytes),
                    ("augmem-0.5.1/LICENSE", lic_bytes),
                    ("stray_evil/payload.py", b"print(1)\n"),
                ):
                    ti = tarfile.TarInfo(k)
                    ti.size = len(v)
                    tf.addfile(ti, io.BytesIO(v))
            with self.assertRaises(SystemExit):
                trm.check(dist)

    # AUGMEM-PY-W29-09: smoke-release-bin McpSession.__init__ refuses symlink/file store_dir & symlink ancestor.
    def test_w29_09_mcp_session_refuses_symlink_or_non_dir_store(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_bin = root / "augmem"
            real_bin.write_bytes(b"bin")
            real_bin.chmod(0o755)
            real_dir = root / "real_store"
            real_dir.mkdir()
            sym_store = root / "sym_store"
            sym_store.symlink_to(real_dir)
            file_store = root / "file_store"
            file_store.write_bytes(b"not a dir")
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_dir)
            with mock.patch.object(srb.subprocess, "Popen", side_effect=RuntimeError("Popen invoked")):
                for bad_store in (sym_store, file_store, sym_parent / "sub" / "db"):
                    with self.assertRaises(AssertionError, msg=f"McpSession accepted store_dir={bad_store!r}"):
                        srb.McpSession(real_bin, bad_store, {})

    # AUGMEM-PY-W29-10: check-glibc-floor _validate_floor_tuple enforces 2..6 components and 8-digit cap.
    def test_w29_10_validate_floor_tuple_arity_and_digit_cap(self) -> None:
        self.assertEqual(cgf._validate_floor_tuple((2, 36)), (2, 36))
        for bad_fl in ((2,), (2, 100_000_000), (2, 36, 999_999_999)):
            with self.assertRaises(ValueError, msg=f"_validate_floor_tuple accepted {bad_fl!r}"):
                cgf._validate_floor_tuple(bad_fl)

    # Deterministic prop-fuzz suite: +160,000 checks (cumulative W1..W29 propfuzz = 2,001,000).
    def test_w29_propfuzz_160000_checks(self) -> None:
        rng = random.Random(0xA9E6_0029)
        checks = 0

        # 1. _normalize_project_param & _validate_json_finite keys (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                proj = f"team/p{i % 200}"
                self.assertEqual(Memory._normalize_project_param(f"project:{proj}"), proj)
                client._validate_json_finite({f"k{i % 50}": i}, "pf")
            else:
                if i % 4 == 1:
                    bad_p = rng.choice(["/", "project:/", "  /  ", "project: /"])
                    with self.assertRaises(EngineError):
                        Memory._normalize_project_param(bad_p)
                else:
                    bad_k = rng.choice([i % 10, True, None, 0.5])
                    with self.assertRaises(EngineError):
                        client._validate_json_finite({bad_k: i}, "pf")  # type: ignore[dict-item]
            checks += 1

        # 2. _validate_content_length_headers & _validate_env_mapping & _validate_binary_arg (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                hdr = {"Content-Length": str(i % 2048)} if i % 4 == 0 else {"content-length": str(i % 2048)}
                self.assertEqual(client._validate_content_length_headers(hdr, 4096), i % 2048)
                client._validate_env_mapping({f"VAR_{i % 100}": "val"}, "pf")
                self.assertEqual(client._validate_binary_arg(f"/opt/aug/{i % 20}/augmem"), f"/opt/aug/{i % 20}/augmem")
            else:
                mod = i % 6
                if mod == 1:
                    with self.assertRaises(EngineError):
                        client._validate_content_length_headers({"content-length": "99999"}, 1024)
                elif mod == 3:
                    with self.assertRaises(EngineError):
                        client._validate_env_mapping({f"BAD {i}": "1"}, "pf")
                else:
                    bad_b = rng.choice([f" /bin/{i}", f"/bin/{i} ", f"-flag{i}"])
                    with self.assertRaises(EngineError):
                        client._validate_binary_arg(bad_b)
            checks += 1

        # 3. _rewrite_wheel_metadata Root-Is-Purelib & _validate_tar_member pax (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                rip = "true" if i % 4 == 0 else "false"
                out = bpw._rewrite_wheel_metadata(f"Wheel-Version: 1.0\nRoot-Is-Purelib: {rip}\n", "manylinux_2_28_x86_64")
                self.assertIn("Root-Is-Purelib: false\n", out)
                ti = tarfile.TarInfo(f"augmem-0.5.1/m{i}.py")
                ti.type = tarfile.REGTYPE
                ti.pax_headers = {"comment": f"ok-{i}"}
                bpr._validate_tar_member(ti)
            else:
                if i % 4 == 1:
                    bad_w = rng.choice([
                        "Wheel-Version: 1.0\nRoot-Is-Purelib: yes\n",
                        "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag:   \n",
                    ])
                    with self.assertRaises(SystemExit):
                        bpw._rewrite_wheel_metadata(bad_w, "manylinux_2_28_x86_64")
                else:
                    ti = tarfile.TarInfo(f"augmem-0.5.1/m{i}.py")
                    ti.type = tarfile.REGTYPE
                    ti.pax_headers = {"linkpath": f"/etc/p{i}"} if i % 8 == 3 else {"type": "symlink"}
                    with self.assertRaises(SystemExit):
                        bpr._validate_tar_member(ti)
            checks += 1

        # 4. cgf._validate_floor_tuple arity/digit cap (40,000 checks)
        for i in range(40000):
            if i % 2 == 0:
                fl = (2, 28 + (i % 20), i % 10)
                self.assertEqual(cgf._validate_floor_tuple(fl), fl)
            else:
                bad_fl = (2,) if i % 4 == 1 else (2, 100_000_000 + i)
                with self.assertRaises(ValueError):
                    cgf._validate_floor_tuple(bad_fl)
            checks += 1

        self.assertGreaterEqual(checks, 160000)
        print(f"AUGMEM_PY_HARDENING_W29_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
