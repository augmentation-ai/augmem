#!/usr/bin/env python3
"""Wave 25 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import random
import struct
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
from augmem.client import EngineError, Memory, Record  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w25", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w25", "build-python-release.py")
srb = _load_script("smoke_release_bin_w25", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w25", "test-python-release-metadata.py")


class HeliumHardeningW25Tests(unittest.TestCase):
    # AUGMEM-PY-W25-01: Record.__post_init__ requires raw to be a Mapping.
    def test_w25_01_record_post_init_requires_mapping_raw(self) -> None:
        ok = Record(id=1, text="hello", raw={"id": 1})
        self.assertEqual(ok["id"], 1)
        for bad_raw in (["not-a-map"], "str-raw", 42, None):
            with self.assertRaises(EngineError, msg=f"Record accepted raw={bad_raw!r}"):
                Record(id=1, text="hello", raw=bad_raw)  # type: ignore[arg-type]

    # AUGMEM-PY-W25-02: _validate_engine_url rejects non-ASCII URLs cleanly before http.client.
    def test_w25_02_validate_engine_url_rejects_non_ascii(self) -> None:
        self.assertEqual(client._validate_engine_url("http://127.0.0.1:7500/v1"), "http://127.0.0.1:7500/v1")
        for bad_url in (
            "http://127.0.0.1:7500/p\u2028ath",
            "http://127.0.0.1:7500/caf\u00e9",
            "http://127.0.0.1:7500/\u2603",
        ):
            with self.assertRaises(EngineError, msg=f"_validate_engine_url accepted {bad_url!r}"):
                client._validate_engine_url(bad_url)

    # AUGMEM-PY-W25-03: _validate_request_path rejects non-ASCII paths cleanly before http.client.
    def test_w25_03_validate_request_path_rejects_non_ascii(self) -> None:
        self.assertEqual(client._validate_request_path("/alive"), "/alive")
        for bad_path in ("/save/\u00e9", "/query?q=\u2603", "/node/\u2028"):
            with self.assertRaises(EngineError, msg=f"_validate_request_path accepted {bad_path!r}"):
                client._validate_request_path(bad_path)

    # AUGMEM-PY-W25-04: _validate_env_mapping rejects ASCII control characters in env variable keys.
    def test_w25_04_validate_env_mapping_rejects_ctrl_in_keys(self) -> None:
        client._validate_env_mapping({"AUGMEM_OK": "value\nwith\nnewlines"})
        for bad_key in ("BAD\nKEY", "BAD\rKEY", "BAD\tKEY", "BAD\x1bKEY", "BAD\x7fKEY"):
            with self.assertRaises(EngineError, msg=f"_validate_env_mapping accepted key {bad_key!r}"):
                client._validate_env_mapping({bad_key: "val"})
            with self.assertRaises(EngineError, msg=f"_cli_env accepted key {bad_key!r}"):
                client._cli_env({bad_key: "val"})

    # AUGMEM-PY-W25-05: _validate_shim_targets rejects leading-dash option flags and whitespace.
    def test_w25_05_validate_shim_targets_rejects_dash_and_whitespace(self) -> None:
        self.assertEqual(client._validate_shim_targets(["AGENTS.md", "CLAUDE.md"]), ["AGENTS.md", "CLAUDE.md"])
        for bad_targets in (["--help"], ["-v"], ["CLAUDE .md"], ["AGENTS\t.md"]):
            with self.assertRaises(EngineError, msg=f"_validate_shim_targets accepted {bad_targets!r}"):
                client._validate_shim_targets(bad_targets)

    # AUGMEM-PY-W25-06: build-platform-wheel _write_wheel_zip refuses symlink parent dir,
    # invalid record_path, empty entries, and non-bytes payload.
    def test_w25_06_write_wheel_zip_parent_symlink_and_entry_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_out = root / "real_out"
            real_out.mkdir()
            sym_out = root / "sym_out"
            sym_out.symlink_to(real_out)
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    sym_out / "augmem-0.5.1-py3-none-win_amd64.whl",
                    {"augmem/__init__.py": (b"x", 0o644)},
                    "augmem-0.5.1.dist-info/RECORD",
                    1767225600,
                )
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    real_out / "augmem-0.5.1-py3-none-win_amd64.whl",
                    {},
                    "augmem-0.5.1.dist-info/RECORD",
                    1767225600,
                )
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    real_out / "augmem-0.5.1-py3-none-win_amd64.whl",
                    {"augmem/__init__.py": ("not-bytes", 0o644)},  # type: ignore[dict-item]
                    "augmem-0.5.1.dist-info/RECORD",
                    1767225600,
                )
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(
                    real_out / "augmem-0.5.1-py3-none-win_amd64.whl",
                    {"augmem/__init__.py": (b"x", 0o644)},
                    "augmem/RECORD",
                    1767225600,
                )

    # AUGMEM-PY-W25-07: build-platform-wheel enforces Mach-O 64-bit little-endian cputype parity.
    def test_w25_07_verify_binary_compat_macho_cputype_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arm64_macho = root / "arm64_bin"
            arm64_macho.write_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C) + b"\x00" * 16)
            x64_macho = root / "x64_bin"
            x64_macho.write_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x01000007) + b"\x00" * 16)

            bpw._verify_binary_compatibility(arm64_macho, "macosx_11_0_arm64")
            bpw._verify_binary_compatibility(x64_macho, "macosx_10_15_x86_64")
            with self.assertRaises(SystemExit):
                bpw._verify_binary_compatibility(x64_macho, "macosx_11_0_arm64")
            with self.assertRaises(SystemExit):
                bpw._verify_binary_compatibility(arm64_macho, "macosx_10_15_x86_64")

    # AUGMEM-PY-W25-08: build-python-release _normalize_sdist rejects exotic tar types and ctrl/surrogate pax_headers.
    def test_w25_08_normalize_sdist_rejects_exotic_type_and_bad_pax(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arc = root / "src.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-1.0/README.md")
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"ok"))

            bad_type = tarfile.TarInfo("pkg-1.0/weird")
            bad_type.type = tarfile.GNUTYPE_LONGNAME
            bad_type.size = 0
            fake_tar1 = mock.MagicMock()
            fake_tar1.__enter__.return_value = fake_tar1
            fake_tar1.__iter__.return_value = iter([bad_type])
            fake_tar1.__exit__.return_value = False
            with mock.patch.object(bpr.tarfile, "open", return_value=fake_tar1):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

            bad_pax = tarfile.TarInfo("pkg-1.0/README.md")
            bad_pax.size = 2
            bad_pax.pax_headers = {"path": "pkg-1.0/\x00evil"}
            fake_tar2 = mock.MagicMock()
            fake_tar2.__enter__.return_value = fake_tar2
            fake_tar2.__iter__.return_value = iter([bad_pax])
            fake_tar2.__exit__.return_value = False
            fake_tar2.extractfile.return_value = io.BytesIO(b"ok")
            with mock.patch.object(bpr.tarfile, "open", return_value=fake_tar2):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

    # AUGMEM-PY-W25-09: test-python-release-metadata check() verifies archive filenames & .dist-info match metadata.
    def test_w25_09_release_metadata_archive_filename_and_distinfo_parity(self) -> None:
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

            # Mismatched filename version (claims 0.9.9 in filename while METADATA says 0.5.1)
            with zipfile.ZipFile(dist / "augmem-0.9.9-py3-none-any.whl", "w") as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            with tarfile.open(dist / "augmem-0.5.1.tar.gz", "w:gz") as tf:
                for k, v in (("augmem-0.5.1/PKG-INFO", meta_bytes), ("augmem-0.5.1/LICENSE", lic_bytes)):
                    ti = tarfile.TarInfo(k)
                    ti.size = len(v)
                    tf.addfile(ti, io.BytesIO(v))
            with self.assertRaises(SystemExit):
                trm.check(dist)

    # AUGMEM-PY-W25-10: smoke-release-bin handles closed stderr cleanly and validates McpSession.call args.
    def test_w25_10_smoke_closed_stderr_and_call_arg_validation(self) -> None:
        closed_err = io.StringIO("x")
        closed_err.close()
        self.assertEqual(srb._read_stderr_bounded(closed_err), "")

        proc = mock.Mock()
        proc.stdin = io.StringIO()
        proc.stdout = io.StringIO()
        proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = proc
        sess.next_id = 1
        for bad_method, bad_params in (
            ("", {}),
            ("init\n", {}),
            (123, {}),
            ("initialize", ["not-dict"]),
        ):
            with self.assertRaises(AssertionError):
                sess.call(bad_method, bad_params)  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +120,000 checks (cumulative W1..W25 = 1,451,000).
    def test_w25_propfuzz_120000_checks(self) -> None:
        rng = random.Random(0xA9E2_0025)
        checks = 0

        # 1. Record.__post_init__ Mapping raw guard (30,000 checks)
        for i in range(30000):
            if i % 2 == 0:
                r = Record(id=i, text=f"m-{i}", raw={"id": i})
                self.assertEqual(r["id"], i)
            else:
                bad_r = rng.choice([[], "s", 1, None, ("a",)])
                with self.assertRaises(EngineError):
                    Record(id=1, text="ok", raw=bad_r)  # type: ignore[arg-type]
            checks += 1

        # 2. _validate_engine_url & _validate_request_path ASCII strictness (30,000 checks)
        for i in range(30000):
            port = 2000 + (i % 50000)
            if i % 2 == 0:
                self.assertEqual(client._validate_engine_url(f"http://127.0.0.1:{port}/v1"), f"http://127.0.0.1:{port}/v1")
                self.assertEqual(client._validate_request_path(f"/node/{i}"), f"/node/{i}")
            else:
                ch = rng.choice(["\u00e9", "\u2028", "\u2603", "\u0085"])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(f"http://127.0.0.1:{port}/{ch}")
                with self.assertRaises(EngineError):
                    client._validate_request_path(f"/node/{ch}")
            checks += 1

        # 3. _validate_shim_targets option/whitespace strictness (30,000 checks)
        for i in range(30000):
            if i % 2 == 0:
                tgt = f"AGENTS_{i % 20}.md"
                self.assertEqual(client._validate_shim_targets([tgt]), [tgt])
            else:
                bad_t = rng.choice(["--flag", "-x", "AGENTS .md", ".cur sor"])
                with self.assertRaises(EngineError):
                    client._validate_shim_targets([bad_t])
            checks += 1

        # 4. Mach-O header byte verification parity via bpw magic helpers (30,000 checks)
        with tempfile.TemporaryDirectory() as td:
            arm_ok = Path(td) / "arm"
            x64_ok = Path(td) / "x64"
            arm_ok.write_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C) + b"\x00" * 8)
            x64_ok.write_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x01000007) + b"\x00" * 8)
            for i in range(30000):
                if i % 2 == 0:
                    bpw._verify_binary_compatibility(arm_ok if i % 4 == 0 else x64_ok, "macosx_11_0_arm64" if i % 4 == 0 else "macosx_10_15_x86_64")
                else:
                    with self.assertRaises(SystemExit):
                        bpw._verify_binary_compatibility(x64_ok if i % 4 == 1 else arm_ok, "macosx_11_0_arm64" if i % 4 == 1 else "macosx_10_15_x86_64")
                checks += 1

        self.assertEqual(checks, 120000)
        print(f"AUGMEM_PY_HARDENING_W25_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
