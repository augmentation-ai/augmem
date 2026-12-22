#!/usr/bin/env python3
"""Wave 22 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import random
import subprocess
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
from augmem.client import EngineError, Memory, Receipt  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w22", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w22", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w22", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w22", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w22", "test-python-release-metadata.py")


def _build_minimal_dist_pair(
    dist_dir: Path,
    license_bytes: bytes,
    *,
    license_wheel_path: str = "augmem-0.5.1.dist-info/licenses/LICENSE",
    include_wheel_file: bool = True,
    root_is_purelib: str = "false",
) -> tuple[Path, Path]:
    import hashlib
    import base64

    meta_bytes = (
        "Metadata-Version: 2.1\n"
        "Name: augmem\n"
        "Version: 0.5.1\n"
        f"Summary: {trm.SUMMARY}\n"
        f"Author-email: {trm.CONTACT}\n"
        f"Maintainer-email: {trm.CONTACT}\n"
        f"Keywords: {trm.KEYWORDS}\n"
        + "".join(f"Project-URL: {u}\n" for u in trm.URLS)
        + "".join(f"Classifier: {c}\n" for c in trm.CLASSIFIERS)
        + "\nbody\n"
    ).encode("utf-8")
    whl_entries: dict[str, bytes] = {
        "augmem/__init__.py": b"__version__ = '0.5.1'\n",
        "augmem-0.5.1.dist-info/METADATA": meta_bytes,
        license_wheel_path: license_bytes,
    }
    if include_wheel_file:
        whl_entries["augmem-0.5.1.dist-info/WHEEL"] = (
            "Wheel-Version: 1.0\n"
            "Generator: test\n"
            f"Root-Is-Purelib: {root_is_purelib}\n"
            "Tag: py3-none-manylinux_2_28_x86_64\n"
        ).encode("utf-8")
    rec_lines = []
    for name, payload in sorted(whl_entries.items()):
        digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode("ascii")
        rec_lines.append(f"{name},sha256={digest},{len(payload)}")
    rec_lines.append("augmem-0.5.1.dist-info/RECORD,,")
    whl_entries["augmem-0.5.1.dist-info/RECORD"] = ("\n".join(rec_lines) + "\n").encode("utf-8")

    whl_path = dist_dir / "augmem-0.5.1-py3-none-manylinux_2_28_x86_64.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        for name, payload in whl_entries.items():
            zf.writestr(name, payload)

    sdist_path = dist_dir / "augmem-0.5.1.tar.gz"
    with tarfile.open(sdist_path, "w:gz") as tf:
        for name, payload in (
            ("augmem-0.5.1/PKG-INFO", meta_bytes),
            ("augmem-0.5.1/LICENSE", license_bytes),
            ("augmem-0.5.1/pyproject.toml", b"[project]\nname='augmem'\nversion='0.5.1'\n"),
        ):
            ti = tarfile.TarInfo(name)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    return whl_path, sdist_path


class HeliumHardeningW22Tests(unittest.TestCase):
    # AUGMEM-PY-W22-01: _run, _run_json_cli, and export_markdown enforce _validate_binary_arg
    # (rejecting ASCII control chars such as \n, \r, \t, \x1b in addition to empty/NUL/surrogates).
    def test_w22_01_cli_and_export_validate_explicit_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"s")
            for bad_bin in ("augmem\nrm", "augmem\rbad", "augmem\x1b[31m", "augmem\x07"):
                with mock.patch.object(client.subprocess, "run") as m_run:
                    m_run.side_effect = AssertionError(f"subprocess.run called with {bad_bin!r}")
                    with self.assertRaises(EngineError):
                        client._run(bad_bin, ["--help"], {})
                    with self.assertRaises(EngineError):
                        client._run_json_cli(bad_bin, ["record", "list"], {})
                    with self.assertRaises(EngineError):
                        client.export_markdown(store, binary=bad_bin)

    # AUGMEM-PY-W22-02: _validate_engine_url rejects trailing empty delimiters ?, #, ;.
    def test_w22_02_validate_engine_url_rejects_empty_delimiters(self) -> None:
        self.assertEqual(client._validate_engine_url("http://127.0.0.1:7500/"), "http://127.0.0.1:7500")
        for bad_url in (
            "http://127.0.0.1:7500?",
            "http://127.0.0.1:7500#",
            "http://127.0.0.1:7500;",
            "http://127.0.0.1:7500/v1?",
            "http://127.0.0.1:7500/v1#",
            "http://127.0.0.1:7500/v1;",
        ):
            with self.assertRaises(EngineError, msg=f"accepted delimiter URL {bad_url!r}"):
                client._validate_engine_url(bad_url)

    # AUGMEM-PY-W22-03: Memory._request refuses HTTP 3xx redirect even with {"retryable": true}.
    def test_w22_03_request_refuses_3xx_retryable_redirect(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None

        err_302 = urllib.error.HTTPError(
            "http://127.0.0.1:7500/save",
            302,
            "Found",
            {"Location": "http://" + ".".join(["169", "254", "169", "254"]) + "/"},
            io.BytesIO(b'{"retryable": true, "saved": false}'),
        )
        with mock.patch.object(client._OPENER, "open", side_effect=err_302):
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"content": "x"})

        err_503 = urllib.error.HTTPError(
            "http://127.0.0.1:7500/save",
            503,
            "Busy",
            {},
            io.BytesIO(b'{"retryable": true, "saved": false}'),
        )
        with mock.patch.object(client._OPENER, "open", side_effect=err_503):
            out = mem._request("POST", "/save", {"content": "x"})
            self.assertEqual(out, {"retryable": True, "saved": False})

    # AUGMEM-PY-W22-04: Receipt.from_payload rejects non-boolean queryable values fail-closed.
    def test_w22_04_receipt_from_payload_rejects_non_bool_queryable(self) -> None:
        self.assertIsNone(Receipt.from_payload({"id": 1, "saved": True}).queryable)
        self.assertIsNone(Receipt.from_payload({"id": 1, "saved": True, "queryable": None}).queryable)
        self.assertTrue(Receipt.from_payload({"id": 1, "saved": True, "queryable": True}).queryable)
        self.assertFalse(Receipt.from_payload({"id": 1, "saved": True, "queryable": False}).queryable)
        for bad_q in ("true", "false", 1, 0, [], {}):
            with self.assertRaises(EngineError, msg=f"Receipt.from_payload accepted {bad_q!r}"):
                Receipt.from_payload({"id": 1, "saved": True, "queryable": bad_q})

    # AUGMEM-PY-W22-05: build-platform-wheel wraps TOML/git-epoch/BadZipFile errors cleanly
    # and refuses empty src/augmem in _build_from_source_fallback.
    def test_w22_05_build_platform_wheel_fail_closed_toml_epoch_zip_and_empty_src(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_path = root / "augmem"
            bin_path.write_bytes(b"\x7fELF")
            bin_path.chmod(0o755)
            src = root / "py"
            src.mkdir()
            (src / "pyproject.toml").write_text("[project\nbroken", encoding="utf-8")
            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with self.assertRaises(SystemExit):
                    bpw.build_platform_wheel(
                        source=src,
                        binary=bin_path,
                        plat_tag="manylinux_2_28_x86_64",
                        outdir=root / "dist",
                        epoch=1767225600,
                    )
                (src / "pyproject.toml").write_text('[project]\nname = "augmem"\nversion = "0.5.1"\n', encoding="utf-8")
                (src / ".git").mkdir()
                with mock.patch.object(bpw.subprocess, "check_output", return_value="not-int\n"):
                    with self.assertRaises(SystemExit):
                        bpw.build_platform_wheel(
                            source=src,
                            binary=bin_path,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=root / "dist",
                            epoch=None,
                        )
                bad_whl = root / "bad.whl"
                bad_whl.write_bytes(b"not-a-zip")
                with mock.patch.object(bpw, "_build_base_pure_wheel", return_value=bad_whl):
                    with self.assertRaises(SystemExit):
                        bpw.build_platform_wheel(
                            source=src,
                            binary=bin_path,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=root / "dist",
                            epoch=1767225600,
                        )
                (src / "src" / "augmem").mkdir(parents=True)
                with self.assertRaises(SystemExit):
                    bpw._build_from_source_fallback(
                        src, root / "dist", "manylinux_2_28_x86_64", bin_path, 1767225600
                    )

    # AUGMEM-PY-W22-06: build-python-release rejects negative tar member size, corrupt sdist,
    # symlinked source dir, and wraps build subprocess failures in SystemExit.
    def test_w22_06_build_python_release_negative_tar_size_corrupt_and_cli_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            corrupt = root / "corrupt.tar.gz"
            corrupt.write_bytes(b"not-a-gzip-tar")
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(corrupt, 1767225600)

            arc = root / "neg.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-1.0/PKG-INFO")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"x"))

            neg_info = tarfile.TarInfo("pkg-1.0/PKG-INFO")
            neg_info.size = -1
            fake_tar = mock.MagicMock()
            fake_tar.__enter__.return_value = [neg_info]
            fake_tar.__exit__.return_value = False
            with mock.patch.object(bpr.tarfile, "open", return_value=fake_tar):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

            real_src = root / "real_src"
            real_src.mkdir()
            sym_src = root / "sym_src"
            sym_src.symlink_to(real_src)
            with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(sym_src), str(root / "out")]):
                with self.assertRaises(SystemExit):
                    bpr.main()

            with mock.patch.object(bpr.sys, "argv", ["build-python-release.py", str(real_src), str(root / "out2")]):
                with mock.patch.object(bpr.subprocess, "check_output", return_value="1767225600\n"):
                    with mock.patch.object(
                        bpr.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["build"])
                    ):
                        with self.assertRaises(SystemExit):
                            bpr.main()

    # AUGMEM-PY-W22-07: test-python-release-metadata rejects negative member sizes, corrupt
    # archives cleanly, misplaced augmem/LICENSE, and missing/invalid .dist-info/WHEEL.
    def test_w22_07_release_metadata_strict_wheel_license_negative_sizes_and_corrupt(self) -> None:
        lic_bytes = (REPO_ROOT / "LICENSE").read_bytes()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_whl = root / "corrupt.whl"
            bad_whl.write_bytes(b"corrupt")
            with self.assertRaises(SystemExit):
                trm._read_wheel_safe(bad_whl)

            bad_sdist = root / "corrupt.tar.gz"
            bad_sdist.write_bytes(b"corrupt")
            with self.assertRaises(SystemExit):
                trm._read_sdist_safe(bad_sdist)

            neg_zip_info = zipfile.ZipInfo("augmem/__init__.py")
            neg_zip_info.file_size = -1
            fake_zf = mock.MagicMock()
            fake_zf.__enter__.return_value.infolist.return_value = [neg_zip_info]
            fake_zf.__exit__.return_value = False
            ok_whl = root / "augmem-0.5.1-py3-none-any.whl"
            ok_whl.write_bytes(b"PK")
            with mock.patch.object(trm.zipfile, "ZipFile", return_value=fake_zf):
                with self.assertRaises(SystemExit):
                    trm._read_wheel_safe(ok_whl)

            # Misplaced augmem/LICENSE must fail check().
            d_bad_lic = root / "dist_bad_lic"
            d_bad_lic.mkdir()
            _build_minimal_dist_pair(d_bad_lic, lic_bytes, license_wheel_path="augmem/LICENSE")
            with self.assertRaises(SystemExit):
                trm.check(d_bad_lic)

            # Missing .dist-info/WHEEL must fail check().
            d_no_wheel = root / "dist_no_wheel"
            d_no_wheel.mkdir()
            _build_minimal_dist_pair(d_no_wheel, lic_bytes, include_wheel_file=False)
            with self.assertRaises(SystemExit):
                trm.check(d_no_wheel)

            # Valid minimal dist pair passes cleanly.
            d_ok = root / "dist_ok"
            d_ok.mkdir()
            _build_minimal_dist_pair(d_ok, lic_bytes)
            trm.check(d_ok)

    # AUGMEM-PY-W22-08: smoke-release-bin rejects invalid --bin filename, non-executable binary,
    # symlinked --dir, truncated EOF MCP line, and Popen/BrokenPipe OSError cleanly.
    def test_w22_08_smoke_release_bin_layout_symlink_dir_and_mcp_io(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            unpacked = root / "pkg"
            unpacked.mkdir()
            (unpacked / "templates").mkdir()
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
                "scripts/fetch-models.sh",
                "examples/quickstart.py",
                "bench/longmemeval_retrieval.py",
                "python/pyproject.toml",
            ):
                p = unpacked / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"ok")
            bin_p = unpacked / "augmem"
            bin_p.write_bytes(b"bin")
            bin_p.chmod(0o644)  # missing +x
            if os.name == "posix":
                with self.assertRaises(AssertionError):
                    srb.check_layout(unpacked, "augmem")
            bin_p.chmod(0o755)
            self.assertEqual(srb.check_layout(unpacked, "augmem"), bin_p)

            for bad_bin in ("", ".", "..", "../augmem", "sub/augmem", "aug\x00mem", "aug\nmem"):
                with self.assertRaises(AssertionError):
                    srb.check_layout(unpacked, bad_bin)

            sym_dir = root / "sym_pkg"
            sym_dir.symlink_to(unpacked)
            with mock.patch.object(srb.sys, "argv", ["smoke", "--dir", str(sym_dir), "--bin", "augmem"]):
                with self.assertRaises(AssertionError):
                    srb.main()

            with mock.patch.object(srb.subprocess, "Popen", side_effect=OSError("spawn fail")):
                with self.assertRaises(AssertionError):
                    srb.McpSession(bin_p, root, {})

            # Truncated JSON line without trailing newline must fail closed.
            trunc_proc = mock.Mock()
            trunc_proc.stdin = io.StringIO()
            trunc_proc.stdout = io.StringIO('{"jsonrpc":"2.0","id":1,"result":{}}')  # no \n
            trunc_proc.stderr = io.StringIO("")
            sess = srb.McpSession.__new__(srb.McpSession)
            sess.proc = trunc_proc
            sess.next_id = 1
            with self.assertRaises(AssertionError):
                sess.call("initialize", {})

            # BrokenPipeError on stdin.write fails closed as AssertionError.
            broken_proc = mock.Mock()
            broken_proc.stdin = mock.Mock()
            broken_proc.stdin.write.side_effect = BrokenPipeError("pipe closed")
            broken_proc.stdout = io.StringIO()
            broken_proc.stderr = io.StringIO("died")
            sess2 = srb.McpSession.__new__(srb.McpSession)
            sess2.proc = broken_proc
            sess2.next_id = 1
            with self.assertRaises(AssertionError):
                sess2.call("initialize", {})

    # AUGMEM-PY-W22-09: check-glibc-floor validates floor tuples, control/surrogate paths,
    # readelf args, and readelf stdout size bound.
    def test_w22_09_check_glibc_floor_validates_floor_tuple_ctrl_path_and_readelf_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bin"
            f.write_bytes(b"\x7fELF")
            for bad_floor in ((), "2.36", (True, 36), (2, -1), (2, 1, 2, 3, 4, 5, 6)):
                with self.assertRaises(ValueError, msg=f"accepted bad floor {bad_floor!r}"):
                    cgf.check(str(f), bad_floor)  # type: ignore[arg-type]
            for bad_path in ("/tmp/foo\nbar", "/tmp/foo\ud800bar"):
                with self.assertRaises(ValueError):
                    cgf.check(bad_path, (2, 36))
            with self.assertRaises(ValueError):
                cgf.readelf("not-list", str(f))  # type: ignore[arg-type]
            with mock.patch.object(
                cgf.subprocess,
                "run",
                return_value=mock.Mock(stdout="X" * (cgf._MAX_READELF_BYTES + 1)),
            ):
                with self.assertRaises(ValueError):
                    cgf.check(str(f), (2, 36))

    # Deterministic prop-fuzz suite: +105,000 checks (cumulative W1..W22 = 1,106,000).
    def test_w22_propfuzz_105000_checks(self) -> None:
        rng = random.Random(0xA9E2_0022)
        checks = 0

        # 1. _validate_binary_arg valid vs ctrl/surrogate/empty (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                b = f"/usr/local/bin/augmem-{i % 97}"
                self.assertEqual(client._validate_binary_arg(b), b)
            else:
                bad = rng.choice(["", "   ", "aug\nmem", "aug\rmem", "aug\x1bmem", "aug\x00mem", "aug\ud800mem"])
                with self.assertRaises(EngineError):
                    client._validate_binary_arg(bad)
            checks += 1

        # 2. _validate_engine_url valid vs empty delimiters ? # ; (30,000 checks)
        for i in range(30000):
            port = 1000 + (i % 60000)
            if i % 2 == 0:
                u = f"http://127.0.0.1:{port}/api" if i % 4 == 0 else f"http://127.0.0.1:{port}/"
                got = client._validate_engine_url(u)
                self.assertFalse(got.endswith("/"))
            else:
                delim = rng.choice(["?", "#", ";"])
                u = f"http://127.0.0.1:{port}{'/v1' if i % 3 else ''}{delim}"
                with self.assertRaises(EngineError):
                    client._validate_engine_url(u)
            checks += 1

        # 3. Receipt.from_payload queryable boolean parity (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                qval = rng.choice([None, True, False])
                rec = Receipt.from_payload({"id": i, "saved": True, "queryable": qval})
                self.assertEqual(rec.queryable, qval)
            else:
                bad_q = rng.choice(["true", "false", 1, 0, [True], {"v": True}])
                with self.assertRaises(EngineError):
                    Receipt.from_payload({"id": 1, "saved": True, "queryable": bad_q})
            checks += 1

        # 4. srb._validate_bin_name + cgf._validate_floor_tuple parity (25,000 checks)
        for i in range(25000):
            if i % 2 == 0:
                bname = f"augmem_{i % 50}{'.exe' if i % 4 == 0 else ''}"
                self.assertEqual(srb._validate_bin_name(bname), bname)
                fl = (2, 17 + (i % 30), i % 4)
                self.assertEqual(cgf._validate_floor_tuple(fl), fl)
            else:
                bad_bn = rng.choice(["", ".", "..", "a/b", r"a\b", "../augmem", "aug\x00mem", "aug\nmem"])
                with self.assertRaises(AssertionError):
                    srb._validate_bin_name(bad_bn)
                bad_fl = rng.choice([(), (True, 2), (2, -1), (2, 3, 4, 5, 6, 7, 8), "2.36"])
                with self.assertRaises(ValueError):
                    cgf._validate_floor_tuple(bad_fl)  # type: ignore[arg-type]
            checks += 1

        self.assertEqual(checks, 105000)
        print(f"AUGMEM_PY_HARDENING_W22_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
