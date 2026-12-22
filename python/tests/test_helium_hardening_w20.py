"""Deterministic Tier-0 supply-chain hardening tests and prop-fuzz suite (Wave 20).

Covers 8 additional real P1/P2 bugs across all 5 scripts/*.py modules stacked
atop Wave 19 without modifying happy-path behavior.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import random
import stat
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w20", "build-platform-wheel.py")
bpr = _load_script("build_python_release_w20", "build-python-release.py")
cgf = _load_script("check_glibc_floor_w20", "check-glibc-floor.py")
srb = _load_script("smoke_release_bin_w20", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w20", "test-python-release-metadata.py")


def _sha256_b64(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


class HeliumHardeningW20Tests(unittest.TestCase):
    # AUGMEM-PY-W20-01: check-glibc-floor main() catches TimeoutExpired and returns exit code 2.
    def test_w20_01_check_glibc_floor_timeout_returns_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "slow.elf"
            f.write_bytes(b"\x7fELF")
            with mock.patch.object(cgf.sys, "argv", ["check-glibc-floor.py", str(f)]):
                with mock.patch.object(
                    cgf.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(["readelf"], 30),
                ):
                    stderr = io.StringIO()
                    with mock.patch.object(cgf.sys, "stderr", stderr):
                        rc = cgf.main()
            self.assertEqual(rc, 2)
            self.assertIn("could not check", stderr.getvalue())

    # AUGMEM-PY-W20-02: build-platform-wheel uses O_NOFOLLOW bounded regular-file reads.
    def test_w20_02_wheel_read_regular_bounded_refuses_symlink_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.bin"
            real.write_bytes(b"0123456789")
            sym = root / "sym.bin"
            sym.symlink_to(real)

            with self.assertRaises(SystemExit):
                bpw._read_regular_bounded(sym, 1024, "binary")
            with self.assertRaises(SystemExit):
                bpw._read_regular_bounded(real, 5, "binary")
            self.assertEqual(bpw._read_regular_bounded(real, 10, "binary"), b"0123456789")

    # AUGMEM-PY-W20-03: build-platform-wheel validates explicit epoch, refuses symlinked outdir,
    # and validates base wheel stem format.
    def test_w20_03_wheel_epoch_outdir_symlink_and_stem_validation(self) -> None:
        with self.assertRaises(SystemExit):
            bpw._validate_epoch(True)
        with self.assertRaises(SystemExit):
            bpw._validate_epoch(-1)
        with self.assertRaises(SystemExit):
            bpw._validate_epoch(10**12)
        self.assertEqual(bpw._validate_epoch(0), 0)

        self.assertEqual(bpw._parse_base_wheel_stem("augmem-0.5.1-py3-none-any.whl"), ("augmem", "0.5.1"))
        for bad_name in ("broken.whl", "../evil-0.5.1-py3-none-any.whl", "augmem-bad!ver-py3-none-any.whl"):
            with self.assertRaises(SystemExit, msg=f"accepted bad wheel name={bad_name!r}"):
                bpw._parse_base_wheel_stem(bad_name)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "python"
            src.mkdir()
            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\n', encoding="utf-8"
            )
            bin_p = root / "augmem.exe"
            buf = bytearray(128)
            buf[0:2] = b"MZ"
            buf[60] = 64
            buf[64:68] = b"PE\x00\x00"
            buf[68:70] = b"\x64\x86"
            bin_p.write_bytes(bytes(buf))
            real_out = root / "real_out"
            real_out.mkdir()
            sym_out = root / "sym_out"
            sym_out.symlink_to(real_out)
            with self.assertRaises(SystemExit):
                bpw.build_platform_wheel(
                    source=src,
                    binary=bin_p,
                    plat_tag="win_amd64",
                    outdir=sym_out,
                    epoch=1700000000,
                )
            with self.assertRaises(SystemExit):
                bpw.build_platform_wheel(
                    source=src,
                    binary=bin_p,
                    plat_tag="win_amd64",
                    outdir=real_out,
                    epoch=-5,
                )

    # AUGMEM-PY-W20-04: build-python-release enforces member-count and size caps in _normalize_sdist.
    def test_w20_04_normalize_sdist_caps_members_and_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arc = root / "many.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-0.1/big.bin")
                data = b"x" * 128
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with mock.patch.object(bpr, "_MAX_SDIST_MEMBER_BYTES", 64):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1700000000)

            arc2 = root / "count.tar.gz"
            with tarfile.open(arc2, "w:gz") as tf:
                for i in range(5):
                    ti = tarfile.TarInfo(f"pkg-0.1/f{i}.py")
                    ti.size = 1
                    tf.addfile(ti, io.BytesIO(b"a"))
            with mock.patch.object(bpr, "_MAX_SDIST_MEMBERS", 3):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc2, 1700000000)

    # AUGMEM-PY-W20-05: build-python-release refuses pre-existing symlink/file at .normalized without unlinking it.
    def test_w20_05_normalize_sdist_refuses_preexisting_normalized_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arc = root / "pkg-0.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                ti = tarfile.TarInfo("pkg-0.1/a.py")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"x"))
            victim = root / "victim.txt"
            victim.write_text("KEEP_ME", encoding="utf-8")
            norm = arc.with_suffix(".normalized")
            norm.symlink_to(victim)

            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(arc, 1700000000)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_ME")
            self.assertTrue(norm.is_symlink())

    # AUGMEM-PY-W20-06: smoke-release-bin McpSession.call requires jsonrpc=="2.0" and dict result.
    def test_w20_06_mcp_session_call_requires_jsonrpc_2_and_dict_result(self) -> None:
        bad_payloads = [
            '{"id":1,"result":{}}\n',
            '{"jsonrpc":"1.0","id":1,"result":{}}\n',
            '{"jsonrpc":"2.0","id":1,"result":"oops"}\n',
            '{"jsonrpc":"2.0","id":1,"result":null}\n',
            '{"jsonrpc":"2.0","id":1}\n',
        ]
        for raw in bad_payloads:
            fake_proc = mock.Mock()
            fake_proc.stdin = io.StringIO()
            fake_proc.stdout = io.StringIO(raw)
            fake_proc.stderr = io.StringIO("")
            sess = srb.McpSession.__new__(srb.McpSession)
            sess.proc = fake_proc
            sess.next_id = 1
            with self.assertRaises(AssertionError, msg=f"accepted malformed resp={raw!r}"):
                sess.call("initialize", {})

    # AUGMEM-PY-W20-07: smoke-release-bin bounds stderr reads and rejects non-finite/duplicate init JSON.
    def test_w20_07_smoke_bounds_stderr_and_validates_init_json(self) -> None:
        big = io.StringIO("E" * (srb._MAX_STDERR_BYTES + 1024))
        got = srb._read_stderr_bounded(big)
        self.assertLessEqual(len(got), srb._MAX_STDERR_BYTES + 32)
        self.assertIn("truncated", got)

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for rel in [
                "augmem", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "LICENSING.md",
                "PRIVACY.md", "plugins/README.md", "README.md", "CHANGELOG.md",
                "MODELS.md", "SECURITY.md", "INTEGRATIONS.md", "scripts/fetch-models.sh",
                "examples/quickstart.py", "bench/longmemeval_retrieval.py", "python/pyproject.toml",
            ]:
                p = d / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("ok", encoding="utf-8")
            (d / "templates").mkdir()

            bad_inits = [
                json.dumps({
                    "ok": True, "dry_run": True, "client": "claude", "root": "ROOT",
                    "files": [".mcp.json", ".mcp.json", ".claude/settings.json", "CLAUDE.md"],
                    "changed": ["a", "b", "c"],
                }),
                json.dumps({
                    "ok": True, "dry_run": True, "client": "claude", "root": "ROOT",
                    "files": [{"x": 1}, ".claude/settings.json", "CLAUDE.md"],
                    "changed": ["a", "b", "c"],
                }),
                '{"ok":true,"dry_run":true,"client":"claude","root":"ROOT","files":[".mcp.json",".claude/settings.json","CLAUDE.md"],"changed":["a","b","c"],"extra":NaN}',
            ]
            for bad_json in bad_inits:
                def fake_run(cmd, env, label, cwd=None, _bj=bad_json):
                    if label == "--help":
                        return mock.Mock(stdout="augmem help", stderr="", returncode=0)
                    if label == "--version":
                        return mock.Mock(stdout="augmem 0.5.1\n", stderr="", returncode=0)
                    out = _bj.replace("ROOT", str(cwd))
                    return mock.Mock(stdout=out, stderr="", returncode=0)

                with mock.patch.object(srb.sys, "argv", ["smoke-release-bin.py", "--dir", str(d), "--bin", "augmem"]):
                    with mock.patch.object(srb, "run_cli", side_effect=fake_run):
                        with self.assertRaises(AssertionError, msg=f"accepted bad init json={bad_json!r}"):
                            srb.main()

    # AUGMEM-PY-W20-08: test-python-release-metadata validates dist non-symlink dir, caps member count,
    # and rejects CR/NUL/invalid UTF-8 in METADATA/PKG-INFO headers.
    def test_w20_08_release_metadata_header_ctrl_member_cap_and_symlink_dist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dist = root / "real_dist"
            real_dist.mkdir()
            sym_dist = root / "sym_dist"
            sym_dist.symlink_to(real_dist)
            with self.assertRaises(SystemExit):
                trm.check(sym_dist)

            whl = root / "many.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                for i in range(5):
                    zf.writestr(f"augmem/f{i}.py", b"x")
            with mock.patch.object(trm, "_MAX_ARCHIVE_MEMBERS", 3):
                with self.assertRaises(SystemExit):
                    trm._read_wheel_safe(whl)

        for bad_hdr in (
            b"Metadata-Version: 2.1\r\nName: augmem\r\n\r\nbody",
            b"Metadata-Version: 2.1\x00Name: augmem\n\nbody",
            b"Metadata-Version: 2.1\nName: \xff\xfe\n\nbody",
            b"Metadata-Version: 2.1\nName: aug\x1bmem\n\nbody",
        ):
            with self.assertRaises(SystemExit, msg=f"accepted bad metadata={bad_hdr!r}"):
                trm._validate_metadata_bytes(bad_hdr, "METADATA")
        trm._validate_metadata_bytes(b"Metadata-Version: 2.1\nName: augmem\n\nbody ok\n", "METADATA")

    # Deterministic prop-fuzz suite: +65,000 checks (cumulative W1..W20 = 901,000).
    def test_w20_propfuzz_65000_checks(self) -> None:
        rng = random.Random(0xA9F4_0020)
        checks = 0

        # 1. _parse_base_wheel_stem (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                pkg = f"augmem_{rng.randint(0, 99)}"
                ver = f"{rng.randint(0, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}"
                self.assertEqual(bpw._parse_base_wheel_stem(f"{pkg}-{ver}-py3-none-any.whl"), (pkg, ver))
            else:
                bad = rng.choice([
                    "onlyone.whl",
                    "augmem-0.5.1.zip",
                    "../evil-0.5.1-py3-none-any.whl",
                    "augmem--py3-none-any.whl",
                    "BADPKG-0.5.1-py3-none-any.whl",
                ])
                with self.assertRaises(SystemExit):
                    bpw._parse_base_wheel_stem(bad)
            checks += 1

        # 2. _validate_epoch (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                ep = rng.randint(0, bpw._MAX_EPOCH)
                self.assertEqual(bpw._validate_epoch(ep), ep)
            else:
                bad_ep = rng.choice([True, False, -rng.randint(1, 1000), bpw._MAX_EPOCH + rng.randint(1, 1000), "0"])
                with self.assertRaises(SystemExit):
                    bpw._validate_epoch(bad_ep)
            checks += 1

        # 3. _validate_metadata_bytes (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                val = f"desc-{rng.randint(0, 99999)}"
                data = f"Metadata-Version: 2.1\nSummary: {val}\n\nbody\n".encode("utf-8")
                trm._validate_metadata_bytes(data, "METADATA")
            else:
                bad_ch = rng.choice([b"\r", b"\x00", b"\x07", b"\x1b", b"\x7f", b"\xff"])
                data = b"Metadata-Version: 2.1\nSummary: bad" + bad_ch + b"val\n\nbody"
                with self.assertRaises(SystemExit):
                    trm._validate_metadata_bytes(data, "METADATA")
            checks += 1

        # 4. McpSession.call jsonrpc & dict result check (15,000 checks)
        for i in range(15000):
            fake_proc = mock.Mock()
            fake_proc.stdin = io.StringIO()
            fake_proc.stderr = io.StringIO("")
            sess = srb.McpSession.__new__(srb.McpSession)
            sess.proc = fake_proc
            sess.next_id = 1
            if i % 2 == 0:
                fake_proc.stdout = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"n": i}}) + "\n")
                resp = sess.call("ping", {})
                self.assertEqual(resp["result"]["n"], i)
            else:
                bad_obj = rng.choice([
                    {"id": 1, "result": {}},
                    {"jsonrpc": "1.0", "id": 1, "result": {}},
                    {"jsonrpc": "2.0", "id": 1, "result": "bad"},
                    {"jsonrpc": "2.0", "id": 1, "result": [1, 2]},
                    {"jsonrpc": "2.0", "id": 1, "result": None},
                ])
                fake_proc.stdout = io.StringIO(json.dumps(bad_obj) + "\n")
                with self.assertRaises(AssertionError):
                    sess.call("ping", {})
            checks += 1

        self.assertGreaterEqual(checks, 65000)
        print(f"AUGMEM_PY_HARDENING_W20_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
