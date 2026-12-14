"""Tests for SDK port-file startup, AsyncMemory, strict token perms, and platform wheels."""

import asyncio
import base64
import csv
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import augmem
from augmem import client

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_PLAT_WHEEL = REPO_ROOT / "scripts" / "build-platform-wheel.py"
BUILD_MANYLINUX = REPO_ROOT / "scripts" / "build-manylinux228.sh"
CHECK_GLIBC = REPO_ROOT / "scripts" / "check-glibc-floor.py"
RELEASE_YML = REPO_ROOT / ".github" / "workflows" / "release.yml"


def _find_test_binary() -> str | None:
    env = os.environ.get("AUGMEM_BIN")
    if env and Path(env).is_file():
        return env
    cand = REPO_ROOT / "target" / "debug" / "augmem"
    if cand.is_file():
        return str(cand)
    return None


class SdkTokenPermHardeningTests(unittest.TestCase):
    def test_create_auth_token_file_0600_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok_path = root / "secrets" / "engine.token"
            created = augmem.create_auth_token_file(tok_path)
            self.assertEqual(created, tok_path)
            mode = stat.S_IMODE(tok_path.lstat().st_mode)
            self.assertEqual(mode, 0o600)
            loaded = client._load_auth_token(None, str(tok_path), strict_token_perms=True)
            self.assertTrue(loaded)

            with self.assertRaises(augmem.EngineError):
                augmem.create_auth_token_file(tok_path, token="second-token")

            replaced = augmem.create_auth_token_file(tok_path, token="rotated-secret", overwrite=True)
            self.assertEqual(
                client._load_auth_token(None, str(replaced), strict_token_perms=True),
                "rotated-secret",
            )

            target = root / "target.txt"
            target.write_text("keep\n", encoding="utf-8")
            link = root / "sym.token"
            link.symlink_to(target)
            with self.assertRaises(augmem.EngineError):
                augmem.create_auth_token_file(link, overwrite=True)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep\n")

    def test_strict_token_perms_rejects_world_readable_and_non_regular(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            loose = root / "loose.token"
            loose.write_text("top-secret-token\n", encoding="utf-8")
            loose.chmod(0o644)

            # Default remains permissive for backwards compat.
            self.assertEqual(client._load_auth_token(None, str(loose)), "top-secret-token")

            # Strict parameter rejects 0644.
            with self.assertRaises(augmem.EngineError):
                client._load_auth_token(None, str(loose), strict_token_perms=True)

            # Strict env flag rejects 0640 as well.
            loose.chmod(0o640)
            with mock.patch.dict(os.environ, {"AUGMEM_STRICT_TOKEN_PERMS": "1"}):
                with self.assertRaises(augmem.EngineError):
                    client._load_auth_token(None, str(loose))

            loose.chmod(0o600)
            with mock.patch.dict(os.environ, {"AUGMEM_STRICT_TOKEN_PERMS": "1"}):
                self.assertEqual(client._load_auth_token(None, str(loose)), "top-secret-token")

            subdir = root / "token_dir"
            subdir.mkdir()
            with self.assertRaises(augmem.EngineError):
                client._load_auth_token(None, str(subdir))


class BundledBinaryDiscoveryTests(unittest.TestCase):
    def test_find_binary_prefers_env_then_bundled_bin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg_root = Path(td) / "augmem"
            pkg_root.mkdir()
            fake_client = pkg_root / "client.py"
            fake_client.write_text("# stub\n", encoding="utf-8")
            bin_dir = pkg_root / "bin"
            bin_dir.mkdir()
            exe_name = "augmem.exe" if os.name == "nt" else "augmem"
            bundled = bin_dir / exe_name
            bundled.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            bundled.chmod(0o755)

            with mock.patch.object(client, "__file__", str(fake_client)):
                with mock.patch.dict(os.environ, {}, clear=True):
                    with mock.patch("shutil.which", return_value="/usr/bin/augmem"):
                        self.assertEqual(client._find_binary(), str(bundled))
                with mock.patch.dict(os.environ, {"AUGMEM_BIN": "/custom/augmem"}):
                    self.assertEqual(client._find_binary(), "/custom/augmem")


class PortFileAndAsyncLiveTests(unittest.TestCase):
    def test_memory_init_uses_port_file_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "augmem"
            fake_bin.write_text("#!/bin/sh\necho 'USAGE: augmem start [--port-file PATH]'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            store_dir = root / "store"
            seen_cmds: list[list[str]] = []

            class _FakeProc:
                returncode = 0

                def __init__(self, cmd, stdout_data: str = "") -> None:
                    self.args = cmd
                    self._stdout = stdout_data

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def communicate(self, input=None, timeout=None):
                    return (self._stdout, "")

                def poll(self):
                    return None

                def terminate(self):
                    return None

                def wait(self, timeout=None):
                    return 0

            def fake_popen(cmd, **kwargs):
                if "--help" in cmd:
                    return _FakeProc(cmd, "USAGE: augmem start [--port-file PATH]\n")
                seen_cmds.append(list(cmd))
                if "--port-file" in cmd:
                    pf = Path(cmd[cmd.index("--port-file") + 1])
                    pf.write_text("43127\n", encoding="utf-8")
                return _FakeProc(cmd)

            with mock.patch("augmem.client._ensure_profile", return_value={}):
                with mock.patch("augmem.client._bootstrap_store"):
                    with mock.patch("augmem.client._harden_store_perms"):
                        with mock.patch("subprocess.Popen", side_effect=fake_popen):
                            with mock.patch.object(client.Memory, "_wait_ready"):
                                with mock.patch.object(client.Memory, "close"):
                                    mem = augmem.Memory(store=str(store_dir), binary=str(fake_bin))
                                    self.assertEqual(mem.url, "http://127.0.0.1:43127")
            self.assertEqual(len(seen_cmds), 1)
            self.assertIn("--port-file", seen_cmds[0])
            self.assertEqual(seen_cmds[0][seen_cmds[0].index("--port") + 1], "0")

    def test_live_port_file_and_async_memory_roundtrip(self) -> None:
        binary = _find_test_binary()
        if not binary:
            self.skipTest("compiled augmem binary not configured via AUGMEM_BIN")
        self.assertTrue(client._supports_port_file(binary))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store_dir = root / "store"
            conf = root / "classes.conf"
            conf.write_text("reference/\tondemand\n", encoding="utf-8")
            seed = root / "seed.jsonl"
            seed.write_text(
                '{"id":1,"namespace":"sdk","content":"port-file and async sdk work end-to-end","importance":0.9,"actor":"e2e","source":"py"}\n',
                encoding="utf-8",
            )
            ing = subprocess.run(
                [binary, "ingest", "--from", str(seed), "--conf", str(conf), "--store", str(store_dir)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(ing.returncode, 0, msg=ing.stdout + ing.stderr)
            tok_file = augmem.create_auth_token_file(root / "auth.token", token="live-portfile-secret-0123456789")

            async def _exercise() -> None:
                unopened = augmem.AsyncMemory(url="http://127.0.0.1:1")
                with self.assertRaises(augmem.EngineError):
                    _ = unopened.url

                port_file = root / "run" / "engine.port"
                cmd = [
                    binary,
                    "start",
                    "--store",
                    str(store_dir),
                    "--port",
                    "0",
                    "--port-file",
                    str(port_file),
                    "--auth-token-file",
                    str(tok_file),
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                try:
                    import time

                    deadline = time.monotonic() + 10.0
                    bound_port = 0
                    while time.monotonic() < deadline:
                        self.assertIsNone(proc.poll(), "engine exited unexpectedly")
                        if port_file.is_file():
                            raw = port_file.read_text(encoding="utf-8").strip()
                            if raw.isdigit() and int(raw) > 0:
                                bound_port = int(raw)
                                break
                        time.sleep(0.02)
                    self.assertGreater(bound_port, 0, "port-file did not receive valid port")
                    self.assertEqual(stat.S_IMODE(port_file.lstat().st_mode), 0o600)

                    async with augmem.AsyncMemory(
                        url=f"http://127.0.0.1:{bound_port}",
                        auth_token_file=str(tok_file),
                        strict_token_perms=True,
                    ) as amem:
                        health = await amem.health()
                        self.assertTrue(health.get("alive"), health)
                        hits = await amem.search("port-file async", k=3, namespace="sdk")
                        self.assertTrue(any("port-file" in h.text for h in hits), hits)
                        rec = await amem.retrieve(hits[0].id)
                        self.assertIsNotNone(rec)
                        self.assertIn("port-file", rec.text)
                        ctx = await amem.context("port-file", k=3, namespace="sdk")
                        self.assertIn("port-file", str(ctx))

                        with mock.patch.object(
                            amem._mem,
                            "store",
                            return_value=augmem.Receipt.from_payload(
                                {
                                    "id": 99,
                                    "saved": True,
                                    "era": "nomic-v1.5",
                                    "dim": 768,
                                    "queryable": True,
                                    "commit_stamp": 1,
                                },
                                namespace="sdk",
                            ),
                        ) as store_mock:
                            rc = await amem.store("hello async", namespace="sdk")
                            self.assertEqual(rc.id, 99)
                            store_mock.assert_called_once()
                finally:
                    proc.terminate()
                    proc.wait(timeout=5)
                    if proc.stderr is not None:
                        proc.stderr.close()

            asyncio.run(_exercise())


def _compile_x86_64_glibc225_elf(dest: Path) -> Path:
    src = dest.parent / (dest.name + ".c")
    src.write_text(
        'extern int write(int, const void *, unsigned long);\n'
        'extern void _exit(int);\n'
        '__asm__(".symver write,write@GLIBC_2.2.5");\n'
        '__asm__(".symver _exit,_exit@GLIBC_2.2.5");\n'
        'void _start(void) { (void)write(1, "ok\\n", 3); _exit(0); }\n',
        encoding="utf-8",
    )
    subprocess.run(["cc", "-nostartfiles", str(src), "-lc", "-o", str(dest)], check=True)
    return dest


class PlatformWheelAndWorkflowTests(unittest.TestCase):
    def test_build_platform_wheel_packages_binary_and_valid_record(self) -> None:
        if not shutil.which("cc") or os.uname().machine != "x86_64":
            self.skipTest("requires x86_64 Linux cc for synthetic GLIBC_2.2.5 ELF test")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            elf_bin = _compile_x86_64_glibc225_elf(root / "augmem")
            dry_outdir = root / "dry-dist"
            dry = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_PLAT_WHEEL),
                    "--source",
                    str(REPO_ROOT / "python"),
                    "--binary",
                    str(elf_bin),
                    "--plat-tag",
                    "manylinux_2_28_x86_64",
                    "--outdir",
                    str(dry_outdir),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertFalse(dry_outdir.exists(), "build-platform-wheel --dry-run created outdir")

            outdir = root / "dist"
            run = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_PLAT_WHEEL),
                    "--source",
                    str(REPO_ROOT / "python"),
                    "--binary",
                    str(elf_bin),
                    "--plat-tag",
                    "manylinux_2_28_x86_64",
                    "--outdir",
                    str(outdir),
                    "--epoch",
                    "1767225600",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            wheels = list(outdir.glob("*.whl"))
            self.assertEqual(len(wheels), 1)
            whl = wheels[0]
            self.assertTrue(whl.name.endswith("-py3-none-manylinux_2_28_x86_64.whl"), whl.name)

            with zipfile.ZipFile(whl) as zf:
                names = set(zf.namelist())
                self.assertIn("augmem/bin/augmem", names)
                self.assertIn("augmem/__init__.py", names)
                self.assertIn("augmem/client.py", names)
                self.assertFalse(any(n.endswith("entry_points.txt") for n in names))
                self.assertTrue(any(n.endswith("/LICENSE") for n in names))

                bin_info = zf.getinfo("augmem/bin/augmem")
                mode = (bin_info.external_attr >> 16) & 0o777
                self.assertEqual(mode, 0o755)

                wheel_meta = [n for n in names if n.endswith(".dist-info/WHEEL")][0]
                wheel_txt = zf.read(wheel_meta).decode("utf-8")
                self.assertIn("Root-Is-Purelib: false", wheel_txt)
                self.assertIn("Tag: py3-none-manylinux_2_28_x86_64", wheel_txt)

                rec_name = [n for n in names if n.endswith(".dist-info/RECORD")][0]
                rows = list(csv.reader(io.StringIO(zf.read(rec_name).decode("utf-8"))))
                rec_map = {r[0]: (r[1], r[2]) for r in rows}
                self.assertEqual(set(rec_map), names)
                for fname in names:
                    if fname == rec_name:
                        self.assertEqual(rec_map[fname], ("", ""))
                        continue
                    data = zf.read(fname)
                    expected_digest = "sha256=" + base64.urlsafe_b64encode(
                        hashlib.sha256(data).digest()
                    ).decode("ascii").rstrip("=")
                    self.assertEqual(rec_map[fname], (expected_digest, str(len(data))))

    def test_wheel_rejects_wrong_arch_high_glibc_and_non_elf(self) -> None:
        if not shutil.which("cc") or os.uname().machine != "x86_64":
            self.skipTest("requires x86_64 Linux cc")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            elf225 = _compile_x86_64_glibc225_elf(root / "augmem_225")
            sym_bin = root / "augmem_sym"
            sym_bin.symlink_to(elf225)
            stub = root / "stub.sh"
            stub.write_bytes(b"#!/bin/sh\necho not-an-elf\n")
            stub.chmod(0o755)

            bad_cases = [
                (
                    "py_symlink_binary_refused",
                    [
                        sys.executable,
                        str(BUILD_PLAT_WHEEL),
                        "--source",
                        str(REPO_ROOT / "python"),
                        "--binary",
                        str(sym_bin),
                        "--plat-tag",
                        "manylinux_2_28_x86_64",
                        "--outdir",
                        str(root / "out0"),
                    ],
                    root / "out0",
                ),
                (
                    "sh_symlink_binary_refused",
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--binary",
                        str(sym_bin),
                        "--arch",
                        "x86_64",
                        "--out-dir",
                        str(root / "out0b"),
                    ],
                    root / "out0b",
                ),
                (
                    "py_wrong_arch_aarch64",
                    [
                        sys.executable,
                        str(BUILD_PLAT_WHEEL),
                        "--source",
                        str(REPO_ROOT / "python"),
                        "--binary",
                        str(elf225),
                        "--plat-tag",
                        "manylinux_2_28_aarch64",
                        "--outdir",
                        str(root / "out1"),
                    ],
                    root / "out1",
                ),
                (
                    "py_non_elf_stub",
                    [
                        sys.executable,
                        str(BUILD_PLAT_WHEEL),
                        "--source",
                        str(REPO_ROOT / "python"),
                        "--binary",
                        str(stub),
                        "--plat-tag",
                        "manylinux_2_28_x86_64",
                        "--outdir",
                        str(root / "out2"),
                    ],
                    root / "out2",
                ),
                (
                    "py_max_glibc_exceeds_tag",
                    [
                        sys.executable,
                        str(BUILD_PLAT_WHEEL),
                        "--source",
                        str(REPO_ROOT / "python"),
                        "--binary",
                        str(elf225),
                        "--plat-tag",
                        "manylinux_2_28_x86_64",
                        "--max-glibc",
                        "2.39",
                        "--outdir",
                        str(root / "out3"),
                    ],
                    root / "out3",
                ),
                (
                    "sh_wrong_arch_aarch64",
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--binary",
                        str(elf225),
                        "--arch",
                        "aarch64",
                        "--out-dir",
                        str(root / "out4"),
                    ],
                    root / "out4",
                ),
                (
                    "sh_wrong_arch_aarch64_dry_run",
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--binary",
                        str(elf225),
                        "--arch",
                        "aarch64",
                        "--dry-run",
                        "--out-dir",
                        str(root / "out4b"),
                    ],
                    root / "out4b",
                ),
                (
                    "sh_max_glibc_239_under_228_dry_run",
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--binary",
                        str(elf225),
                        "--arch",
                        "aarch64",
                        "--max-glibc",
                        "2.39",
                        "--dry-run",
                        "--out-dir",
                        str(root / "out5"),
                    ],
                    root / "out5",
                ),
                (
                    "sh_max_glibc_239_under_228_matching_arch_dry_run",
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--binary",
                        str(elf225),
                        "--arch",
                        "x86_64",
                        "--max-glibc",
                        "2.39",
                        "--dry-run",
                        "--out-dir",
                        str(root / "out5b"),
                    ],
                    root / "out5b",
                ),
                (
                    "sh_dry_run_high_glibc_without_binary",
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--arch",
                        "x86_64",
                        "--max-glibc",
                        "2.39",
                        "--dry-run",
                        "--out-dir",
                        str(root / "out5c"),
                    ],
                    root / "out5c",
                ),
            ]

            host_bin = _find_test_binary()
            if host_bin:
                bad_cases.extend(
                    [
                        (
                            "x86_64_binary_aarch64_tag_raised_floor_dry_run",
                            [
                                "bash",
                                str(BUILD_MANYLINUX),
                                "--binary",
                                host_bin,
                                "--arch",
                                "aarch64",
                                "--max-glibc",
                                "2.39",
                                "--dry-run",
                                "--out-dir",
                                str(root / "out6"),
                            ],
                            root / "out6",
                        ),
                        (
                            "host_binary_exceeds_manylinux228_py",
                            [
                                sys.executable,
                                str(BUILD_PLAT_WHEEL),
                                "--source",
                                str(REPO_ROOT / "python"),
                                "--binary",
                                host_bin,
                                "--plat-tag",
                                "manylinux_2_28_x86_64",
                                "--outdir",
                                str(root / "out7"),
                            ],
                            root / "out7",
                        ),
                        (
                            "host_binary_exceeds_manylinux228_sh",
                            [
                                "bash",
                                str(BUILD_MANYLINUX),
                                "--binary",
                                host_bin,
                                "--arch",
                                "x86_64",
                                "--out-dir",
                                str(root / "out8"),
                            ],
                            root / "out8",
                        ),
                    ]
                )

            for label, cmd, out_path in bad_cases:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(res.returncode, 0, f"{label} unexpectedly succeeded: {res.stdout}")
                self.assertFalse(out_path.exists(), f"{label} created output dir {out_path} on failure")

    def test_release_workflow_and_manylinux_script_checks(self) -> None:
        wf = RELEASE_YML.read_text(encoding="utf-8")
        self.assertIn("aarch64-unknown-linux-gnu", wf)
        self.assertIn("ubuntu-22.04-arm", wf)
        self.assertIn("if: runner.os == 'Linux'", wf)
        self.assertIn("augmem-aarch64-unknown-linux-gnu", wf)

        sh_txt = BUILD_MANYLINUX.read_text(encoding="utf-8")
        self.assertIn("--target-dir /src/target", sh_txt)
        self.assertIn("--bin augmem", sh_txt)
        self.assertIn("v3-monolith", sh_txt)

        meta_env = dict(os.environ)
        meta_env.pop("CARGO_TARGET_DIR", None)
        meta = subprocess.run(
            ["cargo", "metadata", "--manifest-path", str(REPO_ROOT / "engine" / "Cargo.toml"), "--offline", "--no-deps", "--format-version", "1"],
            capture_output=True,
            text=True,
            timeout=20,
            env=meta_env,
            check=True,
        )
        tdir = Path(json.loads(meta.stdout)["target_directory"])
        self.assertEqual(tdir, REPO_ROOT / "engine" / "target")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dry_dir = root / "never-created-dist"
            dry = subprocess.run(
                ["bash", str(BUILD_MANYLINUX), "--dry-run", "--arch", "aarch64", "--out-dir", str(dry_dir)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertIn("manylinux_2_28_aarch64", dry.stdout)
            self.assertIn("max_glibc: 2.28", dry.stdout)
            self.assertFalse(dry_dir.exists(), "--dry-run must not create --out-dir or wheel")

            if shutil.which("cc") and os.uname().machine == "x86_64":
                elf225 = _compile_x86_64_glibc225_elf(root / "augmem_dry")
                dry_bin_dir = root / "never-created-bin-dist"
                dry_bin = subprocess.run(
                    [
                        "bash",
                        str(BUILD_MANYLINUX),
                        "--binary",
                        str(elf225),
                        "--arch",
                        "x86_64",
                        "--out-dir",
                        str(dry_bin_dir),
                        "--dry-run",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(dry_bin.returncode, 0, dry_bin.stderr)
                self.assertFalse(dry_bin_dir.exists(), "--binary --dry-run wrote outdir or wheel")

        self_test = subprocess.run(
            [sys.executable, str(CHECK_GLIBC), "--self-test"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(self_test.returncode, 0, self_test.stderr)
        self.assertIn("self-test ok", self_test.stdout)


if __name__ == "__main__":
    unittest.main()
