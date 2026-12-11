import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
from concurrent.futures import ThreadPoolExecutor
from augmem import client


class BootstrapContracts(unittest.TestCase):
    def test_venv_binary_without_activation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            name = "Scripts/augmem.exe" if os.name == "nt" else "bin/augmem"
            binary = root / name
            binary.parent.mkdir()
            binary.touch(mode=0o700)
            with mock.patch.dict(os.environ, clear=True), mock.patch.object(
                client.sys, "prefix", td
            ), mock.patch.object(client.shutil, "which", return_value=None):
                self.assertEqual(client._find_binary(), str(binary))

    def test_existing_model_environment(self):
        with mock.patch.dict(
            os.environ,
            {"AUGMEM_MODEL_PATH": "/custom/weights", "AUGMEM_ENCODER": "custom"},
        ):
            self.assertEqual(
                client.default_engine_env()["AUGMEM_MODEL_PATH"], "/custom/weights"
            )
            self.assertEqual(client.default_engine_env()["AUGMEM_ENCODER"], "custom")

    def test_bootstrap_preserves_other_staging(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            foreign = root / ".demo.bootstrap.other.tmp"
            foreign.mkdir()
            (foreign / "sentinel").write_text("other")

            def engine(_binary, args, _env, **kwargs):
                if args[0] == "ingest":
                    Path(args[args.index("--store") + 1]).write_bytes(b"fixture")
                return ""

            with mock.patch.object(client, "_run", side_effect=engine):
                client._bootstrap_store("engine", {}, root / "demo", root)
            self.assertEqual((foreign / "sentinel").read_text(), "other")

    def test_profile_time_is_included_in_startup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tool = root / "engine"
            tool.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(0.7)\n")
            tool.chmod(0o700)
            start = time.monotonic()
            with self.assertRaisesRegex(client.EngineError, "timed out|deadline"):
                client.Memory(
                    store=str(root / "db"), binary=str(tool), startup_timeout=0.12
                )
            self.assertLess(time.monotonic() - start, 0.6)

    def test_permanent_readiness_failure_is_immediate(self):
        with mock.patch.object(
            client.Memory,
            "_request",
            side_effect=client.EngineError("permanent fixture refusal"),
        ) as get:
            with self.assertRaisesRegex(
                client.EngineError, "permanent fixture refusal"
            ):
                client.Memory(url="http://127.0.0.1:23456", startup_timeout=0.3)
            self.assertEqual(get.call_count, 1)

    def test_concurrent_store_initialization_runs_once(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            n = []
            entered = threading.Event()

            def ingest(_binary, args, _env, **kwargs):
                if args[0] == "ingest":
                    n.append(1)
                    entered.set()
                    time.sleep(0.12)
                    Path(args[args.index("--store") + 1]).write_bytes(b"fixture")
                return ""

            def open_store():
                obj = client.Memory(
                    store=str(root / "db"), binary="fixture", startup_timeout=2
                )
                obj.close()

            with mock.patch.object(
                client, "_ensure_profile", return_value={}
            ), mock.patch.object(client, "_run", side_effect=ingest), mock.patch.object(
                client.subprocess, "Popen"
            ), mock.patch.object(
                client.Memory, "_wait_ready"
            ):
                with ThreadPoolExecutor(2) as pool:
                    a = pool.submit(open_store)
                    self.assertTrue(entered.wait(1))
                    b = pool.submit(open_store)
                    a.result(2)
                    b.result(2)
            self.assertEqual(n, [1])
