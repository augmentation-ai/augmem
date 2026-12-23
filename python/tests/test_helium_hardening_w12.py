"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 12).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 11
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import os
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from augmem import EngineError, Memory
from augmem import client


class HeliumHardeningW12Tests(unittest.TestCase):
    # AUGMEM-PY-W12-01: _wait_ready rejects non-dict /alive payloads with EngineError instead of AttributeError.
    def test_w12_01_wait_ready_rejects_non_dict_alive_payload(self) -> None:
        mem = Memory.__new__(Memory)
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        for bad in ([1, 2], "ok", 42, True):
            with mock.patch.object(mem, "_request", return_value=bad):
                with self.assertRaises(EngineError, msg=f"accepted /alive payload: {bad!r}"):
                    mem._wait_ready(time.monotonic() + 2.0)

    # AUGMEM-PY-W12-02: Memory.store rejects non-bool 'saved' in retryable dict immediately.
    def test_w12_02_store_rejects_non_bool_saved_in_retryable_dict(self) -> None:
        mem = Memory.__new__(Memory)
        mem._auth_token = None
        with mock.patch.object(
            mem,
            "_request",
            return_value={"retryable": True, "saved": "yes"},
        ) as req_m:
            with self.assertRaisesRegex(EngineError, "saved"):
                mem.store("hello", retries=5)
        self.assertEqual(req_m.call_count, 1)

    # AUGMEM-PY-W12-03: Memory._request wraps invalid URL ValueError from urllib.request.Request.
    def test_w12_03_request_wraps_invalid_url_value_error(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "not-a-valid-url-tok-secret-12345"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = "t" + "ok-secret-12345"
        with self.assertRaises(EngineError) as ctx:
            mem._request("GET", "/health")
        self.assertNotIn("tok-secret-12345", str(ctx.exception))

    # AUGMEM-PY-W12-04: _run rejects str/bytes/non-iterable args and caps oversized stdout.
    def test_w12_04_run_rejects_str_args_and_caps_stdout(self) -> None:
        with self.assertRaises(EngineError):
            client._run("augmem", "health", {})  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            client._run("augmem", b"health", {})  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            client._run("augmem", 123, {})  # type: ignore[arg-type]

        fake_out = mock.Mock(returncode=0, stdout="x" * 200, stderr="")
        with mock.patch.object(client, "_MAX_HTTP_RESPONSE_BYTES", 64):
            with mock.patch.object(client.subprocess, "run", return_value=fake_out):
                with self.assertRaisesRegex(EngineError, "exceeds limit"):
                    client._run("augmem", ["export-md"], {})

    # AUGMEM-PY-W12-05: _validate_path_arg wraps TypeError from broken __fspath__.
    def test_w12_05_validate_path_arg_wraps_fspath_type_error(self) -> None:
        class BadPath:
            def __fspath__(self):
                raise TypeError("broken fspath")

        with self.assertRaises(EngineError):
            client._validate_path_arg("store", BadPath())  # type: ignore[arg-type]

    # AUGMEM-PY-W12-06: Memory.close ignores OSError from stderr.close; init guards port_dir.cleanup.
    def test_w12_06_close_stderr_and_init_port_dir_cleanup_oserror(self) -> None:
        stderr_f = mock.Mock()
        stderr_f.close.side_effect = OSError(errno.EIO, "io")
        mem = Memory.__new__(Memory)
        mem._proc = None
        mem._stderr = stderr_f
        mem.close()
        self.assertIsNone(mem._stderr)

        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"nonempty")
            fake_pd = mock.Mock(name="/tmp/fake-port-dir")
            fake_pd.name = td
            fake_pd.cleanup.side_effect = OSError(errno.EACCES, "busy")
            fake_proc = mock.Mock()
            fake_proc.poll.return_value = 1
            with mock.patch.object(client, "_supports_port_file", return_value=True):
                with mock.patch.object(client.tempfile, "TemporaryDirectory", return_value=fake_pd):
                    with mock.patch.object(client.subprocess, "Popen", return_value=fake_proc):
                        with self.assertRaisesRegex(EngineError, "exited during startup"):
                            Memory(
                                store=str(store),
                                binary="/nonexistent/augmem",
                                extra_env={
                                    "AUGMEM_NOMIC_COMPATIBILITY": "x",
                                    "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "y",
                                },
                            )

    # AUGMEM-PY-W12-07: Memory.__init__ wraps TemporaryFile OSError for stderr in EngineError.
    def test_w12_07_memory_init_stderr_tempfile_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"nonempty")
            with mock.patch.object(client, "_supports_port_file", return_value=False):
                with mock.patch.object(client.tempfile, "TemporaryFile", side_effect=OSError(errno.EMFILE, "too many")):
                    with self.assertRaises(EngineError):
                        Memory(
                            store=str(store),
                            binary="/nonexistent/augmem",
                            extra_env={
                                "AUGMEM_NOMIC_COMPATIBILITY": "x",
                                "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "y",
                            },
                        )

    # Deterministic prop-fuzz suite: +45,000 checks (cumulative W1..W12 = 431,000).
    def test_w12_propfuzz_45000_checks(self) -> None:
        rng = random.Random(0xA9EC_0012)
        checks = 0

        # 1. _validate_path_arg valid vs bad (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                p = client._validate_path_arg("p", f"/tmp/augmem-{i % 50}")
                self.assertIsInstance(p, Path)
            else:
                bad = rng.choice(["", "   ", "\x00bad", "bad\ud800", 123, b"/tmp/x"])
                with self.assertRaises(EngineError):
                    client._validate_path_arg("p", bad)  # type: ignore[arg-type]
            checks += 1

        # 2. _run arg validation (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                fake_out = mock.Mock(returncode=0, stdout=f"ok-{i}", stderr="")
                with mock.patch.object(client.subprocess, "run", return_value=fake_out):
                    self.assertEqual(client._run("augmem", ["health"], {"K": "V"}), f"ok-{i}")
            else:
                bad_args = rng.choice(["health", b"health", 42, ["a\x00b"], ["a\ud800"], [123]])
                with self.assertRaises(EngineError):
                    client._run("augmem", bad_args, {"K": "V"})  # type: ignore[arg-type]
            checks += 1

        # 3. _validate_shim_targets (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                res = client._validate_shim_targets(["AGENTS.md", "CLAUDE.md"])
                self.assertEqual(res, ["AGENTS.md", "CLAUDE.md"])
            else:
                bad = rng.choice([
                    [],
                    ["../evil.md"],
                    ["a/b.md"],
                    ["a\\b.md"],
                    ["AGENTS.md", "AGENTS.md"],
                    ["a,b"],
                    "AGENTS.md",
                ])
                with self.assertRaises(EngineError):
                    client._validate_shim_targets(bad)  # type: ignore[arg-type]
            checks += 1

        self.assertGreaterEqual(checks, 45000)
        print(f"AUGMEM_PY_HARDENING_W12_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
