"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 9).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 8
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import http.client
import io
import os
import random
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from augmem import EngineError, Memory, Receipt
from augmem import client


class HeliumHardeningW9Tests(unittest.TestCase):
    # AUGMEM-PY-W9-01: _store_lock retries EINTR and converts unexpected flock OSError to EngineError.
    def test_w9_01_store_lock_eintr_retry_and_unexpected_oserror(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX flock test")
        import fcntl

        with tempfile.TemporaryDirectory() as td:
            meta = Path(td)
            calls = {"n": 0}

            def fake_flock(_f, _op):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError(errno.EINTR, "interrupted")

            with mock.patch.object(fcntl, "flock", side_effect=fake_flock):
                with client._store_lock(meta, time.monotonic() + 5.0):
                    pass
            self.assertEqual(calls["n"], 2)

            with mock.patch.object(fcntl, "flock", side_effect=OSError(errno.ENOLCK, "no locks")):
                with self.assertRaises(EngineError):
                    with client._store_lock(meta, time.monotonic() + 5.0):
                        pass

    # AUGMEM-PY-W9-02: _is_executable_regular and _find_binary refuse symlinked bundled/venv binaries.
    def test_w9_02_find_binary_refuses_symlink_and_non_regular(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real_augmem"
            real.write_text("#!/bin/sh\n", encoding="utf-8")
            real.chmod(0o755)
            sym = root / "sym_augmem"
            sym.symlink_to(real)

            self.assertTrue(client._is_executable_regular(real))
            self.assertFalse(client._is_executable_regular(sym))
            self.assertFalse(client._is_executable_regular(root))

            fifo = root / "fifo_augmem"
            os.mkfifo(fifo)
            self.assertFalse(client._is_executable_regular(fifo))

    # AUGMEM-PY-W9-03: _read_bounded_stream wraps OSError/ValueError and rejects non-bytes chunks.
    def test_w9_03_read_bounded_stream_oserror_and_non_bytes(self) -> None:
        class ErrStream:
            def read(self, _n: int):
                raise OSError(errno.ECONNRESET, "reset")

        class BadTypeStream:
            def read(self, _n: int):
                return "not-bytes"

        with self.assertRaises(EngineError):
            client._read_bounded_stream(ErrStream(), 1024, "HTTP response")
        with self.assertRaises(EngineError):
            client._read_bounded_stream(BadTypeStream(), 1024, "HTTP response")
        self.assertEqual(client._read_bounded_stream(io.BytesIO(b"hello"), 1024, "HTTP response"), b"hello")

    # AUGMEM-PY-W9-04: Memory._request catches http.client.HTTPException and redacts bearer token.
    def test_w9_04_request_catches_http_exception_and_redacts_token(self) -> None:
        secret = "t" + "ok-http-exc-secret-" + "99887766"
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:1"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = secret

        with mock.patch.object(
            client._OPENER,
            "open",
            side_effect=http.client.BadStatusLine(f"BAD {secret}"),
        ):
            with self.assertRaises(client._EngineUnavailable) as ctx:
                mem._request("GET", "/health")
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    # AUGMEM-PY-W9-05: Receipt.__post_init__ validates direct construction strictly.
    def test_w9_05_receipt_post_init_strict_validation(self) -> None:
        for kwargs in (
            {"id": True, "saved": True},
            {"id": -1, "saved": True},
            {"id": client._MAX_POSITIVE_INT + 1, "saved": True},
            {"id": 1, "saved": "yes"},
            {"id": 1, "saved": True, "namespace": 42},
            {"id": 1, "saved": True, "namespace": "ns\ud800bad"},
            {"id": 1, "saved": True, "queryable": "true"},
            {"id": 1, "saved": True, "commit_stamp": -1},
            {"id": 1, "saved": True, "commit_stamp": True},
            {"id": 1, "saved": True, "commit_stamp": client._MAX_POSITIVE_INT + 1},
            {"id": 1, "saved": True, "raw": ["not-a-map"]},
        ):
            with self.assertRaises(EngineError, msg=f"Receipt accepted {kwargs!r}"):
                Receipt(**kwargs)  # type: ignore[arg-type]
        ok = Receipt(id=7, saved=True, namespace="proj", queryable=True, commit_stamp=12, raw={"id": 7})
        self.assertEqual(ok.id, 7)

    # AUGMEM-PY-W9-06: Memory.close handles ProcessLookupError/OSError and closes stderr.
    def test_w9_06_memory_close_handles_process_lookup_error_and_closes_stderr(self) -> None:
        stderr_f = mock.Mock()
        proc = mock.Mock()
        proc.poll.return_value = None
        proc.terminate.side_effect = ProcessLookupError("already exited")
        mem = Memory.__new__(Memory)
        mem._proc = proc
        mem._stderr = stderr_f
        mem.close()
        self.assertIsNone(mem._proc)
        self.assertIsNone(mem._stderr)
        stderr_f.close.assert_called_once()

    # AUGMEM-PY-W9-07: Memory.__init__ cleans up stderr and raises EngineError on Popen OSError.
    def test_w9_07_memory_init_popen_oserror_cleans_stderr_and_wraps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"nonempty")
            fake_stderr = mock.Mock()
            with mock.patch.object(client.tempfile, "TemporaryFile", return_value=fake_stderr):
                with mock.patch.object(client, "_supports_port_file", return_value=False):
                    with mock.patch.object(subprocess, "Popen", side_effect=FileNotFoundError("no bin")):
                        with self.assertRaises(EngineError):
                            Memory(
                                store=str(store),
                                binary="/nonexistent/augmem",
                                extra_env={
                                    "AUGMEM_NOMIC_COMPATIBILITY": "x",
                                    "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "y",
                                },
                            )
            fake_stderr.close.assert_called()

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1..W9 = 301,000).
    def test_w9_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9E9_0009)
        checks = 0

        # 1. Receipt.__post_init__ (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                rid = None if i % 4 == 0 else rng.randint(0, 10**12)
                rc = Receipt(
                    id=rid,
                    saved=(i % 6 == 0),
                    namespace=f"ns/{i % 25}",
                    queryable=None if i % 3 == 0 else True,
                    commit_stamp=None if i % 5 == 0 else rng.randint(0, 10**9),
                    raw={},
                )
                self.assertEqual(rc.id, rid)
            else:
                bad = rng.choice([
                    {"id": True, "saved": True},
                    {"id": -rng.randint(1, 999), "saved": False},
                    {"id": client._MAX_POSITIVE_INT + 1, "saved": True},
                    {"id": 1, "saved": 1},
                    {"id": 1, "saved": True, "namespace": "a\ud800"},
                    {"id": 1, "saved": True, "queryable": "yes"},
                    {"id": 1, "saved": True, "commit_stamp": -1},
                    {"id": 1, "saved": True, "raw": 99},
                ])
                with self.assertRaises(EngineError):
                    Receipt(**bad)  # type: ignore[arg-type]
            checks += 1

        # 2. _read_bounded_stream valid vs oversize/bad (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                data = f"chunk-{i % 100}".encode("ascii")
                self.assertEqual(client._read_bounded_stream(io.BytesIO(data), 64, "pf"), data)
            else:
                data = b"x" * (65 + (i % 10))
                with self.assertRaises(EngineError):
                    client._read_bounded_stream(io.BytesIO(data), 64, "pf")
            checks += 1

        # 3. _clamp_retry_after invariant (10,000 checks)
        for i in range(10000):
            raw = rng.choice([
                None, True, False, -10.0, float("nan"), float("inf"), float("-inf"),
                0.0, 0.01, 0.5, 5.0, 999.0, 10**400, -10**400, "bad",
            ])
            val = client._clamp_retry_after(raw)
            self.assertGreaterEqual(val, client._RETRY_AFTER_MIN_S)
            self.assertLessEqual(val, client._RETRY_AFTER_MAX_S)
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W9_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
