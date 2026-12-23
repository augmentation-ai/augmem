"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 13).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 12
without modifying happy-path behavior.
"""
from __future__ import annotations

import asyncio
import errno
import os
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import AsyncMemory, EngineError, Memory
from augmem import client


class HeliumHardeningW13Tests(unittest.TestCase):
    # AUGMEM-PY-W13-01: _run redacts AUGMEM_AUTH_TOKEN in stderr errors & guards None/surrogate stdout/stderr.
    def test_w13_01_run_redacts_env_token_and_guards_none_or_surrogate(self) -> None:
        secret = "t" + "ok-cli-stderr-secret-" + "55443322"
        fail_out = mock.Mock(returncode=1, stdout="", stderr=f"boom {secret}")
        with mock.patch.object(client.subprocess, "run", return_value=fail_out):
            with self.assertRaises(EngineError) as ctx:
                client._run("augmem", ["health"], {"AUGMEM_AUTH_TOKEN": secret})
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

        none_fail = mock.Mock(returncode=2, stdout=None, stderr=None)
        with mock.patch.object(client.subprocess, "run", return_value=none_fail):
            with self.assertRaises(EngineError):
                client._run("augmem", ["health"], {})

        surr_ok = mock.Mock(returncode=0, stdout="bad\ud800out", stderr="")
        with mock.patch.object(client.subprocess, "run", return_value=surr_ok):
            with self.assertRaises(EngineError):
                client._run("augmem", ["health"], {})

    # AUGMEM-PY-W13-02: _run_json_cli rejects lone surrogate stdout with EngineError (not UnicodeEncodeError).
    def test_w13_02_run_json_cli_rejects_surrogate_stdout(self) -> None:
        with mock.patch.object(client, "_run", return_value='{"k":"v\ud800"}'):
            with self.assertRaises(EngineError):
                client._run_json_cli("augmem", ["record", "list"], {})

    # AUGMEM-PY-W13-03: _safe_unlink prevents cleanup OSError from masking EngineError.
    def test_w13_03_safe_unlink_does_not_mask_original_engine_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "profile.json"
            with mock.patch.object(client, "_write_all_fd", side_effect=OSError(errno.EIO, "write io")):
                with mock.patch.object(Path, "unlink", side_effect=OSError(errno.EACCES, "unlink denied")):
                    with self.assertRaisesRegex(EngineError, "write io"):
                        client._write_private_atomic(dest, b"{}", "profile.json")

            dest2 = root / "tok.token"
            with mock.patch.object(client, "_write_all_fd", side_effect=OSError(errno.ENOSPC, "disk full")):
                with mock.patch.object(Path, "unlink", side_effect=OSError(errno.EACCES, "unlink denied")):
                    with self.assertRaisesRegex(EngineError, "disk full"):
                        augmem.create_auth_token_file(dest2, token="abc" + "-secret", overwrite=False)

    # AUGMEM-PY-W13-04: _ensure_profile rejects lone surrogates in --version output with EngineError.
    def test_w13_04_ensure_profile_rejects_surrogate_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td) / "meta"
            meta.mkdir()
            with mock.patch.object(client, "_call_run", return_value="1.0\ud800bad"):
                with self.assertRaises(EngineError):
                    client._ensure_profile("augmem", {}, meta)

    # AUGMEM-PY-W13-05: Memory._request rejects mutated _auth_token containing CRLF/control/surrogate.
    def test_w13_05_request_rejects_mutated_crlf_auth_token(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:1"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = "t" + "ok\r\n" + "X-Injected: 1"
        with mock.patch.object(client._OPENER, "open") as open_m:
            with self.assertRaises(EngineError) as ctx:
                mem._request("GET", "/health")
        open_m.assert_not_called()
        self.assertNotIn("X-Injected", str(ctx.exception))

    # AUGMEM-PY-W13-06: _store_lock wraps os.fdopen OSError and closes leaked fd.
    def test_w13_06_store_lock_fdopen_oserror_closes_fd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td)
            with mock.patch("os.fdopen", side_effect=OSError(errno.EMFILE, "fdopen fail")):
                with mock.patch("os.close") as close_m:
                    with self.assertRaises(EngineError):
                        with client._store_lock(meta, time.monotonic() + 2.0):
                            pass
            close_m.assert_called()

    # AUGMEM-PY-W13-07: AsyncMemory safely recreates its lock across separate contended event loops.
    def test_w13_07_async_memory_reusable_across_event_loops(self) -> None:
        fake_mem = mock.Mock(url="http://127.0.0.1:1")
        with mock.patch.object(client, "Memory", return_value=fake_mem):
            am = AsyncMemory(url="http://127.0.0.1:1")

            async def contend_cycle() -> str:
                gate = asyncio.Event()
                orig = asyncio.to_thread

                async def slow(fn, *a, **k):
                    await gate.wait()
                    return await orig(fn, *a, **k)

                with mock.patch.object(asyncio, "to_thread", side_effect=slow):
                    t1 = asyncio.create_task(am.open())
                    await asyncio.sleep(0)
                    t2 = asyncio.create_task(am.open())
                    await asyncio.sleep(0)
                    gate.set()
                    await asyncio.gather(t1, t2)
                url = am.url
                await am.close()
                return url

            self.assertEqual(asyncio.run(contend_cycle()), "http://127.0.0.1:1")
            self.assertEqual(asyncio.run(contend_cycle()), "http://127.0.0.1:1")

    # Deterministic prop-fuzz suite: +50,000 checks (cumulative W1..W13 = 481,000).
    def test_w13_propfuzz_50000_checks(self) -> None:
        rng = random.Random(0xA9ED_0013)
        checks = 0

        # 1. _run env-token redaction & None/surrogate guard (20,000 checks)
        for i in range(20000):
            sec = f"s{i}t{rng.randint(1000, 9999)}"
            if i % 2 == 0:
                fake_out = mock.Mock(returncode=1, stdout="", stderr=f"err {sec} tail")
                with mock.patch.object(client.subprocess, "run", return_value=fake_out):
                    with self.assertRaises(EngineError) as ctx:
                        client._run("augmem", ["health"], {"AUGMEM_AUTH_TOKEN": sec})
                self.assertNotIn(sec, str(ctx.exception))
            else:
                bad_out = mock.Mock(returncode=0, stdout=rng.choice([None, f"x\ud800{i}"]), stderr="")
                with mock.patch.object(client.subprocess, "run", return_value=bad_out):
                    with self.assertRaises(EngineError):
                        client._run("augmem", ["health"], {})
            checks += 1

        # 2. _reject_surrogates_in_str (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                s = f"clean-{i}"
                self.assertEqual(client._reject_surrogates_in_str(s, "pf"), s)
            else:
                cp = rng.randint(0xD800, 0xDFFF)
                with self.assertRaises(EngineError):
                    client._reject_surrogates_in_str(f"a{chr(cp)}b", "pf")
            checks += 1

        # 3. _validate_token_str (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                tok = f"tok_{i}_{rng.randint(100, 999)}"
                self.assertEqual(client._validate_token_str(tok + "\n", "pf"), tok)
            else:
                bad = rng.choice([
                    "",
                    "   ",
                    f" lead{i}",
                    f"trail{i} ",
                    f"a\r\nX:{i}",
                    f"a\x00{i}",
                    f"a\ud800{i}",
                ])
                with self.assertRaises(EngineError):
                    client._validate_token_str(bad, "pf")
            checks += 1

        self.assertGreaterEqual(checks, 50000)
        print(f"AUGMEM_PY_HARDENING_W13_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
