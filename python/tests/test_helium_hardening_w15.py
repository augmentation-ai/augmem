"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 15).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 14
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import math
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from augmem import EngineError, Memory
from augmem import client


class HeliumHardeningW15Tests(unittest.TestCase):
    # AUGMEM-PY-W15-01: _read_bounded_regular retries EINTR and rejects negative max_bytes.
    def test_w15_01_read_bounded_regular_eintr_and_negative_max(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "data.bin"
            f.write_bytes(b"hello")
            with self.assertRaises(EngineError):
                client._read_bounded_regular(f, -1, "data")
            with self.assertRaises(EngineError):
                client._read_bounded_regular(f, True, "data")  # type: ignore[arg-type]

            calls = {"n": 0}
            orig_read = client.os.read

            def flaky_read(fd: int, n: int) -> bytes:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError(errno.EINTR, "interrupted")
                return orig_read(fd, n)

            with mock.patch("os.read", side_effect=flaky_read):
                self.assertEqual(client._read_bounded_regular(f, 64, "data"), b"hello")
            self.assertGreaterEqual(calls["n"], 2)

    # AUGMEM-PY-W15-02: _run_json_cli redacts env AUGMEM_AUTH_TOKEN inside ok=False failure payload.
    def test_w15_02_run_json_cli_redacts_env_token_in_failure_payload(self) -> None:
        secret = "t" + "ok-json-cli-secret-" + "77665544"
        with mock.patch.object(
            client,
            "_run",
            return_value=f'{{"ok": false, "error": "rejected {secret}"}}',
        ):
            with self.assertRaises(EngineError) as ctx:
                client._run_json_cli("augmem", ["record", "list"], {"AUGMEM_AUTH_TOKEN": secret})
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    # AUGMEM-PY-W15-03: _cli_env enforces strict bool strip_store.
    def test_w15_03_cli_env_strict_bool_strip_store(self) -> None:
        for bad in ("false", "0", 1, None):
            with self.assertRaises(EngineError, msg=f"accepted strip_store={bad!r}"):
                client._cli_env(strip_store=bad)  # type: ignore[arg-type]
        with mock.patch.object(client.os, "environ", {"AUGMEM_STORE": "/tmp/s"}):
            self.assertNotIn("AUGMEM_STORE", client._cli_env(strip_store=True))
            self.assertEqual(client._cli_env(strip_store=False)["AUGMEM_STORE"], "/tmp/s")

    # AUGMEM-PY-W15-04: _remaining rejects NaN/Inf/bool/non-numeric deadline instead of returning NaN.
    def test_w15_04_remaining_rejects_nonfinite_deadline(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), True, "100"):
            with self.assertRaises(EngineError, msg=f"accepted deadline={bad!r}"):
                client._remaining(bad)  # type: ignore[arg-type]
        self.assertGreater(client._remaining(time.monotonic() + 5.0), 0.0)

    # AUGMEM-PY-W15-05: Explicit empty/blank binary='' fails closed instead of falling back to _find_binary().
    def test_w15_05_explicit_empty_binary_fails_closed(self) -> None:
        with mock.patch.object(client, "_find_binary", return_value="/should/not/use") as find_m:
            with self.assertRaises(EngineError):
                client._run_json_cli("", ["record", "list"], {})
            with self.assertRaises(EngineError):
                client._run_json_cli("   ", ["record", "list"], {})
            with tempfile.TemporaryDirectory() as td:
                s = Path(td) / "store"
                s.mkdir()
                with self.assertRaises(EngineError):
                    client.export_markdown(s, binary="")
            find_m.assert_not_called()

    # AUGMEM-PY-W15-06: Explicit empty auth_token_file='' fails closed instead of falling back to env var.
    def test_w15_06_load_auth_token_explicit_empty_file_fails_closed(self) -> None:
        with mock.patch.object(client.os, "environ", {"AUGMEM_AUTH_TOKEN_FILE": "/tmp/should-not-read"}):
            with mock.patch.object(client, "_read_bounded_regular") as read_m:
                with self.assertRaises(EngineError):
                    client._load_auth_token(None, "")
                read_m.assert_not_called()

    # AUGMEM-PY-W15-07: _redact_secret safely handles non-str message/secret without TypeError.
    def test_w15_07_redact_secret_non_str_safe(self) -> None:
        self.assertEqual(client._redact_secret("hello", 12345), "hello")  # type: ignore[arg-type]
        self.assertEqual(client._redact_secret("hello", b"secret"), "hello")  # type: ignore[arg-type]
        self.assertEqual(client._redact_secret("tok-abcd-1234", "tok-abcd-1234"), "[REDACTED]")

    # Deterministic prop-fuzz suite: +55,000 checks (cumulative W1..W15 = 591,000).
    def test_w15_propfuzz_55000_checks(self) -> None:
        rng = random.Random(0xA9EF_0015)
        checks = 0

        # 1. _remaining finite deadline guard (20,000 checks)
        now = time.monotonic()
        for i in range(20000):
            if i % 2 == 0:
                val = client._remaining(now + rng.uniform(5.0, 100.0))
                self.assertTrue(math.isfinite(val))
                self.assertGreater(val, 0.0)
            else:
                bad = rng.choice([float("nan"), float("inf"), float("-inf"), True, False, now - 10.0, "x"])
                with self.assertRaises(EngineError):
                    client._remaining(bad)  # type: ignore[arg-type]
            checks += 1

        # 2. _redact_secret safety & non-leak (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                sec = f"k{i}z{rng.randint(1000, 9999)}"
                out = client._redact_secret(f"a {sec} b {sec} c", sec)
                self.assertNotIn(sec, out)
                self.assertIn("[REDACTED]", out)
            else:
                bad_sec = rng.choice([None, "", "a", "ab", "abc", 123, b"bytes"])
                self.assertEqual(client._redact_secret("msg", bad_sec), "msg")  # type: ignore[arg-type]
            checks += 1

        # 3. _validate_bool strictness (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                b = (i % 4 == 0)
                self.assertIs(client._validate_bool("flag", b), b)
            else:
                bad = rng.choice([0, 1, "true", "false", "", None, [], {}])
                with self.assertRaises(EngineError):
                    client._validate_bool("flag", bad)
            checks += 1

        self.assertGreaterEqual(checks, 55000)
        print(f"AUGMEM_PY_HARDENING_W15_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
