"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 14).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 13
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import math
import random
import unittest
from unittest import mock

from augmem import EngineError, Memory
from augmem import client


class HeliumHardeningW14Tests(unittest.TestCase):
    # AUGMEM-PY-W14-01: _assert_loopback_host handles malformed getaddrinfo tuples cleanly.
    def test_w14_01_assert_loopback_host_malformed_getaddrinfo(self) -> None:
        for bad_infos in (
            [("bad",)],
            [(2, 1, 6, "", (12345, 80))],
            [None],
        ):
            with mock.patch.object(client.socket, "getaddrinfo", return_value=bad_infos):
                with self.assertRaises(EngineError, msg=f"accepted getaddrinfo={bad_infos!r}"):
                    client._assert_loopback_host("localhost", 8080)

    # AUGMEM-PY-W14-02: _validate_json_finite rejects non-finite float dict keys (NaN/Inf).
    def test_w14_02_json_finite_rejects_nonfinite_dict_keys(self) -> None:
        for bad_obj in (
            {float("nan"): 1},
            {float("inf"): "x"},
            {float("-inf"): [1, 2]},
            {"nested": {float("nan"): 0}},
        ):
            with self.assertRaises(EngineError, msg=f"accepted non-finite key: {bad_obj!r}"):
                client._validate_json_finite(bad_obj, "request body")

    # AUGMEM-PY-W14-03: _validate_token_str caps raw byte length before rstrip('\r\n').
    def test_w14_03_validate_token_caps_raw_trailing_newlines(self) -> None:
        huge = "tok-ok" + ("\n" * (client._MAX_AUTH_TOKEN_BYTES * 3))
        with self.assertRaises(EngineError):
            client._validate_token_str(huge, "augmem auth_token")
        self.assertEqual(client._validate_token_str("tok-ok\r\n", "augmem auth_token"), "tok-ok")

    # AUGMEM-PY-W14-04: _write_all_fd retries EINTR and rejects impossible written count > remaining.
    def test_w14_04_write_all_fd_eintr_retry_and_overwrite_guard(self) -> None:
        calls = {"n": 0}

        def flaky_write(_fd: int, buf):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError(errno.EINTR, "interrupted")
            return min(3, len(buf))

        with mock.patch("os.write", side_effect=flaky_write):
            client._write_all_fd(99, b"abcdef")
        self.assertEqual(calls["n"], 3)

        with mock.patch("os.write", return_value=100):
            with self.assertRaises(OSError):
                client._write_all_fd(99, b"abc")

    # AUGMEM-PY-W14-05: Memory.search distinguishes None from corrupt false/0/"" payloads.
    def test_w14_05_search_rejects_falsy_non_none_payloads(self) -> None:
        mem = Memory.__new__(Memory)
        mem._auth_token = None
        for bad in (False, 0, ""):
            with mock.patch.object(mem, "_request", return_value=bad):
                with self.assertRaises(EngineError, msg=f"masked search payload {bad!r} as []"):
                    mem.search("q", k=1)
        with mock.patch.object(mem, "_request", return_value=None):
            self.assertEqual(mem.search("q", k=1), [])

    # AUGMEM-PY-W14-06: _read_stderr_tail guards max_bytes <= 0 and catches TypeError/UnicodeDecodeError.
    def test_w14_06_read_stderr_tail_guards_max_bytes_and_type_errors(self) -> None:
        class Good:
            def seek(self, *_a):
                return 0

            def tell(self):
                return 5

            def read(self, _n):
                return b"hello"

        self.assertEqual(client._read_stderr_tail(Good(), max_bytes=0), "")
        self.assertEqual(client._read_stderr_tail(Good(), max_bytes=-5), "")

        class TypeErr:
            def seek(self, *_a):
                raise TypeError("bad seek")

        self.assertEqual(client._read_stderr_tail(TypeErr()), "")

    # AUGMEM-PY-W14-07: _validate_engine_url rejects empty trailing-colon port.
    def test_w14_07_validate_engine_url_rejects_empty_port(self) -> None:
        for bad in (
            "http://127.0.0.1:",
            "http://[::1]:",
            "http://localhost:/",
        ):
            with self.assertRaises(EngineError, msg=f"accepted empty-port URL: {bad!r}"):
                client._validate_engine_url(bad)
        self.assertEqual(client._validate_engine_url("http://127.0.0.1:7500/"), "http://127.0.0.1:7500")

    # Deterministic prop-fuzz suite: +55,000 checks (cumulative W1..W14 = 536,000).
    def test_w14_propfuzz_55000_checks(self) -> None:
        rng = random.Random(0xA9EE_0014)
        checks = 0

        # 1. _validate_json_finite dict keys & values (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                client._validate_json_finite({f"k{i % 20}": [i, rng.random()]}, "pf")
            else:
                bad_k = rng.choice([float("nan"), float("inf"), float("-inf"), "x\ud800"])
                with self.assertRaises(EngineError):
                    client._validate_json_finite({bad_k: i}, "pf")
            checks += 1

        # 2. _validate_engine_url valid loopback vs empty/bad port (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                port = rng.randint(1, 65535)
                url = f"http://127.0.0.1:{port}"
                self.assertEqual(client._validate_engine_url(url), url)
            else:
                bad_url = rng.choice([
                    "http://127.0.0.1:",
                    "http://[::1]:",
                    "http://127.0.0.1:0",
                    "http://127.0.0.1:65536",
                    "http://example.com:7500",
                    "ftp://127.0.0.1:7500",
                    "http://127.0.0.1:7500?x=1",
                ])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(bad_url)
            checks += 1

        # 3. _clamp_retry_after / math.isfinite check (15,000 checks)
        for i in range(15000):
            raw = rng.choice([
                None, True, False, 0, -5, 0.001, 0.25, 1.5, 10.0, 999.0,
                float("nan"), float("inf"), float("-inf"), 10**500, "x",
            ])
            val = client._clamp_retry_after(raw)
            self.assertTrue(math.isfinite(val))
            self.assertGreaterEqual(val, client._RETRY_AFTER_MIN_S)
            self.assertLessEqual(val, client._RETRY_AFTER_MAX_S)
            checks += 1

        self.assertGreaterEqual(checks, 55000)
        print(f"AUGMEM_PY_HARDENING_W14_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
