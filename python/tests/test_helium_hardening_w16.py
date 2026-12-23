"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 16).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 15
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import http.client
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Memory
from augmem import client


class HeliumHardeningW16Tests(unittest.TestCase):
    # AUGMEM-PY-W16-01: _validate_engine_url wraps ValueError on malformed IPv6 bracket URLs.
    def test_w16_01_validate_engine_url_malformed_ipv6(self) -> None:
        for bad in (
            "http://[::1",
            "http://127.0.0.1]",
            "http://[::1]:7500]",
        ):
            with self.assertRaises(EngineError, msg=f"leaked raw error for {bad!r}"):
                client._validate_engine_url(bad)

    # AUGMEM-PY-W16-02: _validate_engine_url rejects encoded backslash, ctrl/surrogate, and dot segments in path.
    def test_w16_02_validate_engine_url_encoded_path_traversal(self) -> None:
        for bad in (
            "http://127.0.0.1:7500/%2e%2e/secret",
            "http://127.0.0.1:7500/%2E/x",
            "http://127.0.0.1:7500/a%5cb",
            "http://127.0.0.1:7500/a%00b",
        ):
            with self.assertRaises(EngineError, msg=f"accepted bad URL path: {bad!r}"):
                client._validate_engine_url(bad)
        self.assertEqual(client._validate_engine_url("http://127.0.0.1:7500/api/v1/"), "http://127.0.0.1:7500/api/v1")

    # AUGMEM-PY-W16-03: _write_private_atomic and create_auth_token_file wrap close OSError and clean temp file.
    def test_w16_03_atomic_write_close_oserror_wraps_and_cleans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "profile.json"
            orig_close = client.os.close
            with mock.patch("os.close", side_effect=OSError(errno.EIO, "close io")):
                with self.assertRaises(EngineError):
                    client._write_private_atomic(dest, b"{}", "profile.json")
            self.assertEqual(list(root.iterdir()), [])

            dest2 = root / "tok.token"
            with mock.patch("os.close", side_effect=OSError(errno.EIO, "close io")):
                with self.assertRaises(EngineError):
                    augmem.create_auth_token_file(dest2, token="abc" + "-secret", overwrite=True)
            self.assertEqual([p.name for p in root.iterdir() if p.name.startswith(".tok.token")], [])
            _ = orig_close

    # AUGMEM-PY-W16-04: _validate_content_length_headers rejects simultaneous Transfer-Encoding + Content-Length.
    def test_w16_04_reject_transfer_encoding_plus_content_length(self) -> None:
        hdrs = http.client.HTTPMessage()
        hdrs.add_header("Content-Length", "10")
        hdrs.add_header("Transfer-Encoding", "chunked")
        with self.assertRaisesRegex(EngineError, "Transfer-Encoding|Content-Length"):
            client._validate_content_length_headers(hdrs, 65536)

        hdrs_ok = http.client.HTTPMessage()
        hdrs_ok.add_header("Transfer-Encoding", "chunked")
        self.assertIsNone(client._validate_content_length_headers(hdrs_ok, 65536))

    # AUGMEM-PY-W16-05: Memory.__init__ fails closed on explicit empty models_dir=''.
    def test_w16_05_memory_init_explicit_empty_models_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"nonempty")
            with mock.patch.object(client, "default_engine_env", side_effect=client.default_engine_env) as env_m:
                with self.assertRaises(EngineError):
                    Memory(
                        store=str(store),
                        models_dir="",
                        binary="/nonexistent/augmem",
                        extra_env={
                            "AUGMEM_MODELS": "/tmp/should-not-fallback",
                            "AUGMEM_NOMIC_COMPATIBILITY": "x",
                            "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "y",
                        },
                    )
            env_m.assert_called_once_with("")

    # AUGMEM-PY-W16-06: _store_lock wraps os.fstat OSError in EngineError and closes fd.
    def test_w16_06_store_lock_fstat_oserror_wraps_and_closes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td)
            with mock.patch("os.fstat", side_effect=OSError(errno.EIO, "fstat io")):
                with mock.patch("os.close") as close_m:
                    with self.assertRaises(EngineError):
                        with client._store_lock(meta, time.monotonic() + 2.0):
                            pass
            close_m.assert_called()

    # AUGMEM-PY-W16-07: _write_all_fd rejects non-bytes data with EngineError instead of raw TypeError.
    def test_w16_07_write_all_fd_rejects_non_bytes(self) -> None:
        for bad in ("text", 123, None, [1, 2]):
            with self.assertRaises(EngineError, msg=f"accepted data={bad!r}"):
                client._write_all_fd(99, bad)  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +60,000 checks (cumulative W1..W16 = 651,000).
    def test_w16_propfuzz_60000_checks(self) -> None:
        rng = random.Random(0xA9F0_0016)
        checks = 0

        # 1. _validate_engine_url malformed IPv6 & encoded paths (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                port = rng.randint(1, 65535)
                url = f"http://[::1]:{port}/ok"
                self.assertEqual(client._validate_engine_url(url), url)
            else:
                bad = rng.choice([
                    "http://[::1",
                    "http://127.0.0.1]",
                    f"http://127.0.0.1:7500/%2e%2e/{i}",
                    f"http://127.0.0.1:7500/a%5c{i}",
                    f"http://127.0.0.1:7500/a%00{i}",
                    f"http://127.0.0.1:7500/./{i}",
                ])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(bad)
            checks += 1

        # 2. _validate_content_length_headers CL+TE smuggling (20,000 checks)
        for i in range(20000):
            hdrs = http.client.HTTPMessage()
            if i % 2 == 0:
                val = rng.randint(0, 4096)
                hdrs.add_header("Content-Length", str(val))
                self.assertEqual(client._validate_content_length_headers(hdrs, 8192), val)
            else:
                hdrs.add_header("Content-Length", str(rng.randint(1, 100)))
                hdrs.add_header("Transfer-Encoding", rng.choice(["chunked", "gzip, chunked"]))
                with self.assertRaises(EngineError):
                    client._validate_content_length_headers(hdrs, 8192)
            checks += 1

        # 3. _validate_search_k bounds (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                k = rng.randint(1, client._MAX_SEARCH_K)
                self.assertEqual(client._validate_search_k(k), k)
            else:
                bad_k = rng.choice([0, -1, client._MAX_SEARCH_K + 1, True, False, 1.5, "5", None])
                with self.assertRaises(EngineError):
                    client._validate_search_k(bad_k)
            checks += 1

        self.assertGreaterEqual(checks, 60000)
        print(f"AUGMEM_PY_HARDENING_W16_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
