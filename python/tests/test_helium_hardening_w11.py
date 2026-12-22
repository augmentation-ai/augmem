"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 11).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 10
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import http.client
import io
import os
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from augmem import EngineError, Memory
from augmem import client


class HeliumHardeningW11Tests(unittest.TestCase):
    # AUGMEM-PY-W11-01: _bootstrap_store wraps store.parent.mkdir and TemporaryDirectory OSError.
    def test_w11_01_bootstrap_store_mkdir_and_tempdir_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            blocker = root / "blocker"
            blocker.write_text("x", encoding="utf-8")
            meta = root / "meta"
            meta.mkdir()
            with self.assertRaises(EngineError):
                client._bootstrap_store("augmem", {}, blocker / "store", meta)

            store = root / "store"
            with mock.patch.object(
                client.tempfile,
                "TemporaryDirectory",
                side_effect=OSError(errno.ENOSPC, "no space"),
            ):
                with self.assertRaises(EngineError):
                    client._bootstrap_store("augmem", {}, store, meta)

    # AUGMEM-PY-W11-02: _ensure_profile guards pin_file decode TOCTOU and validates returned pin.
    def test_w11_02_ensure_profile_pin_decode_toctou_and_invalid_pin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td) / "meta"
            meta.mkdir()
            (meta / "nomic-profile.version").write_text("1.0\n", encoding="utf-8")
            (meta / "nomic-profile.json").write_text('{"ok": true}\n', encoding="utf-8")
            (meta / "nomic-profile.blake3").write_text(("a" * 64) + "\n", encoding="utf-8")

            orig_read = client._read_bounded_regular
            calls = {"pin": 0}

            def racing_read(path, max_bytes, label, **kwargs):
                if label == "nomic-profile.blake3":
                    calls["pin"] += 1
                    if calls["pin"] >= 2:
                        return b"\xff\xfe\xfd"
                return orig_read(path, max_bytes, label, **kwargs)

            with mock.patch.object(client, "_call_run", return_value="1.0\n"):
                with mock.patch.object(client, "_read_bounded_regular", side_effect=racing_read):
                    with self.assertRaises(EngineError):
                        client._ensure_profile("augmem", {}, meta)

    # AUGMEM-PY-W11-03: Memory.__init__ checks store_path via single lstat (no exists/stat TOCTOU or raw OSError).
    def test_w11_03_memory_init_store_lstat_oserror_wrapped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"nonempty")
            orig_stat = Path.stat
            seen = {"count": 0}

            def fail_after_validate(self_p, *, follow_symlinks=True):
                if self_p == store:
                    seen["count"] += 1
                    if seen["count"] >= 2:
                        raise OSError(errno.EACCES, "denied")
                return orig_stat(self_p, follow_symlinks=follow_symlinks)

            with mock.patch.object(client, "_bootstrap_store") as boot_mock:
                with mock.patch.object(Path, "stat", fail_after_validate):
                    with self.assertRaises(EngineError):
                        Memory(
                            store=str(store),
                            binary="/nonexistent/augmem",
                            extra_env={
                                "AUGMEM_NOMIC_COMPATIBILITY": "x",
                                "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": "y",
                            },
                        )
            boot_mock.assert_not_called()

    # AUGMEM-PY-W11-04: _ensure_profile wraps TemporaryDirectory OSError into EngineError.
    def test_w11_04_ensure_profile_tempdir_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td) / "meta"
            meta.mkdir()
            with mock.patch.object(client, "_call_run", return_value="1.0\n"):
                with mock.patch.object(
                    client.tempfile,
                    "TemporaryDirectory",
                    side_effect=OSError(errno.EACCES, "denied"),
                ):
                    with self.assertRaises(EngineError):
                        client._ensure_profile("augmem", {}, meta)

    # AUGMEM-PY-W11-05: _request rejects multiple conflicting Content-Length headers (RFC 9112).
    def test_w11_05_request_rejects_conflicting_content_length_headers(self) -> None:
        hdrs = http.client.HTTPMessage()
        hdrs.add_header("Content-Length", "5")
        hdrs.add_header("Content-Length", "99")

        class FakeResp:
            headers = hdrs

            def __init__(self):
                self._buf = io.BytesIO(b'{"a":1}')

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def read(self, n=-1):
                return self._buf.read(n)

        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:1"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None

        with mock.patch.object(client._OPENER, "open", return_value=FakeResp()):
            with self.assertRaisesRegex(EngineError, "Content-Length"):
                mem._request("GET", "/health")

    # AUGMEM-PY-W11-06: default_engine_env and Memory.__init__ wrap Path.resolve OSError/RuntimeError.
    def test_w11_06_resolve_oserror_wrapped(self) -> None:
        with mock.patch.object(Path, "resolve", side_effect=RuntimeError("symlink loop")):
            with self.assertRaises(EngineError):
                client.default_engine_env("/tmp/models")
            with self.assertRaises(EngineError):
                Memory(store="/tmp/augmem-store-nonexistent", binary="/nonexistent/augmem")

    # AUGMEM-PY-W11-07: _fchmod_nofollow ignores OSError from os.fchmod/os.fstat (best-effort hardening).
    def test_w11_07_fchmod_nofollow_handles_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "item.bin"
            f.write_bytes(b"ok")
            with mock.patch("os.fchmod", side_effect=PermissionError(errno.EPERM, "not owner")):
                client._fchmod_nofollow(f, is_dir=False, mode=0o600)
            with mock.patch("os.fstat", side_effect=OSError(errno.EIO, "io")):
                client._fchmod_nofollow(f, is_dir=False, mode=0o600)

    # Deterministic prop-fuzz suite: +45,000 checks (cumulative W1..W11 = 386,000).
    def test_w11_propfuzz_45000_checks(self) -> None:
        rng = random.Random(0xA9EB_0011)
        checks = 0

        # 1. _validate_content_length_headers (15,000 checks)
        for i in range(15000):
            hdrs = http.client.HTTPMessage()
            if i % 2 == 0:
                val = str(rng.randint(0, 10000))
                hdrs.add_header("Content-Length", val)
                if i % 4 == 0:
                    hdrs.add_header("Content-Length", val)
                self.assertEqual(client._validate_content_length_headers(hdrs, 65536), int(val))
            else:
                mode = i % 6
                if mode == 1:
                    hdrs.add_header("Content-Length", "10")
                    hdrs.add_header("Content-Length", "11")
                elif mode == 3:
                    hdrs.add_header("Content-Length", "999999")
                else:
                    hdrs.add_header("Content-Length", rng.choice(["-1", "+5", "1, 2", "abc", ""]))
                with self.assertRaises(EngineError):
                    client._validate_content_length_headers(hdrs, 65536)
            checks += 1

        # 2. _parse_port_text (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                p = rng.randint(1, 65535)
                self.assertEqual(client._parse_port_text(f" {p}\n"), p)
            else:
                bad = rng.choice(["0", "65536", "999999", "-1", "+80", "80a", "", "8\u0660"])
                self.assertIsNone(client._parse_port_text(bad))
            checks += 1

        # 3. _validate_request_timeout (15,000 checks)
        for i in range(15000):
            if i % 2 == 0:
                t = rng.uniform(0.01, 3600.0)
                self.assertEqual(client._validate_request_timeout(t), t)
            else:
                bad = rng.choice([0, -1.0, float("nan"), float("inf"), float("-inf"), True, False, "1", 10**400])
                with self.assertRaises(EngineError):
                    client._validate_request_timeout(bad)
            checks += 1

        self.assertGreaterEqual(checks, 45000)
        print(f"AUGMEM_PY_HARDENING_W11_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
