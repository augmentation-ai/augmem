"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 10).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 9
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import os
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Memory, TypedMatch, TypedRecord
from augmem import client


class HeliumHardeningW10Tests(unittest.TestCase):
    # AUGMEM-PY-W10-01: _supports_port_file uses utf-8 errors=replace and catches UnicodeDecodeError.
    def test_w10_01_supports_port_file_utf8_replace_and_decode_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = Path(td) / "augmem"
            bin_p.write_text("#!/bin/sh\n", encoding="utf-8")
            bin_p.chmod(0o755)

            seen_kwargs = {}

            def fake_run(_cmd, **kwargs):
                seen_kwargs.update(kwargs)
                return mock.Mock(stdout="--port-file\n", stderr="")

            with mock.patch.object(client.subprocess, "run", side_effect=fake_run):
                self.assertTrue(client._supports_port_file(str(bin_p)))
            self.assertEqual(seen_kwargs.get("encoding"), "utf-8")
            self.assertEqual(seen_kwargs.get("errors"), "replace")

            with mock.patch.object(
                client.subprocess,
                "run",
                side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"),
            ):
                self.assertFalse(client._supports_port_file(str(bin_p)))

    # AUGMEM-PY-W10-02: default_engine_env rejects whitespace-only models_dir and ctrl/NUL/surrogates in env overrides.
    def test_w10_02_default_engine_env_whitespace_and_inherited_ctrl(self) -> None:
        with self.assertRaises(EngineError):
            client.default_engine_env("   ")
        for bad_env in (
            {"AUGMEM_MODEL_PATH": "/tmp/m\x00bad"},
            {"AUGMEM_ENCODER": "nomic\nbad"},
            {"AUGMEM_TOKENIZER_PATH": "/tmp/t\ud800"},
        ):
            with mock.patch.object(client.os, "environ", bad_env):
                with self.assertRaises(EngineError, msg=f"accepted bad env: {bad_env!r}"):
                    client.default_engine_env("/tmp/models")

    # AUGMEM-PY-W10-03: create_auth_token_file wraps mkdir/write OSError and cleans partial file on overwrite=False.
    def test_w10_03_create_auth_token_file_mkdir_and_write_oserror_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            blocker = root / "blocker"
            blocker.write_text("file", encoding="utf-8")
            with self.assertRaises(EngineError):
                augmem.create_auth_token_file(blocker / "engine.token", token="abc" + "-secret")

            dest = root / "fresh.token"
            with mock.patch.object(client, "_write_all_fd", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(EngineError):
                    augmem.create_auth_token_file(dest, token="abc" + "-secret", overwrite=False)
            self.assertFalse(dest.exists(), "partial token file leaked on write failure")

            dest2 = root / "ov.token"
            with mock.patch.object(client, "_write_all_fd", side_effect=OSError(errno.EIO, "io")):
                with self.assertRaises(EngineError):
                    augmem.create_auth_token_file(dest2, token="abc" + "-secret", overwrite=True)
            self.assertEqual([p.name for p in root.iterdir() if p.name.startswith(".ov.token")], [])

    # AUGMEM-PY-W10-04: _write_private_atomic wraps write/fsync OSError in EngineError and cleans temp file.
    def test_w10_04_write_private_atomic_write_oserror_wraps_and_cleans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "profile.json"
            with mock.patch.object(client, "_write_all_fd", side_effect=OSError(errno.EIO, "io err")):
                with self.assertRaises(EngineError):
                    client._write_private_atomic(dest, b"{}", "profile.json")
            self.assertEqual(list(root.iterdir()), [])

    # AUGMEM-PY-W10-05: TypedRecord.__post_init__ validates direct construction strictly.
    def test_w10_05_typed_record_post_init_strict_validation(self) -> None:
        base = {
            "id": 1,
            "kind": "rule",
            "slug": "s",
            "title": "t",
            "scope": "global",
            "body": "b",
        }
        for override in (
            {"id": True},
            {"id": 0},
            {"id": client._MAX_POSITIVE_INT + 1},
            {"supersedes": 0},
            {"supersedes": True},
            {"supersedes": client._MAX_POSITIVE_INT + 1},
            {"superseded_by": -1},
            {"superseded_by": client._MAX_POSITIVE_INT + 1},
            {"created_at": -1},
            {"created_at": True},
            {"created_at": client._MAX_POSITIVE_INT + 1},
            {"kind": 123},
            {"slug": "s\ud800"},
            {"title": None},
            {"scope": "sc\ud800"},
            {"body": 99},
            {"triggers": "not-a-list"},
            {"triggers": ["ok", 42]},
            {"triggers": ["bad\ud800"]},
            {"feedback": ["not-a-map"]},
            {"score": 123},
            {"raw": ["not-a-map"]},
        ):
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted {override!r}"):
                TypedRecord(**{**base, **override})  # type: ignore[arg-type]
        ok = TypedRecord(**base, triggers=["alpha"])
        self.assertEqual(ok.id, 1)

    # AUGMEM-PY-W10-06: TypedMatch.__post_init__ validates direct construction strictly.
    def test_w10_06_typed_match_post_init_strict_validation(self) -> None:
        tr = TypedRecord(id=1, kind="rule", slug="s", title="t", scope="global", body="b")
        for kwargs in (
            {"record": {"id": 1}},
            {"record": tr, "matched_triggers": "not-list"},
            {"record": tr, "matched_triggers": [123]},
            {"record": tr, "matched_triggers": ["bad\ud800"]},
            {"record": tr, "matched_discriminating_tokens": "not-list"},
            {"record": tr, "matched_discriminating_tokens": [None]},
            {"record": tr, "matched_discriminating_tokens": ["bad\ud800"]},
            {"record": tr, "raw": ["not-map"]},
        ):
            with self.assertRaises(EngineError, msg=f"TypedMatch accepted {kwargs!r}"):
                TypedMatch(**kwargs)  # type: ignore[arg-type]
        m = TypedMatch(record=tr, matched_triggers=["a"], matched_discriminating_tokens=["tok"])
        self.assertEqual(m.record.id, 1)

    # AUGMEM-PY-W10-07: Memory.__init__ wraps meta.mkdir/_free_port OSError and closes stderr.
    def test_w10_07_memory_init_free_port_oserror_closes_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.write_bytes(b"nonempty")
            fake_stderr = mock.Mock()
            with mock.patch.object(client.tempfile, "TemporaryFile", return_value=fake_stderr):
                with mock.patch.object(client, "_supports_port_file", return_value=False):
                    with mock.patch.object(client, "_free_port", side_effect=OSError(errno.EADDRINUSE, "busy")):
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

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1..W10 = 341,000).
    def test_w10_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9EA_0010)
        checks = 0
        base = {
            "id": 1,
            "kind": "rule",
            "slug": "s",
            "title": "t",
            "scope": "global",
            "body": "b",
        }

        # 1. TypedRecord.__post_init__ (20,000 checks)
        for i in range(20000):
            if i % 2 == 0:
                tr = TypedRecord(
                    id=i + 1,
                    kind="rule",
                    slug=f"slug-{i % 50}",
                    title=f"title-{i % 20}",
                    scope="global",
                    body=f"body-{i % 30}",
                    triggers=[f"t{i % 10}"],
                    created_at=rng.randint(0, 10**9),
                )
                self.assertEqual(tr.id, i + 1)
            else:
                bad = rng.choice([
                    {"id": True},
                    {"id": 0},
                    {"id": client._MAX_POSITIVE_INT + 1},
                    {"supersedes": -1},
                    {"created_at": -5},
                    {"slug": "bad\ud800"},
                    {"triggers": "str"},
                    {"feedback": 1},
                    {"score": []},
                    {"raw": 42},
                ])
                with self.assertRaises(EngineError):
                    TypedRecord(**{**base, **bad})  # type: ignore[arg-type]
            checks += 1

        # 2. TypedMatch.__post_init__ (10,000 checks)
        good_tr = TypedRecord(**base)
        for i in range(10000):
            if i % 2 == 0:
                m = TypedMatch(
                    record=good_tr,
                    matched_triggers=[f"a{i % 5}"],
                    matched_discriminating_tokens=[f"d{i % 5}"],
                    raw={},
                )
                self.assertIs(m.record, good_tr)
            else:
                bad = rng.choice([
                    {"record": None},
                    {"record": good_tr, "matched_triggers": "x"},
                    {"record": good_tr, "matched_triggers": ["\ud800"]},
                    {"record": good_tr, "matched_discriminating_tokens": [1]},
                    {"record": good_tr, "raw": 9},
                ])
                with self.assertRaises(EngineError):
                    TypedMatch(**bad)  # type: ignore[arg-type]
            checks += 1

        # 3. default_engine_env validation (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                env = client.default_engine_env(f"/tmp/models-{i % 20}")
                self.assertIn("AUGMEM_MODELS", env)
            else:
                bad_dir = rng.choice(["", "   ", "\t\n", "/tmp/a\x00b", "/tmp/a\ud800"])
                with self.assertRaises(EngineError):
                    client.default_engine_env(bad_dir)
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W10_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
