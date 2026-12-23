"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 2).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 1
without modifying happy-path behavior.
"""
from __future__ import annotations

import io
import math
import os
import random
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Hit, Memory, Receipt, Record, TypedMatch, TypedRecord
from augmem import client


class HeliumHardeningW2Tests(unittest.TestCase):
    # AUGMEM-PY-W2-01: _ensure_profile symlink/FIFO/unbounded read & non-atomic unlink-before-replace.
    def test_w2_01_ensure_profile_rejects_symlink_and_preserves_atomic_replace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta = root / "meta"
            meta.mkdir()
            target = root / "secret.txt"
            target.write_text("KEEP-ME\n", encoding="utf-8")

            profile = meta / "nomic-profile.json"
            pin = meta / "nomic-profile.blake3"
            ver = meta / "nomic-profile.version"
            ver.symlink_to(target)
            pin.symlink_to(target)
            profile.write_text('{"ok": true}', encoding="utf-8")

            fake_pin = "b" * 64

            def fake_call(binary, args, env, deadline=None):
                if args == ["--version"]:
                    return "augmem 0.5.1\n"
                if args[:1] == ["nomic-profile"]:
                    out_p = Path(args[args.index("--out") + 1])
                    out_p.write_text('{"ok": true}', encoding="utf-8")
                    return fake_pin + "\n"
                raise AssertionError(f"unexpected args: {args}")

            with mock.patch.object(client, "_call_run", side_effect=fake_call):
                with self.assertRaises(EngineError):
                    client._ensure_profile("augmem", {}, meta)
            self.assertEqual(target.read_text(encoding="utf-8"), "KEEP-ME\n")

            # Clean replace preserves target files and writes 0600 regular files without unlinking first.
            ver.unlink()
            pin.unlink()
            ver.write_text("augmem 0.5.0\n", encoding="utf-8")
            pin.write_text("a" * 64 + "\n", encoding="utf-8")
            unlink_calls = []
            orig_unlink = Path.unlink

            def spy_unlink(self_p, *a, **kw):
                unlink_calls.append(self_p)
                return orig_unlink(self_p, *a, **kw)

            with mock.patch.object(client, "_call_run", side_effect=fake_call):
                with mock.patch.object(Path, "unlink", spy_unlink):
                    out_env = client._ensure_profile("augmem", {}, meta)
            self.assertEqual(out_env["AUGMEM_NOMIC_COMPATIBILITY_BLAKE3"], fake_pin)
            self.assertFalse(any(p in (ver, pin) for p in unlink_calls), f"premature unlink: {unlink_calls}")
            self.assertEqual(stat.S_IMODE(ver.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(pin.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(profile.lstat().st_mode), 0o600)

    # AUGMEM-PY-W2-02: _bootstrap_store symlink overwrite & _harden_store_perms fd-based fchmod.
    def test_w2_02_bootstrap_store_refuses_symlink_and_harden_uses_fchmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta = root / "meta"
            meta.mkdir()
            store = root / "store"
            victim = root / "victim.conf"
            victim.write_text("ORIGINAL", encoding="utf-8")
            (meta / "classes.conf").symlink_to(victim)

            with mock.patch.object(client, "_call_run", return_value=""):
                with self.assertRaises(EngineError):
                    client._bootstrap_store("augmem", {}, store, meta)
            self.assertEqual(victim.read_text(encoding="utf-8"), "ORIGINAL")

            # Verify _harden_store_perms uses os.fchmod on opened FDs and never follows symlinks.
            sdir = root / "sdir"
            sdir.mkdir(mode=0o755)
            reg = sdir / "data.bin"
            reg.write_bytes(b"abc")
            reg.chmod(0o644)
            sym = sdir / "evil_link"
            sym.symlink_to(victim)
            victim.chmod(0o644)

            with mock.patch("os.chmod", side_effect=AssertionError("os.chmod must not be called")):
                client._harden_store_perms(sdir)
            self.assertEqual(stat.S_IMODE(sdir.lstat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(reg.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(victim.lstat().st_mode), 0o644)

    # AUGMEM-PY-W2-03: Bounded stderr tail read prevents OOM from chatty crashing engine.
    def test_w2_03_stderr_tail_read_is_bounded(self) -> None:
        buf = io.BytesIO(b"X" * 200_000 + b"TAIL_MARKER")
        tail = client._read_stderr_tail(buf, max_bytes=2048)
        self.assertLessEqual(len(tail), 2048)
        self.assertTrue(tail.endswith("TAIL_MARKER"))
        self.assertEqual(client._read_stderr_tail(None), "")

    # AUGMEM-PY-W2-04: Receipt.saved strict bool, Record fallback_id bounds, Hit validation.
    def test_w2_04_receipt_record_and_hit_strict_types(self) -> None:
        for bad_saved in ("false", "true", 1, 0, [], {}):
            with self.assertRaises(EngineError, msg=f"saved accepted: {bad_saved!r}"):
                Receipt.from_payload({"id": 1, "saved": bad_saved})
        ok_r = Receipt.from_payload({"id": 1, "saved": True})
        self.assertTrue(ok_r.saved)

        for bad_fb in (1.5, "1", -1, True):
            with self.assertRaises(EngineError, msg=f"fallback_id accepted: {bad_fb!r}"):
                Record.from_payload({"content": "hi"}, fallback_id=bad_fb)  # type: ignore[arg-type]

        with self.assertRaises(EngineError):
            Record.from_payload({"id": 1, "content": "bad\ud800text"})

        for bad_hit in (
            dict(id=True, score=0.5, text="x"),
            dict(id=-1, score=0.5, text="x"),
            dict(id=1, score=float("nan"), text="x"),
            dict(id=1, score=float("inf"), text="x"),
            dict(id=1, score=True, text="x"),
        ):
            with self.assertRaises(EngineError, msg=f"Hit accepted: {bad_hit!r}"):
                Hit(**bad_hit)  # type: ignore[arg-type]

    # AUGMEM-PY-W2-05: TypedRecord / TypedMatch reject non-string coercion & negative ids/timestamps.
    def test_w2_05_typed_record_and_match_strict_fields(self) -> None:
        base = {
            "id": 1,
            "kind": "rule",
            "slug": "s1",
            "title": "t1",
            "scope": "global",
            "body": "b1",
            "triggers": ["alpha"],
            "created_at": 100,
        }
        self.assertEqual(TypedRecord.from_dict(base).slug, "s1")
        for patch in (
            {"id": 0},
            {"id": -5},
            {"supersedes": 0},
            {"superseded_by": -1},
            {"created_at": -1},
            {"slug": None},
            {"title": 123},
            {"body": ["x"]},
            {"kind": {"a": 1}},
            {"scope": None},
            {"body": "hi\ud800"},
            {"triggers": [123]},
            {"triggers": [{"a": 1}]},
        ):
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted {patch!r}"):
                TypedRecord.from_dict({**base, **patch})

        for mpatch in (
            {"matched_triggers": [1]},
            {"matched_discriminating_tokens": [None]},
        ):
            with self.assertRaises(EngineError, msg=f"TypedMatch accepted {mpatch!r}"):
                TypedMatch.from_dict({"record": base, **mpatch})

    # AUGMEM-PY-W2-06: store/search/context/ns/project reject NUL, control chars, surrogates.
    def test_w2_06_memory_methods_reject_ctrl_nul_and_surrogates(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:1"
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None

        for bad_ns in ("a\r\nb", "a\x00b", "a\ud800b", 123):
            with self.assertRaises(EngineError, msg=f"ns accepted {bad_ns!r}"):
                Memory._normalize_ns_prefix(bad_ns)  # type: ignore[arg-type]
        for bad_proj in ("p\r\nx", "p\x00x", "p\ud800x", 123):
            with self.assertRaises(EngineError, msg=f"proj accepted {bad_proj!r}"):
                Memory._normalize_project_param(bad_proj)  # type: ignore[arg-type]
        for bad_text in ("hi\x00there", "hi\ud800there", 42):
            with self.assertRaises(EngineError, msg=f"store text accepted {bad_text!r}"):
                mem.store(bad_text)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            mem.store("ok", actor="bot\r\nx")
        with self.assertRaises(EngineError):
            mem.search("q\x00evil", k=1)
        with self.assertRaises(EngineError):
            mem.context("q\ud800evil", k=1)

    # AUGMEM-PY-W2-07: _run argv NUL/surrogate guard, _assert_loopback_host zone/ctrl guard, bare dot store.
    def test_w2_07_run_argv_loopback_zone_and_dot_store(self) -> None:
        with self.assertRaises(EngineError):
            client._run("augmem\x00evil", [], {})
        with self.assertRaises(EngineError):
            client._run("augmem", ["ok", "bad\ud800arg"], {})
        for bad_host in ("127.0.0.1\r\n", "::1%lo", "localhost\x00", "localhost\ud800"):
            with self.assertRaises(EngineError, msg=f"host accepted {bad_host!r}"):
                client._assert_loopback_host(bad_host, 7500)
        for bad_store in (".", ".."):
            with self.assertRaises(EngineError, msg=f"store accepted {bad_store!r}"):
                client._validate_store_arg(bad_store)

    # Deterministic prop-fuzz suite: +20,000 checks (cumulative W1+W2 = 36,000).
    def test_w2_propfuzz_20000_checks(self) -> None:
        rng = random.Random(0xA9E2_0002)
        checks = 0
        ctrls = [chr(c) for c in range(0, 32)] + ["\x7f", "\ud800", "\udfff"]

        # 1. Receipt.from_payload (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                saved = rng.choice([True, False])
                nid = rng.randint(0, 10**9)
                rec = Receipt.from_payload({"id": nid, "saved": saved, "namespace": f"ns/{i % 7}"})
                self.assertEqual(rec.saved, saved)
                self.assertEqual(rec.id, nid)
            else:
                bad_s = rng.choice(["false", "true", "yes", 0, 1, 2, [], {}, 1.5])
                with self.assertRaises(EngineError):
                    Receipt.from_payload({"id": 1, "saved": bad_s})
            checks += 1

        # 2. TypedRecord.from_dict (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                nid = rng.randint(1, 10**6)
                tr = TypedRecord.from_dict({
                    "id": nid,
                    "kind": rng.choice(client.TYPED_KINDS),
                    "slug": f"slug-{i}",
                    "title": f"title {i}",
                    "scope": "global",
                    "body": "ok body",
                    "triggers": ["t1", f"t{i % 10}"],
                    "created_at": rng.randint(0, 10**9),
                })
                self.assertEqual(tr.id, nid)
            else:
                mode = rng.randint(0, 4)
                d = {
                    "id": 1, "kind": "rule", "slug": "s", "title": "t",
                    "scope": "global", "body": "b", "triggers": ["a"], "created_at": 0,
                }
                if mode == 0:
                    d["id"] = rng.choice([0, -1, -99, True, "1"])
                elif mode == 1:
                    d["created_at"] = rng.choice([-1, -100, True, "0"])
                elif mode == 2:
                    d["slug"] = rng.choice([None, 42, ["x"], "a\ud800"])
                elif mode == 3:
                    d["triggers"] = [rng.choice([1, None, {}, "bad\udfff"])]
                else:
                    d["supersedes"] = rng.choice([0, -5, False, "2"])
                with self.assertRaises(EngineError):
                    TypedRecord.from_dict(d)
            checks += 1

        # 3. _normalize_ns_prefix & _normalize_project_param (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                ns = f"team{rng.randint(0, 50)}/proj{i % 9}"
                self.assertEqual(Memory._normalize_ns_prefix(ns + "/"), ns)
                self.assertEqual(Memory._normalize_project_param("project:" + ns), ns)
            else:
                bad = "ns" + rng.choice(ctrls) + "x"
                if i % 4 == 1:
                    with self.assertRaises(EngineError):
                        Memory._normalize_ns_prefix(bad)
                else:
                    with self.assertRaises(EngineError):
                        Memory._normalize_project_param(bad)
            checks += 1

        # 4. Hit & Record.from_payload (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                nid = rng.randint(0, 10**6)
                sc = rng.uniform(-100.0, 100.0)
                h = Hit(id=nid, score=sc, text=f"t{i}")
                self.assertEqual(h.id, nid)
                self.assertTrue(math.isfinite(h.score))
            else:
                kind = i % 6
                if kind == 1:
                    with self.assertRaises(EngineError):
                        Hit(id=True, score=0.1, text="x")  # type: ignore[arg-type]
                elif kind == 3:
                    with self.assertRaises(EngineError):
                        Hit(id=1, score=rng.choice([float("nan"), float("inf"), float("-inf")]), text="x")
                else:
                    with self.assertRaises(EngineError):
                        Record.from_payload({"content": "x"}, fallback_id=rng.choice([-1, 1.2, True, "1"]))  # type: ignore[arg-type]
            checks += 1

        self.assertGreaterEqual(checks, 20000)
        print(f"AUGMEM_PY_HARDENING_W2_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
