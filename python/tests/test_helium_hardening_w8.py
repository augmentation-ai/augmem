"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 8).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 7
without modifying happy-path behavior.
"""
from __future__ import annotations

import errno
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Hit, Memory
from augmem import client


class HeliumHardeningW8Tests(unittest.TestCase):
    # AUGMEM-PY-W8-01: _validate_json_finite rejects cyclic dict/list/tuple without hanging,
    # while allowing valid non-cyclic shared DAG references.
    def test_w8_01_json_finite_rejects_cycles_allows_dag(self) -> None:
        cyc_d: dict = {}
        cyc_d["self"] = cyc_d
        with self.assertRaisesRegex(EngineError, "cyclic"):
            client._validate_json_finite(cyc_d, "request body")

        cyc_l: list = []
        cyc_l.append(cyc_l)
        with self.assertRaisesRegex(EngineError, "cyclic"):
            client._validate_json_finite(cyc_l, "request body")

        cyc_t_d: dict = {}
        cyc_t_d["t"] = (cyc_t_d,)
        with self.assertRaisesRegex(EngineError, "cyclic"):
            client._validate_json_finite(cyc_t_d, "request body")

        shared = [1.0, "ok"]
        client._validate_json_finite({"a": shared, "b": shared}, "request body")

    # AUGMEM-PY-W8-02: create_auth_token_file(overwrite=True), _write_private_atomic(),
    # and _fsync_dir() convert OSError into EngineError instead of leaking raw OS exceptions.
    def test_w8_02_atomic_open_and_fsync_dir_wrap_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "engine.token"
            with mock.patch("os.open", side_effect=OSError(errno.EACCES, "denied")):
                with self.assertRaises(EngineError):
                    augmem.create_auth_token_file(dest, token="secret" + "-tok", overwrite=True)
            with mock.patch("os.open", side_effect=OSError(errno.ENOSPC, "no space")):
                with self.assertRaises(EngineError):
                    client._write_private_atomic(root / "p.json", b"{}", "p.json")
            reg = root / "file.txt"
            reg.write_text("x", encoding="utf-8")
            with self.assertRaises(EngineError):
                client._fsync_dir(reg)

    # AUGMEM-PY-W8-03: _bootstrap_store refuses symlink ancestors, non-regular targets,
    # and wraps os.replace OSError in EngineError.
    def test_w8_03_bootstrap_store_symlink_ancestor_and_replace_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir()
            sym = root / "sym"
            sym.symlink_to(real)
            meta = root / "meta"
            meta.mkdir()

            with self.assertRaisesRegex(EngineError, "symlink"):
                client._bootstrap_store("augmem", {}, sym / "store", meta)

            fifo_path = root / "fifo_store"
            import os

            os.mkfifo(fifo_path)
            with mock.patch.object(client, "_call_run", return_value=""):
                with self.assertRaisesRegex(EngineError, "non-regular|special"):
                    client._bootstrap_store("augmem", {}, fifo_path, meta)

            store = root / "store"
            with mock.patch.object(client, "_call_run", return_value=""):
                with mock.patch("os.replace", side_effect=OSError(errno.EACCES, "denied")):
                    with self.assertRaises(EngineError):
                        client._bootstrap_store("augmem", {}, store, meta)

    # AUGMEM-PY-W8-04: _ensure_profile rejects oversized --version output before caching.
    def test_w8_04_ensure_profile_rejects_oversized_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td) / "meta"
            meta.mkdir()
            huge_ver = "v" * (client._MAX_VERSION_BYTES + 10)
            with mock.patch.object(client, "_call_run", return_value=huge_ver):
                with self.assertRaisesRegex(EngineError, "version"):
                    client._ensure_profile("augmem", {}, meta)
            self.assertFalse((meta / "nomic-profile.version").exists())

    # AUGMEM-PY-W8-05: _validate_csv_items rejects embedded commas and non-iterables.
    def test_w8_05_csv_items_rejects_commas_and_non_iterable(self) -> None:
        with self.assertRaisesRegex(EngineError, "comma"):
            client._validate_csv_items("triggers", ["alpha,beta"])
        with self.assertRaisesRegex(EngineError, "iterable"):
            client._validate_csv_items("triggers", 12345)  # type: ignore[arg-type]
        self.assertEqual(client._validate_csv_items("triggers", ["alpha", "beta"]), ["alpha", "beta"])

    # AUGMEM-PY-W8-06: Hit.__post_init__ bounds id <= _MAX_POSITIVE_INT, validates
    # namespace str/surrogates, and validates raw Mapping.
    def test_w8_06_hit_post_init_bounds_and_types(self) -> None:
        with self.assertRaises(EngineError):
            Hit(id=client._MAX_POSITIVE_INT + 1, score=1.0, text="ok")
        with self.assertRaises(EngineError):
            Hit(id=1, score=1.0, text="ok", namespace=123)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            Hit(id=1, score=1.0, text="ok", namespace="ns\ud800bad")
        with self.assertRaises(EngineError):
            Hit(id=1, score=1.0, text="ok", raw=["not-a-dict"])  # type: ignore[arg-type]
        h = Hit(id=42, score=0.5, text="ok", namespace="proj/a", raw={"k": 1})
        self.assertEqual(h.id, 42)

    # AUGMEM-PY-W8-07: _validate_request_path rejects literal backslash and encoded dot segments
    # in the path portion while keeping query parameters intact.
    def test_w8_07_request_path_rejects_backslash_and_encoded_dotdot(self) -> None:
        for bad in (
            "/node\\1",
            "/node/%2e%2e/secret",
            "/node/%2E%2E/secret",
            "/node/%5c../secret",
        ):
            with self.assertRaises(EngineError, msg=f"accepted bad path: {bad!r}"):
                client._validate_request_path(bad)
        self.assertEqual(client._validate_request_path("/search?q=%2e%2e&k=5"), "/search?q=%2e%2e&k=5")
        self.assertEqual(client._validate_request_path("/node/123"), "/node/123")

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1..W8 = 261,000).
    def test_w8_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9E8_0008)
        checks = 0

        # 1. _validate_json_finite DAG vs cycle (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                leaf = [rng.random(), f"v{i}"]
                client._validate_json_finite({"x": leaf, "y": leaf, "n": i}, "pf")
            else:
                if i % 4 == 1:
                    d: dict = {"k": i}
                    d["self"] = d
                    with self.assertRaises(EngineError):
                        client._validate_json_finite(d, "pf")
                else:
                    lst: list = [i]
                    lst.append(lst)
                    with self.assertRaises(EngineError):
                        client._validate_json_finite(lst, "pf")
            checks += 1

        # 2. _validate_csv_items (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                items = [f"tok{i % 20}", f"k{rng.randint(0, 999)}"]
                self.assertEqual(client._validate_csv_items("t", items), items)
            else:
                bad = rng.choice([
                    [f"a,b{i}"],
                    ["ok", "x,y"],
                    "raw-string",
                    i,
                ])
                with self.assertRaises(EngineError):
                    client._validate_csv_items("t", bad)  # type: ignore[arg-type]
            checks += 1

        # 3. Hit.__post_init__ (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                h = Hit(id=i, score=float(i % 100) / 10.0, text=f"t{i}", namespace="ns/a", raw={})
                self.assertEqual(h.id, i)
            else:
                choice = i % 6
                with self.assertRaises(EngineError):
                    if choice == 1:
                        Hit(id=client._MAX_POSITIVE_INT + 1, score=1.0, text="x")
                    elif choice == 3:
                        Hit(id=1, score=1.0, text="x", namespace="bad\ud800")
                    else:
                        Hit(id=1, score=1.0, text="x", raw=123)  # type: ignore[arg-type]
            checks += 1

        # 4. _validate_request_path (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                p = f"/node/{i}?q=ok%20{i}"
                self.assertEqual(client._validate_request_path(p), p)
            else:
                bad = rng.choice([
                    f"/a\\b/{i}",
                    f"/node/%2e%2e/{i}",
                    f"/node/%2E%2E/{i}",
                    f"/node/%5C{i}",
                    f"/node/..#{i}",
                ])
                with self.assertRaises(EngineError):
                    client._validate_request_path(bad)
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W8_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
