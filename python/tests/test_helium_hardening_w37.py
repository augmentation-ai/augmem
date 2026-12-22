import importlib.util
import io
import os
from pathlib import Path
import random
import tarfile
import tempfile
import unittest
from unittest import mock

import augmem.client as client
from augmem import EngineError, Hit, Memory, Receipt

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW37Tests(unittest.TestCase):
    # AUGMEM-PY-W37-01: Receipt and Hit reject non-NUL ASCII control chars in namespace.
    def test_w37_01_receipt_and_hit_reject_ctrl_chars_in_namespace(self) -> None:
        for bad_ns in ("ns\nline", "ns\rline", "ns\tline", "ns\x1fbad", "ns\x7fbad"):
            with self.assertRaises(EngineError, msg=f"Receipt accepted namespace={bad_ns!r}"):
                Receipt(id=1, saved=True, namespace=bad_ns)
            with self.assertRaises(EngineError, msg=f"Receipt.from_payload accepted namespace={bad_ns!r}"):
                Receipt.from_payload({"saved": True, "namespace": bad_ns})
            with self.assertRaises(EngineError, msg=f"Hit accepted namespace={bad_ns!r}"):
                Hit(id=1, score=0.5, text="ok", namespace=bad_ns)

    # AUGMEM-PY-W37-02: Memory._normalize_ns_prefix rejects leading '/' and whitespace-only segments.
    def test_w37_02_normalize_ns_prefix_rejects_leading_slash_and_ws_segments(self) -> None:
        self.assertIsNone(Memory._normalize_ns_prefix("   "))
        for bad_ns in ("/team/alpha", "/default", "team/ /alpha", " /a"):
            with self.assertRaises(EngineError, msg=f"_normalize_ns_prefix accepted {bad_ns!r}"):
                Memory._normalize_ns_prefix(bad_ns)

    # AUGMEM-PY-W37-03: _bootstrap_store and Memory.__init__ reject multi-link hardlinked regular store files.
    def test_w37_03_store_paths_reject_hardlinked_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store.dbf"
            store_p.write_bytes(b"")
            alias_p = td_p / "store.alias"
            os.link(store_p, alias_p)

            with mock.patch.object(client, "_ensure_profile", side_effect=AssertionError("should reject hardlink before profile setup")):
                with mock.patch.object(client, "_bootstrap_store", side_effect=AssertionError("should reject hardlink before bootstrap")):
                    with self.assertRaises(EngineError):
                        Memory(store=str(store_p), binary="/bin/true")

            meta = td_p / "store.dbf.augmem"
            meta.mkdir(exist_ok=True)
            with mock.patch.object(client, "_call_run", side_effect=AssertionError("should reject hardlink before ingest")):
                with self.assertRaises(EngineError):
                    client._bootstrap_store("/bin/true", {}, store_p, meta)

    # AUGMEM-PY-W37-04: Memory.__init__ validates extra_env, binary, and models_dir even when url= is provided.
    def test_w37_04_memory_init_validates_optional_kwargs_with_url(self) -> None:
        with mock.patch.object(Memory, "_wait_ready", side_effect=AssertionError("should validate before _wait_ready")):
            for bad_kw in (
                {"extra_env": "not-a-mapping"},
                {"extra_env": {"BAD KEY": "1"}},
                {"binary": "-evil"},
                {"binary": " /bin/augmem "},
                {"models_dir": "   "},
                {"models_dir": " /tmp/models "},
            ):
                with self.assertRaises(EngineError, msg=f"Memory(url=...) accepted {bad_kw!r}"):
                    Memory(url="http://127.0.0.1:7500", **bad_kw)  # type: ignore[arg-type]

    # AUGMEM-PY-W37-05: Typed CLI wrappers reject untrimmed leading/trailing whitespace in slug and scope.
    def test_w37_05_typed_wrappers_reject_untrimmed_slug_and_scope(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_p = td_p / "store"
            store_p.mkdir()
            md_p = td_p / "note.md"
            md_p.write_text("# H\nbody\n", encoding="utf-8")

            with mock.patch.object(client, "_run_json_cli", side_effect=AssertionError("should fail before CLI")):
                with self.assertRaises(EngineError):
                    client.save_record(store_p, kind="rule", slug=" padded ", title="t", body="b", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.save_record(store_p, kind="rule", slug="s", title="t", body="b", scope=" global ", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.list_records(store_p, scope=" global ", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.match_records(store_p, "q", scope=" global ", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.import_markdown(store_p, md_p, scope=" global ", binary="/bin/true")
                with self.assertRaises(EngineError):
                    client.export_markdown(store_p, scope=" global ", binary="/bin/true")

    # AUGMEM-PY-W37-06: build-platform-wheel._write_wheel_zip rejects overwriting multi-link hardlinked out_wheel.
    def test_w37_06_write_wheel_zip_rejects_hardlinked_out_wheel(self) -> None:
        bpw = _load_script_module("bpw_w37", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            whl = td_p / "augmem-0.5.1-py3-none-any.whl"
            whl.write_bytes(b"old")
            alias = td_p / "augmem.alias.whl"
            os.link(whl, alias)
            entries = {"augmem/__init__.py": (b"__version__ = '0.5.1'\n", 0o644)}
            with self.assertRaises(SystemExit):
                bpw._write_wheel_zip(whl, entries, "augmem-0.5.1.dist-info/RECORD", 1767225600)

    # AUGMEM-PY-W37-07: test-python-release-metadata.check rejects dist under symlinked upper ancestors.
    def test_w37_07_metadata_check_rejects_symlink_dist_ancestors(self) -> None:
        tprm = _load_script_module("tprm_w37", "test-python-release-metadata.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_root = td_p / "real"
            dist_dir = real_root / "dist"
            dist_dir.mkdir(parents=True)
            sym_root = td_p / "sym"
            sym_root.symlink_to(real_root)
            with self.assertRaises(SystemExit) as cm:
                tprm.check(sym_root / "dist")
            self.assertIn("symlink", str(cm.exception).lower())

    # AUGMEM-PY-W37-08: smoke-release-bin McpSession.notify closes pipes on serialization/write errors.
    def test_w37_08_smoke_mcp_notify_closes_pipes_on_error(self) -> None:
        srb = _load_script_module("srb_w37", "smoke-release-bin.py")
        sess = srb.McpSession.__new__(srb.McpSession)
        closed = {"pipes": 0}

        class _FakeStream:
            def __init__(self, fail_write: bool = False) -> None:
                self._fail_write = fail_write
                self.closed = False

            def write(self, _s: str) -> int:
                if self._fail_write:
                    raise OSError("broken pipe")
                return len(_s)

            def flush(self) -> None:
                return None

            def read(self, _n: int = -1) -> str:
                return ""

            def close(self) -> None:
                if not self.closed:
                    self.closed = True
                    closed["pipes"] += 1

        sess.proc = mock.Mock(stdin=_FakeStream(), stdout=_FakeStream(), stderr=_FakeStream())
        with self.assertRaises(ValueError):
            sess.notify("notifications/initialized", {"bad": float("nan")})
        self.assertEqual(closed["pipes"], 3)

        closed["pipes"] = 0
        sess.proc = mock.Mock(stdin=_FakeStream(fail_write=True), stdout=_FakeStream(), stderr=_FakeStream())
        with self.assertRaises(AssertionError):
            sess.notify("notifications/initialized", {})
        self.assertEqual(closed["pipes"], 3)

    # AUGMEM-PY-W37-09: build-python-release._normalize_sdist detects TOCTOU source_archive swap pre-replace.
    def test_w37_09_normalize_sdist_detects_source_archive_toctou_swap(self) -> None:
        bpr = _load_script_module("bpr_w37", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            arc = td_p / "augmem-0.5.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"ok"))

            orig_addfile = bpr.tarfile.TarFile.addfile
            swapped = False

            def _swap_during_normalize(self_tf, tarinfo, fileobj=None):
                nonlocal swapped
                if not swapped:
                    swapped = True
                    os.utime(arc, ns=(1767225600_000_000_789, 1767225600_000_000_789))
                return orig_addfile(self_tf, tarinfo, fileobj)

            with mock.patch.object(bpr.tarfile.TarFile, "addfile", _swap_during_normalize):
                with self.assertRaises(SystemExit):
                    bpr._normalize_sdist(arc, 1767225600)

    # AUGMEM-PY-W37-10: check-glibc-floor.check rejects non-ELF files pre-readelf without subprocesses.
    def test_w37_10_check_glibc_floor_rejects_non_elf_header_pre_readelf(self) -> None:
        cgf = _load_script_module("cgf_w37", "check-glibc-floor.py")
        with tempfile.TemporaryDirectory() as td:
            non_elf = Path(td) / "script.sh"
            non_elf.write_bytes(b"#!/bin/sh\necho hi\n")
            with mock.patch.object(cgf, "readelf", side_effect=AssertionError("should fail before readelf")):
                with self.assertRaises(ValueError):
                    cgf.check(str(non_elf), (2, 36))

    # Deterministic prop-fuzz suite: +200,000 checks (cumulative W1..W37 propfuzz = 3,461,000).
    def test_w37_propfuzz_200000_checks(self) -> None:
        rng = random.Random(0xA9E6_0037)
        checks = 0

        # 1. Receipt/Hit control-char namespace rejection (50,000 checks)
        for i in range(50000):
            if i % 2 == 0:
                ns = f"team/s{i % 17}"
                self.assertEqual(Receipt(id=i + 1, saved=True, namespace=ns).namespace, ns)
                self.assertEqual(Hit(id=i + 1, score=0.5, text="ok", namespace=ns).namespace, ns)
            else:
                bad_ns = rng.choice(["ns\nx", "ns\rx", "ns\tx", "ns\x01x", "ns\x7fx"])
                with self.assertRaises(EngineError):
                    Receipt(id=1, saved=True, namespace=bad_ns)
                with self.assertRaises(EngineError):
                    Hit(id=1, score=0.5, text="ok", namespace=bad_ns)
            checks += 1

        # 2. Memory._normalize_ns_prefix leading slash & ws segments (50,000 checks)
        for i in range(50000):
            if i % 2 == 0:
                ns = f"org/sub-{i % 19}"
                self.assertEqual(Memory._normalize_ns_prefix(ns + "/"), ns)
            else:
                bad_ns = rng.choice(["/org", "/a/b", "org/ /b", "a/\t/b"])
                with self.assertRaises(EngineError):
                    Memory._normalize_ns_prefix(bad_ns)
            checks += 1

        # 3. Memory(url=...) optional kwargs validation (50,000 checks)
        with mock.patch.object(Memory, "_wait_ready", return_value=None):
            for i in range(50000):
                if i % 2 == 0:
                    mem = Memory(
                        url="http://127.0.0.1:7500",
                        binary=f"/usr/bin/augmem-{i % 5}",
                        models_dir=f"/tmp/models-{i % 7}",
                        extra_env={f"K{i % 3}": "v"},
                    )
                    self.assertEqual(mem.url, "http://127.0.0.1:7500")
                else:
                    bad_choice = rng.choice([
                        {"extra_env": "bad"},
                        {"extra_env": {"BAD KEY": "1"}},
                        {"binary": "-bad"},
                        {"models_dir": "   "},
                        {"models_dir": " /tmp/m "},
                    ])
                    with self.assertRaises(EngineError):
                        Memory(url="http://127.0.0.1:7500", **bad_choice)  # type: ignore[arg-type]
                checks += 1

        # 4. Typed wrappers untrimmed slug/scope rejection (50,000 checks)
        with tempfile.TemporaryDirectory() as td:
            store_p = Path(td) / "store"
            store_p.mkdir()
            with mock.patch.object(
                client,
                "_run_json_cli",
                return_value={
                    "ok": True,
                    "record": {
                        "id": 1,
                        "kind": "rule",
                        "slug": "ok",
                        "title": "t",
                        "scope": "global",
                        "body": "b",
                    },
                },
            ):
                for i in range(50000):
                    if i % 2 == 0:
                        rec = client.save_record(store_p, kind="rule", slug=f"slug-{i % 13}", title="t", body="b", scope="global", binary="/bin/true")
                        self.assertEqual(rec.id, 1)
                    else:
                        if i % 4 == 1:
                            with self.assertRaises(EngineError):
                                client.save_record(store_p, kind="rule", slug=f" bad-{i}", title="t", body="b", binary="/bin/true")
                        else:
                            with self.assertRaises(EngineError):
                                client.list_records(store_p, scope=" global ", binary="/bin/true")
                    checks += 1

        self.assertGreaterEqual(checks, 200000)
        print(f"AUGMEM_PY_HARDENING_W37_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
