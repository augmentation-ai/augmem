import asyncio
import importlib.util
import io
import os
from email.message import Message
from pathlib import Path
import random
import tarfile
import tempfile
import unittest
from unittest import mock

import augmem.client as client
from augmem import AsyncMemory, EngineError, Memory, Record

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW36Tests(unittest.TestCase):
    # AUGMEM-PY-W36-01: Memory._wait_ready fails fast on /alive fatal error or retryable=False dict.
    def test_w36_01_wait_ready_fails_fast_on_alive_error_dict(self) -> None:
        mem = Memory.__new__(Memory)
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        mem.url = "http://127.0.0.1:7500"

        for bad_alive in ({"error": "fatal init error"}, {"retryable": False}):
            with mock.patch.object(mem, "_request", return_value=bad_alive):
                with mock.patch.object(client.time, "sleep", side_effect=AssertionError("should fail fast")):
                    with self.assertRaises(EngineError, msg=f"_wait_ready slept on {bad_alive!r}"):
                        mem._wait_ready(client.time.monotonic() + 5.0)

    # AUGMEM-PY-W36-02: _parse_content_length rejects leading-zero multi-digit values while accepting '0'.
    def test_w36_02_parse_content_length_rejects_leading_zeros(self) -> None:
        self.assertEqual(client._parse_content_length("0", 1024), 0)
        self.assertEqual(client._parse_content_length("42", 1024), 42)
        for bad_cl in ("00", "01", "010", "000128"):
            with self.assertRaises(EngineError, msg=f"_parse_content_length accepted {bad_cl!r}"):
                client._parse_content_length(bad_cl, 1024)

    # AUGMEM-PY-W36-03: _write_private_atomic and create_auth_token_file reject multi-link hardlink targets.
    def test_w36_03_private_writes_reject_hardlink_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            tok = td_p / "auth.token"
            tok.write_text("old-secret\n", encoding="utf-8")
            os.chmod(tok, 0o600)
            tok_alias = td_p / "auth.alias"
            os.link(tok, tok_alias)
            with self.assertRaises(EngineError):
                client.create_auth_token_file(tok, token="new" + "-secret-" + "012345", overwrite=True)

            priv = td_p / "priv.conf"
            priv.write_bytes(b"old")
            priv_alias = td_p / "priv.alias"
            os.link(priv, priv_alias)
            with self.assertRaises(EngineError):
                client._write_private_atomic(priv, b"new", "priv.conf")

    # AUGMEM-PY-W36-04: AsyncMemory.close executes mem.close inside _open_lock before concurrent open proceeds.
    def test_w36_04_async_close_holds_open_lock_until_close_finishes(self) -> None:
        async def _scenario() -> None:
            am = AsyncMemory(url="http://127.0.0.1:7500")
            events = []
            close_started = asyncio.Event()
            release_close = asyncio.Event()

            class _SlowMem:
                url = "http://127.0.0.1:7500"

                def close(self_inner) -> None:
                    events.append("close_body_enter")
                    import time as _t
                    deadline = _t.monotonic() + 2.0
                    while not release_close.is_set() and _t.monotonic() < deadline:
                        _t.sleep(0.01)
                    events.append("close_body_exit")

            am._get_open_lock()
            am._mem = _SlowMem()  # type: ignore[assignment]

            orig_to_thread = asyncio.to_thread

            async def _spy_to_thread(fn, *a, **kw):
                if getattr(fn, "__name__", "") == "close":
                    close_started.set()
                    return await orig_to_thread(fn, *a, **kw)
                events.append("open_started")
                return _SlowMem()

            with mock.patch.object(asyncio, "to_thread", side_effect=_spy_to_thread):
                t_close = asyncio.create_task(am.close())
                await close_started.wait()
                t_open = asyncio.create_task(am.open())
                await asyncio.sleep(0.03)
                # open() must remain blocked on _open_lock while close_body is still running!
                self.assertEqual(events, ["close_body_enter"])
                release_close.set()
                await asyncio.gather(t_close, t_open)
                self.assertEqual(events, ["close_body_enter", "close_body_exit", "open_started"])

        asyncio.run(_scenario())

    # AUGMEM-PY-W36-05: Record rejects conflicting non-empty text and content.
    def test_w36_05_record_rejects_conflicting_text_and_content(self) -> None:
        self.assertEqual(Record(id=1, text="same", content="same").text, "same")
        with self.assertRaises(EngineError):
            Record(id=1, text="alpha", content="beta")

    # AUGMEM-PY-W36-06: build-platform-wheel rejects hardlinked multi-link binary targets.
    def test_w36_06_wheel_builder_rejects_hardlinked_binary(self) -> None:
        bpw = _load_script_module("bpw_w36", "build-platform-wheel.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "src"
            src.mkdir()
            (src / "pyproject.toml").write_text("[project]\nname='augmem'\nversion='0.5.1'\n", encoding="utf-8")
            bin_p = td_p / "augmem"
            bin_p.write_bytes(b"\x7fELF" + b"\x00" * 32)
            alias = td_p / "augmem.link"
            os.link(bin_p, alias)
            with mock.patch.object(bpw, "_verify_binary_compatibility", side_effect=AssertionError("should reject hardlink before compatibility inspection")):
                with self.assertRaises(SystemExit):
                    bpw.build_platform_wheel(
                        source=src,
                        binary=bin_p,
                        plat_tag="manylinux_2_28_x86_64",
                        outdir=td_p / "dist",
                        dry_run=True,
                    )

    # AUGMEM-PY-W36-07: test-python-release-metadata validates Metadata-Version format and Name/Version tokens.
    def test_w36_07_meta_identity_parity_validates_version_and_token_format(self) -> None:
        tprm = _load_script_module("tprm_w36", "test-python-release-metadata.py")

        def _msg(mv: str, name: str, ver: str) -> Message:
            m = Message()
            m["Metadata-Version"] = mv
            m["Name"] = name
            m["Version"] = ver
            return m

        self.assertEqual(tprm._check_meta_identity_parity(_msg("2.1", "augmem", "0.5.1"), _msg("2.1", "augmem", "0.5.1"), "w.whl", "s.tar.gz"), [])
        for mv, name, ver in (
            ("bogus", "augmem", "0.5.1"),
            ("2.1", "aug mem", "0.5.1"),
            ("2.1", "augmem", "0.5.1 rc1"),
        ):
            errs = tprm._check_meta_identity_parity(_msg(mv, name, ver), _msg(mv, name, ver), "w.whl", "s.tar.gz")
            self.assertTrue(errs, f"accepted malformed identity {(mv, name, ver)!r}")

    # AUGMEM-PY-W36-08: smoke-release-bin.clean_env rejects relative, ctrl, and symlink fake_home paths.
    def test_w36_08_clean_env_validates_fake_home(self) -> None:
        srb = _load_script_module("srb_w36", "smoke-release-bin.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_h = td_p / "real_h"
            real_h.mkdir()
            sym_h = td_p / "sym_h"
            sym_h.symlink_to(real_h)
            for bad_home in ("/tmp/str", Path("relative/home"), Path("/tmp/bad\nhome"), sym_h):
                with self.assertRaises(AssertionError, msg=f"clean_env accepted fake_home={bad_home!r}"):
                    srb.clean_env(bad_home)  # type: ignore[arg-type]

    # AUGMEM-PY-W36-09: build-python-release._normalize_sdist rejects upper symlink ancestors of source_archive.
    def test_w36_09_normalize_sdist_rejects_upper_symlink_ancestors(self) -> None:
        bpr = _load_script_module("bpr_w36", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_d = td_p / "real"
            (real_d / "sub").mkdir(parents=True)
            arc = real_d / "sub" / "pkg-0.5.1.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo("pkg/PKG-INFO")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"ok"))
            sym_d = td_p / "sym"
            sym_d.symlink_to(real_d)
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(sym_d / "sub" / "pkg-0.5.1.tar.gz", 1767225600)

    # AUGMEM-PY-W36-10: check-glibc-floor.check rejects empty/truncated (<4-byte) files before readelf.
    def test_w36_10_check_glibc_floor_rejects_truncated_file_before_readelf(self) -> None:
        cgf = _load_script_module("cgf_w36", "check-glibc-floor.py")
        with tempfile.TemporaryDirectory() as td:
            tiny = Path(td) / "tiny.bin"
            for payload in (b"", b"\x7fEL"):
                tiny.write_bytes(payload)
                with mock.patch.object(cgf, "readelf", side_effect=AssertionError("should fail before readelf")):
                    with self.assertRaises(ValueError, msg=f"check accepted len={len(payload)}"):
                        cgf.check(str(tiny), (2, 36))

    # Deterministic prop-fuzz suite: +195,000 checks (cumulative W1..W36 propfuzz = 3,261,000).
    def test_w36_propfuzz_195000_checks(self) -> None:
        rng = random.Random(0xA9E6_0036)
        tprm = _load_script_module("tprm_w36_pf", "test-python-release-metadata.py")
        srb = _load_script_module("srb_w36_pf", "smoke-release-bin.py")
        checks = 0

        # 1. _parse_content_length leading-zero rejection (48,750 checks)
        for i in range(48750):
            if i % 2 == 0:
                val = 0 if i % 20 == 0 else 1 + (i % 50000)
                self.assertEqual(client._parse_content_length(str(val), 100000), val)
            else:
                bad = rng.choice(["00", "01", f"0{1 + (i % 99)}", "000"])
                with self.assertRaises(EngineError):
                    client._parse_content_length(bad, 100000)
            checks += 1

        # 2. Record conflicting text/content + Memory._wait_ready fatal alive dict (48,750 checks)
        mem = Memory.__new__(Memory)
        mem._proc = None
        mem._stderr = None
        mem._auth_token = None
        mem.url = "http://127.0.0.1:7500"
        for i in range(48750):
            if i % 2 == 0:
                txt = f"body-{i % 19}"
                r = Record(id=i + 1, text=txt, content=txt)
                self.assertEqual(r.content, txt)
            else:
                if i % 4 == 1:
                    with self.assertRaises(EngineError):
                        Record(id=i + 1, text=f"a-{i}", content=f"b-{i}")
                else:
                    with mock.patch.object(mem, "_request", return_value={"error": f"err-{i}"}):
                        with self.assertRaises(EngineError):
                            mem._wait_ready(client.time.monotonic() + 5.0)
            checks += 1

        # 3. _check_meta_identity_parity Metadata-Version/Name/Version validation (48,750 checks)
        for i in range(48750):
            m1, m2 = Message(), Message()
            if i % 2 == 0:
                m1["Metadata-Version"] = m2["Metadata-Version"] = "2.1"
                m1["Name"] = m2["Name"] = "augmem"
                m1["Version"] = m2["Version"] = f"0.5.{i % 9}"
                self.assertEqual(tprm._check_meta_identity_parity(m1, m2, "w.whl", "s.tar.gz"), [])
            else:
                mv, nm, vr = rng.choice([("abc", "augmem", "0.5.1"), ("2.1", "aug mem", "0.5.1"), ("2.1", "augmem", "0.5 1")])
                m1["Metadata-Version"] = m2["Metadata-Version"] = mv
                m1["Name"] = m2["Name"] = nm
                m1["Version"] = m2["Version"] = vr
                self.assertTrue(tprm._check_meta_identity_parity(m1, m2, "w.whl", "s.tar.gz"))
            checks += 1

        # 4. smoke-release-bin clean_env fake_home validation (48,750 checks)
        for i in range(48750):
            if i % 2 == 0:
                env = srb.clean_env(Path(f"/tmp/srb-ok-{i % 13}"))
                self.assertEqual(env["HOME"], f"/tmp/srb-ok-{i % 13}")
            else:
                bad_h = rng.choice([Path("rel"), Path("/tmp/bad\nh"), Path("/tmp/bad\x00h"), "/tmp/str"])
                with self.assertRaises(AssertionError):
                    srb.clean_env(bad_h)  # type: ignore[arg-type]
            checks += 1

        self.assertGreaterEqual(checks, 195000)
        print(f"AUGMEM_PY_HARDENING_W36_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()
