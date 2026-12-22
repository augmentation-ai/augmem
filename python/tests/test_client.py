"""Integration test: needs a built engine (AUGMEM_BIN or target/release/augmem) and models/."""
import http.server
import os
import tempfile
import threading
import unittest
from pathlib import Path

from augmem import Memory, EngineError
from augmem.client import _find_binary


def engine_available() -> bool:
    try:
        _find_binary()
    except EngineError:
        return False
    models = Path(os.environ.get("AUGMEM_MODELS", "models")) / "nomic-embed-text-v1.5" / "model.safetensors"
    return models.exists()


class RoundTrip(unittest.TestCase):
    @unittest.skipUnless(engine_available(), "engine binary or models not present")
    def test_store_search_retrieve(self):
        with tempfile.TemporaryDirectory() as tmp, Memory(store=str(Path(tmp) / "t.store")) as mem:
            saved = mem.store("My dog Biscuit is a beagle.", namespace="user/pets")
            self.assertTrue(saved.get("saved"))
            mem.store("The office wifi password rotates monthly.", namespace="work/it")
            hits = mem.search("what breed is my dog?", k=2)
            self.assertTrue(hits)
            self.assertIn("beagle", hits[0].text)
            self.assertEqual(mem.retrieve(hits[0].id)["content"], hits[0].text)

    def test_rejects_non_loopback(self):
        with self.assertRaises(EngineError):
            Memory(url="http://203.0.113.5:7500")

    def test_rejects_non_http_scheme(self):
        with self.assertRaises(EngineError):
            Memory(url="file://localhost/etc/hosts")


class _Recorder(http.server.BaseHTTPRequestHandler):
    hits: list = []
    redirect_to: str = ""

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        if self.redirect_to and self.path != "/alive":
            self.send_response(302)
            self.send_header("Location", self.redirect_to)
            self.end_headers()
            return
        body = b'{"alive": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):  # silence
        pass


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    srv._thread = t
    return srv


def _stop(srv):
    srv.shutdown()
    srv.server_close()
    t = getattr(srv, "_thread", None)
    if t is not None:
        t.join(timeout=2)


class LocalOnlyPolicy(unittest.TestCase):
    def test_redirects_are_refused(self):
        class Target(_Recorder):
            hits: list = []

        class Redirector(_Recorder):
            hits: list = []

        target = _serve(Target)
        Redirector.redirect_to = f"http://127.0.0.1:{target.server_port}/stolen"
        srv = _serve(Redirector)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}")
            with self.assertRaises(EngineError):
                mem._request("GET", "/anything")
            with self.assertRaises(EngineError):
                mem._request("POST", "/anything", {"q": "x"})
            self.assertEqual(Target.hits, [])
        finally:
            _stop(srv)
            _stop(target)

    def test_ambient_proxy_is_ignored(self):
        class Proxy(_Recorder):
            hits: list = []

        class Engine(_Recorder):
            hits: list = []

        proxy = _serve(Proxy)
        srv = _serve(Engine)
        saved = {k: os.environ.get(k) for k in ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")}
        try:
            os.environ["http_proxy"] = os.environ["HTTP_PROXY"] = f"http://127.0.0.1:{proxy.server_port}"
            os.environ.pop("no_proxy", None)
            os.environ.pop("NO_PROXY", None)
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}")
            mem._request("GET", "/alive")
            self.assertEqual(Proxy.hits, [])
            self.assertTrue(Engine.hits)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            _stop(srv)
            _stop(proxy)


class FirstSetupRecovery(unittest.TestCase):
    def test_interrupted_encode_leaves_no_partial_store_and_recovers(self):
        from augmem.client import _bootstrap_store
        import augmem.client as client_mod

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "fresh.store"
            meta = Path(str(store) + ".augmem")
            meta.mkdir(parents=True, exist_ok=True)
            calls = []
            fail_encode = True

            def fake_run(binary, args, env, **kwargs):
                calls.append(args[0])
                if args[0] == "ingest":
                    Path(args[args.index("--store") + 1]).write_bytes(b"seeded-store")
                    return ""
                if args[0] == "encode":
                    if fail_encode:
                        raise EngineError("simulated interruption during encode")
                    return ""
                raise AssertionError(f"unexpected cmd: {args}")

            orig_run = client_mod._run
            client_mod._run = fake_run
            try:
                with self.assertRaises(EngineError):
                    _bootstrap_store("augmem", {}, store, meta)
                # Store must NOT exist half-bootstrapped, and staging temp must be cleaned.
                self.assertFalse(store.exists())
                self.assertEqual(list(Path(tmp).glob("*.bootstrap*.tmp")), [])

                # Leave an orphaned temp file as if hard-killed with SIGKILL, then retry cleanly.
                orphan = Path(tmp) / f".{store.name}.bootstrap.99999.tmp"
                orphan.write_bytes(b"corrupt")
                fail_encode = False
                _bootstrap_store("augmem", {}, store, meta)
                self.assertTrue(store.exists())
                self.assertTrue(orphan.exists())
                if os.name == "posix":
                    self.assertEqual(store.stat().st_mode & 0o777, 0o600)
            finally:
                client_mod._run = orig_run

    def test_corrupted_profile_is_regenerated_atomically(self):
        from augmem.client import _ensure_profile
        import augmem.client as client_mod

        with tempfile.TemporaryDirectory() as tmp:
            meta = Path(tmp) / "meta"
            meta.mkdir()
            # Simulate interrupted profile write (corrupt JSON + empty pin).
            (meta / "nomic-profile.json").write_text("{broken")
            (meta / "nomic-profile.blake3").write_text("")
            expected_pin = "a" * 64

            def fake_run(binary, args, env, **kwargs):
                if args == ["--version"]:
                    return "augmem 0.5.2"
                out_path = Path(args[args.index("--out") + 1])
                out_path.write_text('{"model":"nomic","dim":768}\n')
                return expected_pin + "\n"

            orig_run = client_mod._run
            client_mod._run = fake_run
            try:
                env_out = _ensure_profile("augmem", {}, meta)
                self.assertEqual(env_out["AUGMEM_NOMIC_COMPATIBILITY_BLAKE3"], expected_pin)
                self.assertTrue((meta / "nomic-profile.json").exists())
                self.assertEqual(list(meta.glob("*.tmp")), [])
            finally:
                client_mod._run = orig_run


class BenchmarkResumeValidation(unittest.TestCase):
    def test_resume_requires_matching_run_and_truncates_torn_tail(self):
        import importlib.util
        import json as _json

        bench_path = Path(__file__).resolve().parents[2] / "bench" / "longmemeval_retrieval.py"
        spec = importlib.util.spec_from_file_location("lme_bench", bench_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "run.jsonl"
            sha = "1" * 64
            bin_sha = "2" * 64
            model_sha = "3" * 64
            cfg_sha = "4" * 64
            meta = mod._build_run_meta(
                data_sha256=sha,
                k=10,
                limit=50,
                engine_binary_sha256=bin_sha,
                models_sha256=model_sha,
                retrieval_config_sha256=cfg_sha,
            )
            out_path.write_text(
                _json.dumps({"_meta": meta}) + "\n"
                + _json.dumps({"question_id": "q1", "hit": True, "refused_credential_sessions": 1}) + "\n"
                + '{"question_id": "q2", "hit": ',  # simulated hard-kill torn final line
                encoding="utf-8",
            )
            # Exact matching run succeeds and cleanly truncates torn final line.
            done, hits, scored, refused = mod._load_done_qids(out_path, meta)
            self.assertEqual(done, {"q1"})
            self.assertEqual((hits, scored, refused), (1, 1, 1))
            self.assertEqual(len(out_path.read_text(encoding="utf-8").splitlines()), 2)

            # Different k or dataset refuses to mix runs.
            bad_k = mod._build_run_meta(sha, 5, 50, bin_sha, model_sha, cfg_sha)
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, bad_k)

            # Changed engine binary SHA-256 (mixed-build resume) refuses to mix runs.
            bad_bin = mod._build_run_meta(sha, 10, 50, "9" * 64, model_sha, cfg_sha)
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, bad_bin)

            # Changed model assets SHA-256 refuses to mix runs.
            bad_model = mod._build_run_meta(sha, 10, 50, bin_sha, "8" * 64, cfg_sha)
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, bad_model)

            # Changed retrieval config SHA-256 refuses to mix runs.
            bad_cfg = mod._build_run_meta(sha, 10, 50, bin_sha, model_sha, "7" * 64)
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, bad_cfg)

            # Untagged legacy file refuses to mix runs.
            untagged = Path(tmp) / "legacy.jsonl"
            untagged.write_text('{"question_id": "q1", "hit": true}\n', encoding="utf-8")
            with self.assertRaises(SystemExit):
                mod._load_done_qids(untagged, meta)


class HttpAuthAndLoopbackHardening(unittest.TestCase):
    def test_bearer_token_header_from_arg_and_file(self):
        expected = "0123456789abcdef0123456789abcdef"

        class AuthEngine(http.server.BaseHTTPRequestHandler):
            seen_auth: list = []

            def do_GET(self):  # noqa: N802
                hdr = self.headers.get("Authorization", "")
                type(self).seen_auth.append(hdr)
                if hdr != f"Bearer {expected}":
                    body = b'{"error": "unauthorized"}'
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Bearer realm="augmem"')
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"alive": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(AuthEngine)
        try:
            url = f"http://127.0.0.1:{srv.server_port}"
            mem = Memory(url=url, auth_token=expected, startup_timeout=3.0)
            self.assertEqual(mem.health(), {"alive": True})
            self.assertTrue(all(h == f"Bearer {expected}" for h in AuthEngine.seen_auth))

            with tempfile.TemporaryDirectory() as tmp:
                tf = Path(tmp) / "http.token"
                tf.write_text(expected + "\n", encoding="utf-8")
                mem2 = Memory(url=url, auth_token_file=str(tf), startup_timeout=3.0)
                self.assertEqual(mem2.health(), {"alive": True})

                # Wrong token fails with EngineError and never leaks the presented secret
                wrong = "wrong-token-value-999999999999"
                with self.assertRaises(EngineError) as ctx:
                    Memory(url=url, auth_token=wrong, startup_timeout=0.4)
                self.assertNotIn(wrong, str(ctx.exception))
        finally:
            _stop(srv)

    def test_localhost_poisoned_resolution_is_refused(self):
        from unittest import mock
        from augmem.client import _assert_loopback_host

        # Literal non-loopback and ambiguous hostnames are refused
        for bad in ("0.0.0.0", "169.254.169.254", "127.0.0.1.evil.com", "example.com"):
            with self.assertRaises(EngineError):
                _assert_loopback_host(bad, 7500)

        # Simulated poisoned /etc/hosts or DNS returning a non-loopback IP for "localhost"
        fake_non_loopback = [(2, 1, 6, "", ("203.0.113.5", 7500))]
        with mock.patch("socket.getaddrinfo", return_value=fake_non_loopback):
            with self.assertRaises(EngineError):
                _assert_loopback_host("localhost", 7500)

        # Clean loopback resolution for "localhost" succeeds
        fake_loopback = [(2, 1, 6, "", ("127.0.0.1", 7500))]
        with mock.patch("socket.getaddrinfo", return_value=fake_loopback):
            _assert_loopback_host("localhost", 7500)


def _v040_binary() -> str:
    import subprocess as _subprocess

    bin_path = os.environ.get("AUGMEM_BIN")
    if not bin_path or not Path(bin_path).is_file():
        return ""
    res = _subprocess.run(
        [bin_path, "record", "--help"],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and "augmem record save" in (res.stdout + res.stderr):
        return bin_path
    return ""


class TypedRecordsSdkUnit(unittest.TestCase):
    def test_cli_wrappers_build_expected_args_and_parse_json(self):
        import json
        import augmem
        import augmem.client as client_mod

        calls = []

        def fake_run(binary, args, env):
            calls.append((binary, list(args), dict(env)))
            if args[:2] == ["record", "save"]:
                return json.dumps({
                    "ok": True,
                    "record": {
                        "id": 42,
                        "kind": "rule",
                        "slug": "deploy-lock",
                        "title": "Deploy lock",
                        "scope": "project:demo",
                        "triggers": ["deploy", "lock"],
                        "supersedes": 12,
                        "superseded_by": None,
                        "body": "Take lock first.",
                        "created_at": 1700000000,
                        "feedback": {"helpful": 0, "harmful": 0, "used": 0},
                        "score": {"learnloop_score": 0.575},
                    },
                })
            if args[:2] == ["record", "list"]:
                return json.dumps({
                    "ok": True,
                    "count": 1,
                    "records": [{
                        "id": 42,
                        "kind": "rule",
                        "slug": "deploy-lock",
                        "title": "Deploy lock",
                        "scope": "project:demo",
                        "triggers": ["deploy"],
                        "body": "Take lock first.",
                    }],
                })
            if args[:2] == ["record", "match"]:
                return json.dumps({
                    "ok": True,
                    "count": 1,
                    "hits": [{
                        "record": {
                            "id": 42,
                            "kind": "rule",
                            "slug": "deploy-lock",
                            "title": "Deploy lock",
                            "scope": "project:demo",
                            "triggers": ["deploy"],
                            "body": "Take lock first.",
                        },
                        "matched_triggers": ["deploy"],
                        "matched_discriminating_tokens": ["deploy"],
                    }],
                })
            if args[:2] == ["record", "rate"]:
                return json.dumps({
                    "ok": True,
                    "record": {
                        "id": 42,
                        "kind": "rule",
                        "slug": "deploy-lock",
                        "title": "Deploy lock",
                        "scope": "project:demo",
                        "body": "Take lock first.",
                        "score": {"learnloop_score": 0.61},
                    },
                })
            if args[0] == "import-md":
                return json.dumps({"ok": True, "created": 2, "skipped": 0, "superseded": 0})
            if args[0] == "export-md":
                if "--out" in args:
                    return json.dumps({"ok": True, "out": args[args.index("--out") + 1], "sha256": "a" * 64})
                return "# augmem Typed Records Export\n"
            if args[0] == "init":
                return json.dumps({"ok": True, "written": ["AGENTS.md"]})
            raise AssertionError(f"unexpected cli args: {args}")

        orig_run = client_mod._run
        orig_env_store = os.environ.get("AUGMEM_STORE")
        os.environ["AUGMEM_STORE"] = "/tmp/should-be-stripped.store"
        client_mod._run = fake_run
        try:
            with tempfile.TemporaryDirectory() as tmp:
                store = str(Path(tmp) / "test.store")
                md_src = Path(tmp) / "RULES.md"
                md_src.write_text("# Rule 1\nAlways verify.\n", encoding="utf-8")
                out_md = Path(tmp) / "export.md"

                rec = augmem.save_record(
                    store,
                    kind="rule",
                    slug="deploy-lock",
                    title="Deploy lock",
                    body="Take lock first.",
                    scope="project:demo",
                    triggers=["deploy", "lock"],
                    supersedes=12,
                    actor="sdk:test",
                    binary="/bin/fake-augmem",
                )
                self.assertEqual(rec.id, 42)
                self.assertEqual(rec.supersedes, 12)
                self.assertEqual(calls[-1][0], "/bin/fake-augmem")
                self.assertNotIn("AUGMEM_STORE", calls[-1][2])
                self.assertIn("--triggers", calls[-1][1])
                self.assertIn("deploy,lock", calls[-1][1])

                recs = augmem.list_records(
                    store, kind="rule", scope="project:demo", include_superseded=True, binary="/bin/fake-augmem"
                )
                self.assertEqual(len(recs), 1)
                self.assertIn("--include-superseded", calls[-1][1])

                hits = augmem.match_records(store, "check deploy", scope="project:demo", limit=5, binary="/bin/fake-augmem")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].matched_discriminating_tokens, ["deploy"])

                rated = augmem.rate_record(store, 42, "helpful", actor="sdk:test", binary="/bin/fake-augmem")
                self.assertAlmostEqual(rated.score["learnloop_score"], 0.61)

                imp = augmem.import_markdown(store, md_src, kind="rule", scope="project:demo", dry_run=True, binary="/bin/fake-augmem")
                self.assertEqual(imp["created"], 2)
                self.assertIn("--dry-run", calls[-1][1])

                md_text = augmem.export_markdown(store, kind="rule", scope="project:demo", binary="/bin/fake-augmem")
                self.assertIn("Typed Records Export", md_text)

                exp_rep = augmem.export_markdown(store, out=out_md, binary="/bin/fake-augmem")
                self.assertEqual(exp_rep["out"], str(out_md))

                shim = augmem.init_shim(tmp, store=store, targets=["AGENTS.md", "CLAUDE.md"], dry_run=True, binary="/bin/fake-augmem")
                self.assertEqual(shim["written"], ["AGENTS.md"])
                self.assertIn("--shim", calls[-1][1])
                self.assertIn("AGENTS.md,CLAUDE.md", calls[-1][1])
        finally:
            client_mod._run = orig_run
            if orig_env_store is None:
                os.environ.pop("AUGMEM_STORE", None)
            else:
                os.environ["AUGMEM_STORE"] = orig_env_store

    def test_validation_and_symlink_fail_closed(self):
        import augmem
        from augmem import EngineError

        self.assertEqual(augmem.__version__, "0.5.2")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "s.store"
            real_md = root / "real.md"
            real_md.write_text("# A\nBody\n", encoding="utf-8")
            sym_md = root / "sym.md"
            sym_md.symlink_to(real_md)
            sym_store = root / "sym.store"
            sym_store.symlink_to(store)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(root)

            with self.assertRaises(EngineError):
                augmem.save_record(store, kind="bogus", slug="a", title="t", body="b", binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.save_record(store, kind="rule", slug="a", title="t", body="b", triggers="deploy", binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.save_record(store, kind="rule", slug="a", title="t", body="b", triggers=["ok,bad"], binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.save_record(store, kind="rule", slug="a", title="t", body="b", supersedes=True, binary="/bin/false")  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                augmem.match_records(store, "query", limit=0, binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.rate_record(store, 1, "invalid", binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.rate_record(store, True, "helpful", binary="/bin/false")  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                augmem.save_record(sym_store, kind="rule", slug="a", title="t", body="b", binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.save_record(sym_dir / "nested.store", kind="rule", slug="a", title="t", body="b", binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.import_markdown(store, sym_md, binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.import_markdown(store, root / "missing.md", binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.export_markdown(store, out=sym_md, binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.export_markdown(store, out=root, binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.init_shim(sym_dir, binary="/bin/false")
            with self.assertRaises(EngineError):
                augmem.init_shim(root, targets=[], binary="/bin/false")

            base_rec = {"id": 1, "kind": "rule", "slug": "s", "title": "t", "scope": "global", "body": "b"}
            for bad_patch in (
                {"created_at": "not-an-int"},
                {"created_at": True},
                {"supersedes": "bad"},
                {"feedback": ["not-a-dict"]},
                {"score": "not-a-dict"},
                {"triggers": "not-a-list"},
            ):
                with self.assertRaises(EngineError):
                    augmem.TypedRecord.from_dict({**base_rec, **bad_patch})

    def test_malformed_or_error_json_raises_engine_error(self):
        import augmem
        import augmem.client as client_mod
        from augmem import EngineError

        orig_run = client_mod._run
        try:
            with tempfile.TemporaryDirectory() as tmp:
                store = str(Path(tmp) / "err.store")
                for bad_out in ("", "not-json", "[1, 2]", '{"ok": false, "error": "boom"}', '{"ok": true}'):
                    client_mod._run = lambda b, a, e, out=bad_out: out
                    with self.assertRaises(EngineError):
                        augmem.list_records(store, binary="/bin/fake-augmem")
        finally:
            client_mod._run = orig_run


class TypedRecordsLiveBinaryE2E(unittest.TestCase):
    @unittest.skipUnless(_v040_binary(), "v0.4.0 augmem binary not configured via AUGMEM_BIN")
    def test_end_to_end_typed_records_import_export_and_shim(self):
        import augmem
        import hashlib

        bin_path = _v040_binary()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "v040.store"

            r1 = augmem.save_record(
                store,
                kind="rule",
                slug="deploy-lock",
                title="Acquire deploy lock before rollout",
                scope="project:sdk-e2e",
                triggers=["deploy", "deploy.lock"],
                body="Always acquire DEPLOY.lock before deploying.",
                binary=bin_path,
            )
            r2 = augmem.save_record(
                store,
                kind="rule",
                slug="deploy-lock",
                title="Acquire deploy lock with rollback receipt",
                scope="project:sdk-e2e",
                triggers=["deploy", "deploy.lock", "rollback"],
                supersedes=r1.id,
                body="Acquire DEPLOY.lock and write ROLLBACK.sh before rollout.",
                binary=bin_path,
            )
            self.assertEqual(r2.supersedes, r1.id)

            active = augmem.list_records(store, kind="rule", scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual([r.id for r in active], [r2.id])
            all_recs = augmem.list_records(
                store, kind="rule", scope="project:sdk-e2e", include_superseded=True, binary=bin_path
            )
            self.assertEqual(len(all_recs), 2)

            # B1 stopword-only query returns zero hits; discriminating token matches r2.
            stop_hits = augmem.match_records(store, "please help me check this now", scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual(stop_hits, [])
            real_hits = augmem.match_records(store, "check DEPLOY.lock rollback gate", scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual(len(real_hits), 1)
            self.assertEqual(real_hits[0].record.id, r2.id)

            before_score = r2.score["learnloop_score"]
            rated = augmem.rate_record(store, r2.id, "helpful", binary=bin_path)
            self.assertGreater(rated.score["learnloop_score"], before_score)

            # Deterministic Markdown import + idempotent repeat.
            md_in = root / "NOTES.md"
            md_in.write_text(
                "# Runbook Alpha\nVerify checksums before shipping.\n\n"
                "## Runbook Beta\nKeep staging isolated from live stores.\n",
                encoding="utf-8",
            )
            imp1 = augmem.import_markdown(store, md_in, kind="runbook", scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual(imp1["created"], 2)
            imp2 = augmem.import_markdown(store, md_in, kind="runbook", scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual(imp2["created"], 0)
            self.assertEqual(imp2["superseded"], 0)

            # Deterministic Markdown export (stdout + file mode, 2x byte-identical).
            md1 = augmem.export_markdown(store, scope="project:sdk-e2e", binary=bin_path)
            md2 = augmem.export_markdown(store, scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual(md1, md2)
            self.assertIn("Acquire deploy lock with rollback receipt", md1)
            out_file = root / "SNAPSHOT.md"
            exp_rep = augmem.export_markdown(store, out=out_file, scope="project:sdk-e2e", binary=bin_path)
            self.assertEqual(
                hashlib.sha256(out_file.read_bytes()).hexdigest(),
                exp_rep["sha256"],
            )

            # Compact bootstrap shim installation.
            shim_dir = root / "workspace"
            shim_dir.mkdir()
            shim_rep = augmem.init_shim(
                shim_dir,
                store=store,
                targets=["AGENTS.md", "CLAUDE.md", ".cursorrules"],
                binary=bin_path,
            )
            self.assertTrue(shim_rep.get("ok"))
            for name in ("AGENTS.md", "CLAUDE.md", ".cursorrules"):
                txt = (shim_dir / name).read_text(encoding="utf-8")
                self.assertLessEqual(len(txt.splitlines()), 12)
                self.assertIn("augmem --mcp", txt)


if __name__ == "__main__":
    unittest.main()
