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


if __name__ == "__main__":
    unittest.main()
