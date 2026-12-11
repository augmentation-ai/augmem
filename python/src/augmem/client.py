"""Thin, dependency-free client over the engine's loopback HTTP/JSON wire.

The engine binds 127.0.0.1 only. This client never talks to any other host.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect, so a reply can never send the client to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


# One opener for every request: no redirects and no ambient proxy settings, so the loopback-only
# policy checked in Memory.__init__ is the host that is actually contacted.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


class EngineError(RuntimeError):
    """Raised when the engine returns an error or cannot be reached."""


_RETRY_AFTER_MIN_S = 0.05
_RETRY_AFTER_MAX_S = 10.0
_RETRY_AFTER_DEFAULT_S = 1.0


def _validate_search_k(k: Any) -> int:
    """Validate search top-k strictly as an integer >= 1 (matching engine v0.3.0)."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("k must be an integer >= 1")
    return k


def _clamp_retry_after(raw: Any) -> float:
    """Validate and clamp engine-supplied retry_after_s into [0.05, 10.0].

    Falls back to 1.0 on missing, boolean, non-numeric, non-finite (NaN/Inf),
    or negative values so a buggy engine reply cannot crash caller loops.
    A JSON integer beyond float range clamps like any other large or negative value.
    """
    if raw is None or isinstance(raw, bool):
        return _RETRY_AFTER_DEFAULT_S
    if isinstance(raw, int):
        raw = max(min(raw, int(_RETRY_AFTER_MAX_S)), -1)  # bound before float(): float(10**309) overflows
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return _RETRY_AFTER_DEFAULT_S
    if not math.isfinite(val) or val < 0.0:
        return _RETRY_AFTER_DEFAULT_S
    return min(max(val, _RETRY_AFTER_MIN_S), _RETRY_AFTER_MAX_S)


@dataclass
class Hit:
    id: int
    score: float
    text: str
    namespace: str = ""
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _find_binary() -> str:
    env = os.environ.get("AUGMEM_BIN")
    if env:
        return env
    for name in ("augmem", "augmem-engine"):
        found = shutil.which(name)
        if found:
            return found
    here = Path(__file__).resolve()
    for parent in here.parents:
        for name in ("augmem",):
            cand = parent / "target" / "release" / name
            if cand.exists():
                return str(cand)
    raise EngineError(
        "engine binary not found: build it with scripts/build.sh or set AUGMEM_BIN"
    )


def default_engine_env(models_dir: Optional[str] = None) -> Dict[str, str]:
    """Environment for the nomic in-process encoder, from AUGMEM_MODELS or ./models."""
    root = Path(models_dir or os.environ.get("AUGMEM_MODELS", "models")).resolve()
    nomic = root / "nomic-embed-text-v1.5"
    return {
        "AUGMEM_MODELS": str(root),
        "AUGMEM_ENCODER": "nomic",
        "AUGMEM_TEXT_RECIPE": "nomic",
        "AUGMEM_NOMIC_TRANSPORT": "inprocess",
        "AUGMEM_MODEL_PATH": str(nomic / "model.safetensors"),
        "AUGMEM_TOKENIZER_PATH": str(nomic / "tokenizer.json"),
    }


BOOTSTRAP_NAMESPACE = "augmem/meta"
_CLASSES = "# augmem default: every namespace is ambient\n"


def _run(binary: str, args: List[str], env: Dict[str, str]) -> str:
    out = subprocess.run([binary, *args], env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise EngineError(f"{' '.join(args[:1])} failed: {out.stderr[-2000:]}")
    return out.stdout


def _valid_profile(profile: Path, pin_file: Path) -> bool:
    """Return True only when both nomic-profile.json and its 64-hex BLAKE3 pin are intact."""
    if not (profile.exists() and pin_file.exists()):
        return False
    try:
        pin = pin_file.read_text(encoding="utf-8").strip()
        if len(pin) != 64 or any(c not in "0123456789abcdefABCDEF" for c in pin):
            return False
        parsed = json.loads(profile.read_text(encoding="utf-8"))
        return isinstance(parsed, dict) and bool(parsed)
    except (OSError, ValueError):
        return False


def _ensure_profile(binary: str, env: Dict[str, str], meta: Path) -> Dict[str, str]:
    """Write (once, atomically) the Nomic compatibility profile for the local weights."""
    profile = meta / "nomic-profile.json"
    pin_file = meta / "nomic-profile.blake3"
    if not _valid_profile(profile, pin_file):
        tmp_profile = meta / f".nomic-profile.{os.getpid()}.tmp"
        tmp_pin = meta / f".nomic-profile.blake3.{os.getpid()}.tmp"
        try:
            try:
                out = _run(binary, ["nomic-profile", "--out", str(tmp_profile)], env).strip().splitlines()
            except EngineError as exc:
                model_path = env.get("AUGMEM_MODEL_PATH", "")
                tok_path = env.get("AUGMEM_TOKENIZER_PATH", "")
                missing = [p for p in (model_path, tok_path) if p and not Path(p).is_file()]
                if missing:
                    models_root = env.get("AUGMEM_MODELS", "models")
                    raise EngineError(
                        f"Embedding models not found in {models_root} (missing: {missing[0]}). "
                        f"Run scripts/fetch-models.sh or pass models_dir=PATH."
                    ) from exc
                raise
            if not out:
                raise EngineError("nomic-profile produced no BLAKE3 pin")
            pin = out[-1].strip()
            tmp_pin.write_text(pin + "\n", encoding="utf-8")
            os.replace(tmp_profile, profile)
            os.replace(tmp_pin, pin_file)
        finally:
            for leftover in (tmp_profile, tmp_pin):
                try:
                    if leftover.exists():
                        leftover.unlink()
                except OSError:
                    pass
    return {
        "AUGMEM_NOMIC_COMPATIBILITY": str(profile),
        "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": pin_file.read_text(encoding="utf-8").strip(),
    }


def _harden_store_perms(path: Path) -> None:
    """Set 0700 on store directories/subdirs and 0600 on regular files without following symlinks."""
    if os.name != "posix" or not path.exists() or path.is_symlink():
        return
    if path.is_dir():
        os.chmod(path, 0o700)
        for root, dirs, files in os.walk(path, followlinks=False):
            root_p = Path(root)
            for d in dirs:
                dp = root_p / d
                if not dp.is_symlink():
                    os.chmod(dp, 0o700)
            for f in files:
                fp = root_p / f
                if not fp.is_symlink():
                    os.chmod(fp, 0o600)
    else:
        os.chmod(path, 0o600)


def _bootstrap_store(binary: str, env: Dict[str, str], store: Path, meta: Path) -> None:
    """Atomically seed and encode a brand-new store so an interrupted setup leaves no broken DB."""
    store.parent.mkdir(parents=True, exist_ok=True)
    conf = meta / "classes.conf"
    conf.write_text(_CLASSES, encoding="utf-8")
    seed = meta / "seed.jsonl"
    seed.write_text(
        json.dumps({
            "id": 1, "namespace": BOOTSTRAP_NAMESPACE, "content": "augmem store initialised",
            "importance": 0.0, "actor": "system:augmem", "source": "augmem-bootstrap",
        }) + "\n",
        encoding="utf-8",
    )
    # Clean any stale staging files or directories left by a prior hard-killed first setup.
    for stale in store.parent.glob(f".{store.name}.bootstrap*.tmp"):
        try:
            if stale.is_dir() and not stale.is_symlink():
                shutil.rmtree(stale)
            else:
                stale.unlink()
        except OSError:
            pass
    tmp_store = store.parent / f".{store.name}.bootstrap.{os.getpid()}.tmp"
    try:
        _run(binary, ["ingest", "--from", str(seed), "--store", str(tmp_store), "--conf", str(conf)], env)
        _run(binary, ["encode", "--store", str(tmp_store)], env)
        _harden_store_perms(tmp_store)
        os.replace(tmp_store, store)
    except BaseException:
        try:
            if tmp_store.exists():
                if tmp_store.is_dir() and not tmp_store.is_symlink():
                    shutil.rmtree(tmp_store)
                else:
                    tmp_store.unlink()
        except OSError:
            pass
        raise


def _assert_loopback_host(hostname: Optional[str], port: Optional[int]) -> None:
    """Verify hostname is a numeric loopback IP, or 'localhost' resolving exclusively to loopback."""
    if not hostname:
        raise EngineError("augmem only talks to a loopback engine")
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        if hostname.lower() != "localhost":
            raise EngineError("augmem only talks to a loopback engine")
        try:
            infos = socket.getaddrinfo(hostname, port or 80, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise EngineError(f"augmem failed to resolve localhost: {exc}") from None
        if not infos:
            raise EngineError("augmem localhost resolved to no addresses")
        for info in infos:
            addr = info[4][0].split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                raise EngineError("augmem localhost resolved to invalid IP") from None
            if not resolved_ip.is_loopback:
                raise EngineError("augmem refused non-loopback address resolved for localhost")
        return
    if not ip.is_loopback:
        raise EngineError("augmem only talks to a loopback engine")


def _load_auth_token(
    auth_token: Optional[str],
    auth_token_file: Optional[str],
) -> Optional[str]:
    """Load optional HTTP bearer token from explicit arg, file, or environment."""
    if auth_token is not None:
        tok = auth_token.rstrip("\r\n")
        if not tok:
            raise EngineError("augmem auth_token must not be empty")
        return tok
    token_path = auth_token_file or os.environ.get("AUGMEM_AUTH_TOKEN_FILE")
    if token_path:
        p = Path(token_path)
        if p.is_symlink():
            raise EngineError("augmem refuses to read auth_token_file from a symlink")
        try:
            tok = p.read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise EngineError(f"augmem failed to read auth_token_file: {exc}") from None
        if not tok:
            raise EngineError("augmem auth_token_file is empty")
        return tok
    env_tok = os.environ.get("AUGMEM_AUTH_TOKEN")
    if env_tok is not None:
        tok = env_tok.rstrip("\r\n")
        if not tok:
            raise EngineError("AUGMEM_AUTH_TOKEN is set but empty")
        return tok
    return None


class Memory:
    """A handle on one local memory store.

    Memory(store=PATH) starts a private engine process on a free loopback port.
    Memory(url="http://127.0.0.1:7500") connects to an engine you already run.
    Pass auth_token=... or auth_token_file=... (or set AUGMEM_AUTH_TOKEN /
    AUGMEM_AUTH_TOKEN_FILE) to send an HTTP Authorization: Bearer token.
    """

    def __init__(
        self,
        store: Optional[str] = None,
        url: Optional[str] = None,
        models_dir: Optional[str] = None,
        binary: Optional[str] = None,
        startup_timeout: float = 120.0,
        extra_env: Optional[Dict[str, str]] = None,
        auth_token: Optional[str] = None,
        auth_token_file: Optional[str] = None,
    ) -> None:
        self._proc: Optional[subprocess.Popen] = None
        self._stderr = None
        self._auth_token: Optional[str] = _load_auth_token(auth_token, auth_token_file)
        if url:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme not in ("http", "https"):
                raise EngineError("augmem only talks to an http(s) engine URL")
            _assert_loopback_host(parsed.hostname, parsed.port)
            self.url = url.rstrip("/")
        else:
            if not store:
                raise EngineError("pass store=PATH (new engine) or url=... (existing engine)")
            binary = binary or _find_binary()
            env = dict(os.environ)
            env.update(default_engine_env(models_dir))
            env.update(extra_env or {})
            store_path = Path(store).resolve()
            meta = Path(str(store_path) + ".augmem")
            meta.mkdir(parents=True, exist_ok=True)
            env.update(_ensure_profile(binary, env, meta))
            if not store_path.exists() or store_path.stat().st_size == 0:
                _bootstrap_store(binary, env, store_path, meta)
            port = _free_port()
            # stderr goes to a temp file, not a pipe, so a chatty engine can never block on a full pipe
            self._stderr = tempfile.TemporaryFile()
            cmd = [binary, "start", "--store", str(store_path), "--port", str(port)]
            if auth_token_file:
                cmd.extend(["--auth-token-file", str(auth_token_file)])
            elif self._auth_token is not None and not env.get("AUGMEM_AUTH_TOKEN_FILE"):
                env["AUGMEM_AUTH_TOKEN"] = self._auth_token
            self._proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=self._stderr,
            )
            self.url = f"http://127.0.0.1:{port}"
        self._wait_ready(startup_timeout)

    # -- lifecycle -----------------------------------------------------------
    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        if self._stderr is not None:
            self._stderr.close()
            self._stderr = None

    def __enter__(self) -> "Memory":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def __del__(self) -> None:  # best effort
        try:
            self.close()
        except Exception:
            pass

    # -- wire ----------------------------------------------------------------
    def _request(self, method: str, path: str, body: Optional[dict] = None, timeout: float = 120.0) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self._auth_token is not None:
            req.add_header("Authorization", f"Bearer {self._auth_token}")
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            try:
                raw = e.read()
            finally:
                e.close()
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = raw.decode(errors="replace")
            if isinstance(payload, dict) and payload.get("retryable"):
                return payload
            raise EngineError(f"{method} {path} -> HTTP {e.code}: {payload}") from None
        except (urllib.error.URLError, ConnectionError, socket.timeout) as e:
            raise EngineError(f"engine unreachable at {self.url}: {e}") from None
        return json.loads(raw) if raw else None

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._proc and self._proc.poll() is not None:
                err = ""
                if self._stderr is not None:
                    self._stderr.seek(0)
                    err = self._stderr.read().decode(errors="replace")
                raise EngineError(f"engine exited early: {err[-2000:]}")
            try:
                if (self._request("GET", "/alive", timeout=2) or {}).get("alive"):
                    return
            except EngineError:
                pass
            time.sleep(0.25)
        raise EngineError("engine did not become ready in time")

    # -- public API ----------------------------------------------------------
    def store(self, text: str, namespace: str = "default", actor: Optional[str] = None,
              retries: int = 60) -> Dict[str, Any]:
        """Save one memory. Returns the engine's save receipt (includes the node id)."""
        body: Dict[str, Any] = {"namespace": namespace, "content": text}
        if actor:
            body["actor"] = actor
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 1:
            raise ValueError("retries must be an integer >= 1")
        out: Any = None
        for attempt in range(retries):
            out = self._request("POST", "/save", body)
            if isinstance(out, dict) and out.get("retryable") and not out.get("saved"):
                if attempt + 1 < retries:  # no sleep after the last attempt
                    time.sleep(_clamp_retry_after(out.get("retry_after_s", _RETRY_AFTER_DEFAULT_S)))
                continue
            return out
        raise EngineError(f"save did not complete: {out}")

    def search(self, query: str, k: int = 5, namespace: Optional[str] = None) -> List[Hit]:
        """Hybrid (BM25 + dense) search. Returns the top-k hits with their text."""
        k = _validate_search_k(k)
        q = urllib.parse.urlencode({"q": query, "k": k + 1})
        rows = self._request("GET", f"/query?{q}") or []
        if isinstance(rows, dict):  # a retryable error reply (e.g. warming_up), not a result list
            raise EngineError(f"search not available yet: {rows.get('reason') or rows.get('error') or rows}")
        hits: List[Hit] = []
        for row in rows:
            node_id, score = (row[0], row[1]) if isinstance(row, list) else (row.get("id"), row.get("score", 0.0))
            node = self.retrieve(int(node_id)) or {}
            ns = node.get("namespace", "")
            if ns == BOOTSTRAP_NAMESPACE or (namespace and not ns.startswith(namespace)):
                continue
            hits.append(Hit(id=int(node_id), score=float(score), text=node.get("content", ""),
                            namespace=ns, raw=node))
            if len(hits) == k:
                break
        return hits

    def retrieve(self, node_id: int) -> Dict[str, Any]:
        """Fetch one stored record by id."""
        return self._request("GET", f"/node/{int(node_id)}")

    def context(self, query: str, k: int = 8) -> Any:
        """Model-ready, source-cited context block for a question (POST /context)."""
        return self._request("POST", "/context", {"q": query, "k": k})

    def health(self) -> Any:
        return self._request("GET", "/health")
