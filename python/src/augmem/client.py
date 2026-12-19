"""Thin, dependency-free client over the engine's loopback HTTP/JSON wire.

The engine binds 127.0.0.1 only. This client never talks to any other host.
"""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import json
import math
import os
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union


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


class _InvalidArgument(EngineError, ValueError):
    """Preserve both SDK argument-validation exception contracts."""


class _EngineUnavailable(EngineError):
    """The loopback service has not accepted a connection yet."""


def _validate_startup_timeout(startup_timeout: float) -> float:
    if isinstance(startup_timeout, bool) or not isinstance(startup_timeout, (int, float)):
        raise ValueError("startup_timeout must be a finite positive number")
    val = float(startup_timeout)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("startup_timeout must be > 0")
    return val


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise EngineError("engine startup timed out")
    return remaining


@contextmanager
def _store_lock(meta: Path, deadline: float):
    # Keep the file: unlinking after unlock permits two different inodes to
    # serve as the lock. The kernel releases this lock when a process exits.
    with (meta / "bootstrap.lock").open("a+b") as lock:
        while True:
            _remaining(deadline)
            try:
                if os.name == "nt":
                    import msvcrt
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise
                time.sleep(min(.05, _remaining(deadline)))
        yield


def _validate_search_k(k: Any) -> int:
    """Validate search top-k strictly as an integer >= 1 (matching engine v0.3.0)."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise _InvalidArgument("k must be an integer >= 1")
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


def _optional_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


class _HybridMapping(Mapping[str, Any]):
    """Read-only Mapping mixin so SDK objects support both attribute and dict access."""

    def _mapping_view(self) -> Dict[str, Any]:
        raise NotImplementedError

    def __getitem__(self, key: str) -> Any:
        return self._mapping_view()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._mapping_view())

    def __len__(self) -> int:
        return len(self._mapping_view())

    def to_dict(self) -> Dict[str, Any]:
        return dict(self._mapping_view())


@dataclass(eq=False)
class Hit(_HybridMapping):
    id: int
    score: float
    text: str
    namespace: str = ""
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    def _mapping_view(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "score": self.score,
            "text": self.text,
            "namespace": self.namespace,
        }


@dataclass(eq=False)
class Receipt(_HybridMapping):
    """Write receipt returned by Memory.store(); supports attribute and dict access."""

    id: Optional[int]
    saved: bool = False
    namespace: str = ""
    queryable: Optional[bool] = None
    commit_stamp: Optional[int] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_payload(cls, payload: Any, namespace: str = "") -> "Receipt":
        if not isinstance(payload, Mapping):
            raise EngineError(f"unexpected save receipt payload: {type(payload).__name__}")
        raw = dict(payload)
        raw_ns = raw.get("namespace")
        resolved_ns = (
            raw_ns
            if isinstance(raw_ns, str) and raw_ns
            else (namespace if isinstance(namespace, str) else "")
        )
        q_val = raw.get("queryable")
        return cls(
            id=_optional_int(raw.get("id")),
            saved=bool(raw.get("saved", False)),
            namespace=resolved_ns,
            queryable=bool(q_val) if isinstance(q_val, bool) else None,
            commit_stamp=_optional_int(raw.get("commit_stamp")),
            raw=raw,
        )

    def _mapping_view(self) -> Dict[str, Any]:
        view = dict(self.raw)
        if "id" not in view and self.id is not None:
            view["id"] = self.id
        if "saved" not in view:
            view["saved"] = self.saved
        if "namespace" not in view and self.namespace:
            view["namespace"] = self.namespace
        return view


@dataclass(eq=False)
class Record(_HybridMapping):
    """Stored record returned by Memory.retrieve(); concise repr with full dict/raw access."""

    id: int
    text: str
    content: str = field(default="", repr=False)
    namespace: str = ""
    title: str = ""
    actor: str = ""
    created_at: Optional[int] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.content and self.text:
            self.content = self.text
        elif not self.text and self.content:
            self.text = self.content

    @classmethod
    def from_payload(cls, payload: Any, fallback_id: Optional[int] = None) -> "Record":
        if not isinstance(payload, Mapping):
            raise EngineError(f"unexpected retrieve record payload: {type(payload).__name__}")
        raw = dict(payload)
        rec_id = _optional_int(raw.get("id"))
        if rec_id is None:
            if fallback_id is None or isinstance(fallback_id, bool):
                raise EngineError("retrieve record payload missing integer id")
            rec_id = int(fallback_id)
        raw_content = raw.get("content")
        raw_text = raw.get("text")
        body = (
            raw_content
            if isinstance(raw_content, str)
            else (raw_text if isinstance(raw_text, str) else "")
        )
        raw_ns = raw.get("namespace")
        raw_title = raw.get("title")
        raw_actor = raw.get("actor")
        return cls(
            id=rec_id,
            text=body,
            content=body,
            namespace=raw_ns if isinstance(raw_ns, str) else "",
            title=raw_title if isinstance(raw_title, str) else "",
            actor=raw_actor if isinstance(raw_actor, str) else "",
            created_at=_optional_int(raw.get("created_at")),
            raw=raw,
        )

    def _mapping_view(self) -> Dict[str, Any]:
        view = dict(self.raw)
        view.setdefault("id", self.id)
        view.setdefault("content", self.content)
        view.setdefault("text", self.text)
        view.setdefault("namespace", self.namespace)
        if "created_at" not in view and self.created_at is not None:
            view["created_at"] = self.created_at
        return view


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _find_binary() -> str:
    env = os.environ.get("AUGMEM_BIN")
    if env:
        return env
    exe_name = "augmem.exe" if os.name == "nt" else "augmem"
    bundled = Path(__file__).resolve().parent / "bin" / exe_name
    if bundled.is_file() and (os.name == "nt" or os.access(bundled, os.X_OK)):
        return str(bundled)
    for name in ("augmem", "augmem-engine"):
        found = shutil.which(name)
        if found:
            return found
    venv_bin = Path(sys.prefix) / ("Scripts/augmem.exe" if os.name == "nt" else "bin/augmem")
    if venv_bin.is_file() and os.access(venv_bin, os.X_OK):
        return str(venv_bin)
    here = Path(__file__).resolve()
    for parent in here.parents:
        cand = parent / "target" / "release" / exe_name
        if cand.exists():
            return str(cand)
    raise EngineError(
        "engine binary not found: build it with scripts/build.sh or set AUGMEM_BIN"
    )


def _supports_port_file(binary: str) -> bool:
    """Return True if the engine CLI advertises --port-file support."""
    resolved = binary if Path(binary).is_file() else shutil.which(binary)
    if not resolved:
        return False
    try:
        out = subprocess.run(
            [resolved, "--help"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        return False
    combined = (out.stdout or "") + "\n" + (out.stderr or "")
    return "--port-file" in combined


def default_engine_env(models_dir: Optional[str] = None) -> Dict[str, str]:
    """Environment for the nomic in-process encoder, from AUGMEM_MODELS or ./models."""
    root = Path(models_dir or os.environ.get("AUGMEM_MODELS", "models")).resolve()
    nomic = root / "nomic-embed-text-v1.5"
    defaults = {
        "AUGMEM_MODELS": str(root),
        "AUGMEM_ENCODER": "nomic",
        "AUGMEM_TEXT_RECIPE": "nomic",
        "AUGMEM_NOMIC_TRANSPORT": "inprocess",
        "AUGMEM_MODEL_PATH": str(nomic / "model.safetensors"),
        "AUGMEM_TOKENIZER_PATH": str(nomic / "tokenizer.json"),
    }
    for key in defaults:
        if key in os.environ and not (key == "AUGMEM_MODELS" and models_dir):
            defaults[key] = os.environ[key]
    return defaults



BOOTSTRAP_NAMESPACE = "augmem/meta"
_CLASSES = "# augmem default: every namespace is ambient\n"


def _run(binary: str, args: List[str], env: Dict[str, str], deadline: Optional[float] = None) -> str:
    try:
        out = subprocess.run([binary, *args], env=env, capture_output=True, text=True,
                             timeout=None if deadline is None else _remaining(deadline))
    except subprocess.TimeoutExpired as exc:
        raise EngineError(f"engine startup timed out in {args[0]}") from exc
    if out.returncode != 0:
        # Older engines print the top-level usage for an unknown subcommand. A typed
        # operation that the engine recognizes keeps its own diagnostic.
        cmd = ""
        if args[:2] == ["init", "--shim"] and out.stderr.startswith("augmem init: requires --client "):
            cmd = "init --shim"
        elif args[0] in ("record", "import-md", "export-md"):
            usage = out.stderr.splitlines()
            if usage and usage[0].startswith("augmem ") and "USAGE:" in usage:
                if not any(line.split()[:2] == ["augmem", args[0]] for line in usage):
                    cmd = " ".join(args[:2]) if args[0] == "record" else args[0]
        if cmd:
            raise EngineError(f"this augmem engine does not support {cmd}; typed records need an engine "
                              f"that provides the augmem {cmd} command (see https://augmentationai.com/download/)")
        raise EngineError(f"{' '.join(args[:1])} failed: {out.stderr[-2000:]}")
    return out.stdout


def _call_run(
    binary: str,
    args: List[str],
    env: Dict[str, str],
    deadline: Optional[float],
) -> str:
    if deadline is None:
        return _run(binary, args, env)
    return _run(binary, args, env, deadline=deadline)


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


def _ensure_profile(binary: str, env: Dict[str, str], meta: Path, deadline: Optional[float] = None) -> Dict[str, str]:
    """Write (once, atomically) the Nomic compatibility profile for the local weights."""
    profile = meta / "nomic-profile.json"
    pin_file = meta / "nomic-profile.blake3"
    version_file = meta / "nomic-profile.version"
    version = _call_run(binary, ["--version"], env, deadline=deadline).strip()
    if not version:
        raise EngineError("cannot determine engine version for Nomic profile")
    try:
        cached = version_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        cached = None
    if version != cached or not _valid_profile(profile, pin_file):
        with tempfile.TemporaryDirectory(prefix=".profile-", dir=meta) as stage:
            tmp_profile = Path(stage) / "profile.json"
            tmp_pin = Path(stage) / "profile.blake3"
            try:
                out = _call_run(binary, ["nomic-profile", "--out", str(tmp_profile)], env, deadline=deadline).strip().splitlines()
            except EngineError as exc:
                if deadline is not None:
                    _remaining(deadline)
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
            if len(pin) != 64 or any(c not in "0123456789abcdefABCDEF" for c in pin):
                raise EngineError("nomic-profile produced an invalid BLAKE3 pin")
            tmp_pin.write_text(pin + "\n", encoding="utf-8")
            tmp_version = Path(stage) / "version"
            tmp_version.write_text(version + "\n", encoding="utf-8")
            version_file.unlink(missing_ok=True)
            pin_file.unlink(missing_ok=True)
            os.replace(tmp_profile, profile)
            os.replace(tmp_pin, pin_file)
            os.replace(tmp_version, version_file)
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


def _bootstrap_store(binary: str, env: Dict[str, str], store: Path, meta: Path, deadline: Optional[float] = None) -> None:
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
    with tempfile.TemporaryDirectory(dir=store.parent, prefix=f".{store.name}.bootstrap.") as stage:
        tmp_store = Path(stage) / "store"
        _call_run(binary, ["ingest", "--from", str(seed), "--store", str(tmp_store), "--conf", str(conf)], env, deadline=deadline)
        _call_run(binary, ["encode", "--store", str(tmp_store)], env, deadline=deadline)
        _harden_store_perms(tmp_store)
        if deadline is not None:
            _remaining(deadline)
        os.replace(tmp_store, store)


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


def create_auth_token_file(
    path: Union[str, os.PathLike[str]],
    token: Optional[str] = None,
    *,
    overwrite: bool = False,
) -> Path:
    """Create a 0600 regular bearer-token file without following symlinks."""
    dest = Path(path)
    if dest.is_symlink():
        raise EngineError(f"augmem refuses to write auth_token_file to a symlink: {dest}")
    if token is None:
        secret_tok = secrets.token_urlsafe(32)
    else:
        if not isinstance(token, str) or not token.strip() or "\n" in token or "\r" in token or "\x00" in token:
            raise EngineError("augmem auth token must be a single-line non-empty string")
        secret_tok = token.strip()
    dest.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    payload = (secret_tok + "\n").encode("utf-8")
    if not overwrite:
        try:
            fd = os.open(dest, flags, 0o600)
        except FileExistsError as exc:
            raise EngineError(f"auth token file already exists: {dest}") from exc
        except OSError as exc:
            raise EngineError(f"failed to create auth token file {dest}: {exc}") from exc
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        return dest
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp_path, flags, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    if dest.is_symlink():
        tmp_path.unlink(missing_ok=True)
        raise EngineError(f"augmem refuses to write auth_token_file to a symlink: {dest}")
    os.replace(tmp_path, dest)
    return dest


def _load_auth_token(
    auth_token: Optional[str],
    auth_token_file: Optional[str],
    *,
    strict_token_perms: Optional[bool] = None,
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
            st = p.lstat()
        except OSError as exc:
            raise EngineError(f"augmem failed to read auth_token_file: {exc}") from None
        if not stat.S_ISREG(st.st_mode):
            raise EngineError("augmem refuses to read auth_token_file from a non-regular file")
        strict = (
            strict_token_perms
            if strict_token_perms is not None
            else os.environ.get("AUGMEM_STRICT_TOKEN_PERMS", "").strip() == "1"
        )
        if strict and os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise EngineError(
                "augmem refuses to read auth_token_file with group/world permissions (expected 0600)"
            )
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
        strict_token_perms: Optional[bool] = None,
    ) -> None:
        deadline = time.monotonic() + _validate_startup_timeout(startup_timeout)
        self._proc: Optional[subprocess.Popen] = None
        self._stderr = None
        self._auth_token: Optional[str] = _load_auth_token(
            auth_token, auth_token_file, strict_token_perms=strict_token_perms
        )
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
            env.update(default_engine_env(models_dir or (extra_env or {}).get("AUGMEM_MODELS")))
            env.update(extra_env or {})
            store_path = Path(store).resolve()
            meta = Path(str(store_path) + ".augmem")
            meta.mkdir(parents=True, exist_ok=True)
            with _store_lock(meta, deadline):
                profile_keys = ("AUGMEM_NOMIC_COMPATIBILITY", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3")
                provided = [key in env for key in profile_keys]
                if any(provided) and not all(provided):
                    raise EngineError("set both Nomic compatibility profile and BLAKE3 pin")
                if not all(provided):
                    env.update(_ensure_profile(binary, env, meta, deadline=deadline))
                if not store_path.exists() or store_path.stat().st_size == 0:
                    _bootstrap_store(binary, env, store_path, meta, deadline=deadline)
            _remaining(deadline)
            use_port_file = _supports_port_file(binary)
            # stderr goes to a temp file, not a pipe, so a chatty engine can never block on a full pipe
            self._stderr = tempfile.TemporaryFile()
            port_dir: Optional[tempfile.TemporaryDirectory[str]] = None
            port_file: Optional[Path] = None
            if use_port_file:
                port_dir = tempfile.TemporaryDirectory(prefix="augmem-port-")
                port_file = Path(port_dir.name) / "engine.port"
                port = 0
                cmd = [
                    binary,
                    "start",
                    "--store",
                    str(store_path),
                    "--port",
                    "0",
                    "--port-file",
                    str(port_file),
                ]
            else:
                port = _free_port()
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
            if port_file is not None:
                try:
                    bound_port = 0
                    while _remaining(deadline) > 0:
                        if self._proc.poll() is not None:
                            self._stderr.seek(0)
                            err_tail = self._stderr.read().decode("utf-8", errors="replace")[-2000:]
                            raise EngineError(f"augmem engine exited during startup: {err_tail}")
                        if port_file.is_file() and not port_file.is_symlink():
                            raw_port = port_file.read_text(encoding="utf-8").strip()
                            if raw_port.isdigit():
                                candidate = int(raw_port)
                                if 1 <= candidate <= 65535:
                                    bound_port = candidate
                                    break
                        time.sleep(min(0.02, max(0.001, _remaining(deadline))))
                    if bound_port == 0:
                        raise EngineError("augmem engine timed out writing --port-file")
                    port = bound_port
                except Exception:
                    self.close()
                    raise
                finally:
                    if port_dir is not None:
                        port_dir.cleanup()
            self.url = f"http://127.0.0.1:{port}"
        try:
            self._wait_ready(deadline)
        except BaseException:
            if self._proc and self._proc.poll() is None:
                self._proc.kill()
                self._proc.wait()
            self.close()
            raise

    # -- lifecycle -----------------------------------------------------------
    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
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
            raise _EngineUnavailable(f"engine unreachable at {self.url}: {e}") from None
        return json.loads(raw) if raw else None

    def _wait_ready(self, deadline: float) -> None:
        while True:
            remaining = _remaining(deadline)
            if self._proc and self._proc.poll() is not None:
                err = ""
                if self._stderr is not None:
                    self._stderr.seek(0)
                    err = self._stderr.read().decode(errors="replace")
                raise EngineError(f"engine exited early: {err[-2000:]}")
            try:
                if (self._request("GET", "/alive", timeout=min(2, remaining)) or {}).get("alive"):
                    return
            except _EngineUnavailable:
                pass
            time.sleep(min(.25, _remaining(deadline)))

    # -- public API ----------------------------------------------------------
    def store(self, text: str, namespace: str = "default", actor: Optional[str] = None,
              retries: int = 60) -> Receipt:
        """Save one memory. Returns a Receipt supporting both attribute and dict access."""
        if isinstance(retries, bool) or not isinstance(retries, int) or retries <= 0:
            raise _InvalidArgument("retries must be an integer >= 1")
        body: Dict[str, Any] = {"namespace": namespace, "content": text}
        if actor:
            body["actor"] = actor
        out: Any = None
        for attempt in range(retries):
            out = self._request("POST", "/save", body)
            if isinstance(out, dict) and out.get("retryable") and not out.get("saved"):
                if attempt + 1 < retries:
                    time.sleep(_clamp_retry_after(out.get("retry_after_s")))
                continue
            return Receipt.from_payload(out, namespace=namespace)
        raise EngineError(f"save did not complete: {out}")

    @staticmethod
    def _normalize_ns_prefix(namespace: Optional[str]) -> Optional[str]:
        if namespace is None:
            return None
        if not isinstance(namespace, str):
            raise EngineError("augmem namespace must be a string")
        cleaned = namespace.strip().rstrip("/")
        return cleaned or None

    @staticmethod
    def _normalize_project_param(project_id: Optional[str]) -> Optional[str]:
        if project_id is None:
            return None
        if not isinstance(project_id, str):
            raise EngineError("augmem project_id must be a string")
        cleaned = project_id.strip()
        if cleaned[:8].lower() == "project:":
            cleaned = cleaned[8:].strip()
        if not cleaned or cleaned.lower() == "global":
            return None
        return cleaned

    def search(
        self,
        query: str,
        k: int = 5,
        namespace: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> List[Hit]:
        """Hybrid (BM25 + dense) search. Returns the top-k hits with their text."""
        k = _validate_search_k(k)
        ns_prefix = self._normalize_ns_prefix(namespace)
        proj = self._normalize_project_param(project_id)
        params: Dict[str, Any] = {"q": query, "k": k + 1}
        if ns_prefix is not None:
            params["ns"] = ns_prefix
        if proj is not None:
            params["project"] = proj
        q = urllib.parse.urlencode(params)
        rows = self._request("GET", f"/query?{q}") or []
        if isinstance(rows, dict):
            reason = rows.get("reason") or rows.get("error") or rows
            raise EngineError(f"search not available yet: {reason}")
        hits: List[Hit] = []
        for row in rows:
            node_id, score = (row[0], row[1]) if isinstance(row, list) else (row.get("id"), row.get("score", 0.0))
            node = self.retrieve(int(node_id))
            if node is None:
                continue
            ns = node.namespace
            if ns == BOOTSTRAP_NAMESPACE:
                continue
            if ns_prefix is not None and not (ns == ns_prefix or ns.startswith(ns_prefix + "/")):
                continue
            raw_node = node.raw if isinstance(node, Record) else dict(node)
            hits.append(Hit(id=int(node_id), score=float(score), text=node.text,
                            namespace=ns, raw=raw_node))
            if len(hits) == k:
                break
        return hits

    def retrieve(self, node_id: int) -> Optional[Record]:
        """Fetch one stored record by id as a Record (attribute + dict hybrid)."""
        if isinstance(node_id, bool):
            raise EngineError("augmem node_id must be an integer")
        nid = int(node_id)
        out = self._request("GET", f"/node/{nid}")
        if out is None:
            return None
        return Record.from_payload(out, fallback_id=nid)

    def context(
        self,
        query: str,
        k: int = 8,
        namespace: Optional[str] = None,
        project_id: Optional[str] = None,
        render: Optional[str] = None,
    ) -> Any:
        """Model-ready, source-cited context block for a question (GET /context)."""
        k = _validate_search_k(k)
        ns_prefix = self._normalize_ns_prefix(namespace)
        proj = self._normalize_project_param(project_id)
        params: Dict[str, Any] = {"q": query, "k": k}
        if ns_prefix is not None:
            params["ns"] = ns_prefix
        if proj is not None:
            params["project"] = proj
        if render is not None:
            if render not in ("v2", "v3"):
                raise EngineError("augmem render must be 'v2' or 'v3'")
            params["render"] = render
        q = urllib.parse.urlencode(params)
        return self._request("GET", f"/context?{q}")

    def health(self) -> Any:
        return self._request("GET", "/health")


# -- Native typed records, compact shims & Markdown import/export -----

TYPED_KINDS = ("rule", "skill", "decision", "project", "runbook")
FEEDBACK_OUTCOMES = ("helpful", "harmful", "used")


class AsyncMemory:
    """Async wrapper over :class:`Memory` using ``asyncio.to_thread``."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._args = args
        self._kwargs = kwargs
        self._mem: Optional[Memory] = None
        self._open_lock: Optional[asyncio.Lock] = None

    @classmethod
    async def connect(cls, *args: Any, **kwargs: Any) -> "AsyncMemory":
        client = cls(*args, **kwargs)
        await client.open()
        return client

    async def open(self) -> "AsyncMemory":
        if self._mem is not None:
            return self
        if self._open_lock is None:
            self._open_lock = asyncio.Lock()
        async with self._open_lock:
            if self._mem is None:
                self._mem = await asyncio.to_thread(Memory, *self._args, **self._kwargs)
        return self

    async def _ensure_open(self) -> Memory:
        await self.open()
        if self._mem is None:
            raise EngineError("AsyncMemory failed to initialize underlying Memory client")
        return self._mem

    @property
    def url(self) -> str:
        if self._mem is None:
            raise EngineError("AsyncMemory is not opened yet; await open() or use async with")
        return self._mem.url

    async def store(
        self,
        text: str,
        namespace: str = "default",
        actor: Optional[str] = None,
        retries: int = 60,
    ) -> Receipt:
        mem = await self._ensure_open()
        return await asyncio.to_thread(mem.store, text, namespace=namespace, actor=actor, retries=retries)

    async def search(
        self,
        query: str,
        k: int = 5,
        namespace: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> List[Hit]:
        mem = await self._ensure_open()
        return await asyncio.to_thread(
            mem.search, query, k=k, namespace=namespace, project_id=project_id
        )

    async def retrieve(self, node_id: int) -> Optional[Record]:
        mem = await self._ensure_open()
        return await asyncio.to_thread(mem.retrieve, node_id)

    async def context(
        self,
        query: str,
        k: int = 8,
        namespace: Optional[str] = None,
        project_id: Optional[str] = None,
        render: Optional[str] = None,
    ) -> Any:
        mem = await self._ensure_open()
        return await asyncio.to_thread(
            mem.context, query, k=k, namespace=namespace, project_id=project_id, render=render
        )

    async def health(self) -> Any:
        mem = await self._ensure_open()
        return await asyncio.to_thread(mem.health)

    async def close(self) -> None:
        mem = self._mem
        self._mem = None
        if mem is not None:
            await asyncio.to_thread(mem.close)

    async def __aenter__(self) -> "AsyncMemory":
        return await self.open()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


@dataclass
class TypedRecord:
    """A native typed instruction/knowledge record stored in augmem.dbf."""

    id: int
    kind: str
    slug: str
    title: str
    scope: str
    body: str
    triggers: List[str] = field(default_factory=list)
    supersedes: Optional[int] = None
    superseded_by: Optional[int] = None
    created_at: int = 0
    feedback: Dict[str, Any] = field(default_factory=dict)
    score: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TypedRecord":
        if not isinstance(data, dict):
            raise EngineError("augmem typed record payload must be a JSON object")
        for req in ("id", "kind", "slug", "title", "scope", "body"):
            if req not in data:
                raise EngineError(f"augmem typed record payload missing field {req!r}")
        raw_id = data["id"]
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            raise EngineError("augmem typed record field 'id' must be an integer")
        sup = data.get("supersedes")
        if sup is not None and (isinstance(sup, bool) or not isinstance(sup, int)):
            raise EngineError("augmem typed record field 'supersedes' must be an integer or null")
        sup_by = data.get("superseded_by")
        if sup_by is not None and (isinstance(sup_by, bool) or not isinstance(sup_by, int)):
            raise EngineError("augmem typed record field 'superseded_by' must be an integer or null")
        raw_created = data.get("created_at", 0)
        if raw_created is None:
            raw_created = 0
        if isinstance(raw_created, bool) or not isinstance(raw_created, int):
            raise EngineError("augmem typed record field 'created_at' must be an integer")
        raw_triggers = data.get("triggers")
        if raw_triggers is None:
            raw_triggers = []
        if not isinstance(raw_triggers, list):
            raise EngineError("augmem typed record field 'triggers' must be a list")
        raw_feedback = data.get("feedback")
        if raw_feedback is None:
            raw_feedback = {}
        if not isinstance(raw_feedback, dict):
            raise EngineError("augmem typed record field 'feedback' must be a JSON object")
        raw_score = data.get("score")
        if raw_score is None:
            raw_score = {}
        if not isinstance(raw_score, dict):
            raise EngineError("augmem typed record field 'score' must be a JSON object")
        return cls(
            id=raw_id,
            kind=str(data["kind"]),
            slug=str(data["slug"]),
            title=str(data["title"]),
            scope=str(data["scope"]),
            body=str(data["body"]),
            triggers=[str(t) for t in raw_triggers],
            supersedes=sup,
            superseded_by=sup_by,
            created_at=raw_created,
            feedback=dict(raw_feedback),
            score=dict(raw_score),
            raw=dict(data),
        )


@dataclass
class TypedMatch:
    """One precision-gated typed record match hit from augmem record match."""

    record: TypedRecord
    matched_triggers: List[str] = field(default_factory=list)
    matched_discriminating_tokens: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TypedMatch":
        if not isinstance(data, dict) or not isinstance(data.get("record"), dict):
            raise EngineError("augmem typed match payload missing 'record' object")
        mt = data.get("matched_triggers")
        if mt is None:
            mt = []
        if not isinstance(mt, list):
            raise EngineError("augmem typed match field 'matched_triggers' must be a list")
        mdt = data.get("matched_discriminating_tokens")
        if mdt is None:
            mdt = []
        if not isinstance(mdt, list):
            raise EngineError("augmem typed match field 'matched_discriminating_tokens' must be a list")
        return cls(
            record=TypedRecord.from_dict(data["record"]),
            matched_triggers=[str(t) for t in mt],
            matched_discriminating_tokens=[str(t) for t in mdt],
            raw=dict(data),
        )


def _validate_text(label: str, value: Any, *, allow_newlines: bool = False) -> str:
    if not isinstance(value, str):
        raise EngineError(f"augmem {label} must be a string")
    if not value.strip():
        raise EngineError(f"augmem {label} must not be empty")
    for ch in value:
        code = ord(ch)
        if code == 0 or code == 127:
            raise EngineError(f"augmem {label} contains disallowed control character")
        if code < 32 and not (allow_newlines and ch in ("\n", "\r", "\t")):
            raise EngineError(f"augmem {label} contains disallowed control character")
    return value


def _validate_positive_int(label: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise EngineError(f"augmem {label} must be a positive integer")
    return value


def _validate_kind(kind: Any) -> str:
    if not isinstance(kind, str) or kind not in TYPED_KINDS:
        raise EngineError(f"augmem kind must be one of {', '.join(TYPED_KINDS)}")
    return kind


def _validate_outcome(outcome: Any) -> str:
    if not isinstance(outcome, str) or outcome not in FEEDBACK_OUTCOMES:
        raise EngineError(f"augmem outcome must be one of {', '.join(FEEDBACK_OUTCOMES)}")
    return outcome


def _validate_csv_items(label: str, items: Iterable[str]) -> List[str]:
    if isinstance(items, (str, bytes)):
        raise EngineError(f"augmem {label} must be an iterable of strings, not a single string")
    cleaned: List[str] = []
    for item in items:
        s = _validate_text(label, item).strip()
        if "," in s:
            raise EngineError(f"augmem {label} items must not contain commas")
        cleaned.append(s)
    return cleaned


def _validate_path_arg(label: str, raw: Union[str, os.PathLike[str]]) -> Path:
    if not isinstance(raw, (str, os.PathLike)):
        raise EngineError(f"augmem {label} must be a filesystem path")
    text = _validate_text(label, os.fspath(raw))
    return Path(text)


def _validate_store_arg(store: Union[str, os.PathLike[str]]) -> str:
    p = _validate_path_arg("store", store)
    if p.is_symlink():
        raise EngineError("augmem refuses a symlink store path")
    for ancestor in p.parents:
        if os.name == "posix" and str(ancestor) in ("/var", "/tmp", "/etc"):
            continue
        if ancestor.is_symlink():
            raise EngineError(f"augmem refuses a store path with symlink ancestor: {ancestor}")
    return str(p)


def _cli_env(extra_env: Optional[Dict[str, str]] = None, *, strip_store: bool = True) -> Dict[str, str]:
    env = dict(os.environ)
    if strip_store:
        env.pop("AUGMEM_STORE", None)
    if extra_env:
        env.update(extra_env)
    return env


def _run_json_cli(binary: Optional[str], args: List[str], env: Dict[str, str]) -> Dict[str, Any]:
    bin_path = binary or _find_binary()
    raw = _run(bin_path, args, env).strip()
    if not raw:
        raise EngineError(f"augmem {args[0]} produced empty JSON output")
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise EngineError(f"augmem {args[0]} returned invalid JSON: {exc}") from None
    if not isinstance(parsed, dict):
        raise EngineError(f"augmem {args[0]} returned non-object JSON payload")
    if parsed.get("ok") is False:
        raise EngineError(f"augmem {args[0]} reported failure: {parsed}")
    return parsed


def save_record(
    store: Union[str, os.PathLike[str]],
    *,
    kind: str,
    slug: str,
    title: str,
    body: str,
    scope: str = "global",
    triggers: Optional[Iterable[str]] = None,
    supersedes: Optional[int] = None,
    actor: Optional[str] = None,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> TypedRecord:
    """Additively save one native typed record into augmem.dbf via the CLI."""
    store_str = _validate_store_arg(store)
    kind_s = _validate_kind(kind)
    slug_s = _validate_text("slug", slug)
    title_s = _validate_text("title", title)
    body_s = _validate_text("body", body, allow_newlines=True)
    scope_s = _validate_text("scope", scope)
    args = [
        "record",
        "save",
        "--store",
        store_str,
        "--kind",
        kind_s,
        "--slug",
        slug_s,
        "--title",
        title_s,
        "--scope",
        scope_s,
        "--body",
        body_s,
    ]
    if triggers is not None:
        trig_list = _validate_csv_items("triggers", triggers)
        if trig_list:
            args.extend(["--triggers", ",".join(trig_list)])
    if supersedes is not None:
        args.extend(["--supersedes", str(_validate_positive_int("supersedes", supersedes))])
    if actor is not None:
        args.extend(["--actor", _validate_text("actor", actor)])
    payload = _run_json_cli(binary, args, _cli_env(env))
    rec = payload.get("record")
    if not isinstance(rec, dict):
        raise EngineError("augmem record save response missing 'record' object")
    return TypedRecord.from_dict(rec)


def list_records(
    store: Union[str, os.PathLike[str]],
    *,
    kind: Optional[str] = None,
    scope: Optional[str] = None,
    include_superseded: bool = False,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> List[TypedRecord]:
    """List native typed records stored in augmem.dbf."""
    store_str = _validate_store_arg(store)
    args = ["record", "list", "--store", store_str]
    if kind is not None:
        args.extend(["--kind", _validate_kind(kind)])
    if scope is not None:
        args.extend(["--scope", _validate_text("scope", scope)])
    if include_superseded:
        args.append("--include-superseded")
    payload = _run_json_cli(binary, args, _cli_env(env))
    rows = payload.get("records")
    if not isinstance(rows, list):
        raise EngineError("augmem record list response missing 'records' list")
    return [TypedRecord.from_dict(item) for item in rows]


def match_records(
    store: Union[str, os.PathLike[str]],
    query: str,
    *,
    scope: Optional[str] = None,
    limit: int = 10,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> List[TypedMatch]:
    """Match native typed records using the B1 discriminating-token precision gate."""
    store_str = _validate_store_arg(store)
    query_s = _validate_text("query", query, allow_newlines=True)
    lim = _validate_positive_int("limit", limit)
    args = ["record", "match", "--store", store_str, "--query", query_s, "--limit", str(lim)]
    if scope is not None:
        args.extend(["--scope", _validate_text("scope", scope)])
    payload = _run_json_cli(binary, args, _cli_env(env))
    hits = payload.get("hits")
    if not isinstance(hits, list):
        raise EngineError("augmem record match response missing 'hits' list")
    return [TypedMatch.from_dict(item) for item in hits]


def rate_record(
    store: Union[str, os.PathLike[str]],
    record_id: int,
    outcome: str,
    *,
    actor: Optional[str] = None,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> TypedRecord:
    """Record deterministic helpful/harmful/used feedback for one typed record."""
    store_str = _validate_store_arg(store)
    rec_id = _validate_positive_int("record_id", record_id)
    out_s = _validate_outcome(outcome)
    args = [
        "record",
        "rate",
        "--store",
        store_str,
        "--id",
        str(rec_id),
        "--outcome",
        out_s,
    ]
    if actor is not None:
        args.extend(["--actor", _validate_text("actor", actor)])
    payload = _run_json_cli(binary, args, _cli_env(env))
    rec = payload.get("record")
    if not isinstance(rec, dict):
        raise EngineError("augmem record rate response missing 'record' object")
    return TypedRecord.from_dict(rec)


def import_markdown(
    store: Union[str, os.PathLike[str]],
    path: Union[str, os.PathLike[str]],
    *,
    kind: str = "rule",
    scope: str = "global",
    actor: Optional[str] = None,
    dry_run: bool = False,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Deterministically import Markdown sections into native typed records."""
    store_str = _validate_store_arg(store)
    src = _validate_path_arg("path", path)
    if src.is_symlink():
        raise EngineError("augmem refuses to import Markdown from a symlink")
    if not src.is_file():
        raise EngineError(f"augmem Markdown source file not found: {src}")
    args = [
        "import-md",
        "--store",
        store_str,
        "--from",
        str(src),
        "--kind",
        _validate_kind(kind),
        "--scope",
        _validate_text("scope", scope),
    ]
    if actor is not None:
        args.extend(["--actor", _validate_text("actor", actor)])
    if dry_run:
        args.append("--dry-run")
    return _run_json_cli(binary, args, _cli_env(env))


def export_markdown(
    store: Union[str, os.PathLike[str]],
    *,
    out: Optional[Union[str, os.PathLike[str]]] = None,
    kind: Optional[str] = None,
    scope: Optional[str] = None,
    include_superseded: bool = False,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Union[str, Dict[str, Any]]:
    """Export a deterministic Markdown snapshot of native typed records.

    Returns the Markdown text when out is None, or the parsed JSON receipt dict
    when out is provided.
    """
    store_str = _validate_store_arg(store)
    args = ["export-md", "--store", store_str]
    if kind is not None:
        args.extend(["--kind", _validate_kind(kind)])
    if scope is not None:
        args.extend(["--scope", _validate_text("scope", scope)])
    if include_superseded:
        args.append("--include-superseded")
    if out is not None:
        out_p = _validate_path_arg("out", out)
        if out_p.is_symlink():
            raise EngineError("augmem refuses to write Markdown export to a symlink")
        if out_p.exists() and out_p.is_dir():
            raise EngineError(f"augmem Markdown export target is a directory: {out_p}")
        args.extend(["--out", str(out_p)])
        return _run_json_cli(binary, args, _cli_env(env))
    bin_path = binary or _find_binary()
    return _run(bin_path, args, _cli_env(env))


def init_shim(
    root: Union[str, os.PathLike[str]],
    *,
    store: Optional[Union[str, os.PathLike[str]]] = None,
    targets: Optional[Iterable[str]] = None,
    bin_path: Optional[str] = None,
    dry_run: bool = False,
    binary: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Install or update compact bootstrap shims (AGENTS.md, CLAUDE.md, .cursorrules)."""
    root_p = _validate_path_arg("root", root)
    if root_p.is_symlink():
        raise EngineError("augmem refuses a symlink shim root directory")
    if not root_p.is_dir():
        raise EngineError(f"augmem shim root directory not found: {root_p}")
    args = ["init", "--shim", "--root", str(root_p)]
    if store is not None:
        args.extend(["--store", _validate_store_arg(store)])
    if targets is not None:
        target_list = _validate_csv_items("targets", targets)
        if not target_list:
            raise EngineError("augmem targets must not be empty when specified")
        args.extend(["--targets", ",".join(target_list)])
    if bin_path is not None:
        args.extend(["--bin", _validate_text("bin_path", bin_path)])
    if dry_run:
        args.append("--dry-run")
    return _run_json_cli(binary, args, _cli_env(env, strip_store=store is not None))
