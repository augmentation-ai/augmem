"""Thin, dependency-free client over the engine's loopback HTTP/JSON wire.

The engine binds 127.0.0.1 only. This client never talks to any other host.
"""
from __future__ import annotations

import asyncio
import errno
import http.client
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
_MAX_AUTH_TOKEN_BYTES = 16 * 1024
_MAX_PORT_FILE_BYTES = 64
_MAX_PROFILE_BYTES = 1024 * 1024
_MAX_PIN_BYTES = 256
_MAX_VERSION_BYTES = 1024
_MAX_STDERR_TAIL_BYTES = 4096
_MAX_HTTP_RESPONSE_BYTES = 64 * 1024 * 1024
_MAX_HTTP_ERROR_BYTES = 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_MAX_SEARCH_K = 10_000
_MAX_MATCH_LIMIT = 10_000
_MAX_STORE_RETRIES = 10_000
_MAX_CSV_ITEMS = 256
_MAX_CSV_ITEM_LEN = 256
_MAX_POSITIVE_INT = (1 << 63) - 1
_MAX_TIMEOUT_S = 86_400.0 * 365.0
_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"})


class _InvalidArgument(EngineError, ValueError):
    """Preserve both SDK argument-validation exception contracts."""


class _EngineUnavailable(EngineError):
    """The loopback service has not accepted a connection yet."""


def _validate_startup_timeout(startup_timeout: float) -> float:
    if isinstance(startup_timeout, bool) or not isinstance(startup_timeout, (int, float)):
        raise ValueError("startup_timeout must be a finite positive number")
    try:
        val = float(startup_timeout)
    except OverflowError:
        raise ValueError(f"startup_timeout must be in (0, {_MAX_TIMEOUT_S}]") from None
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_S:
        raise ValueError(f"startup_timeout must be in (0, {_MAX_TIMEOUT_S}]")
    return val


def _validate_request_timeout(timeout: Any) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise _InvalidArgument("timeout must be a finite positive number")
    try:
        val = float(timeout)
    except OverflowError:
        raise _InvalidArgument(f"timeout must be in (0, {_MAX_TIMEOUT_S}]") from None
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_S:
        raise _InvalidArgument(f"timeout must be in (0, {_MAX_TIMEOUT_S}]")
    return val


def _validate_bool(label: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise _InvalidArgument(f"augmem {label} must be a boolean")
    return value


def _parse_content_length(raw: str, max_bytes: int) -> int:
    if not isinstance(raw, str):
        raise EngineError("invalid Content-Length header")
    s = raw.strip()
    if not s or not s.isascii() or not s.isdigit() or len(s) > 20 or (len(s) > 1 and s.startswith("0")):
        raise EngineError(f"invalid Content-Length header: {raw!r}")
    val = int(s)
    if val < 0 or val > max_bytes:
        raise EngineError(f"HTTP response Content-Length exceeds limit ({max_bytes} bytes)")
    return val


def _validate_content_length_headers(headers: Any, max_bytes: int) -> Optional[int]:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise EngineError("augmem invalid Content-Length cap")
    if headers is None:
        return None
    get_all_fn = getattr(headers, "get_all", None)
    get_fn = getattr(headers, "get", None)
    if callable(get_all_fn):
        values = get_all_fn("Content-Length") or []
        te_values = get_all_fn("Transfer-Encoding") or []
        if not isinstance(values, (list, tuple)) or not isinstance(te_values, (list, tuple)):
            raise EngineError("invalid HTTP response headers object")
    elif isinstance(headers, Mapping):
        values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "content-length"]
        te_values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "transfer-encoding"]
    elif callable(get_fn):
        single = get_fn("Content-Length")
        values = [single] if single is not None else []
        te_single = get_fn("Transfer-Encoding")
        te_values = [te_single] if te_single is not None else []
    else:
        raise EngineError("invalid HTTP response headers object")
    if values and te_values:
        raise EngineError("ambiguous HTTP response: both Transfer-Encoding and Content-Length present")
    if not values:
        return None
    parsed: Optional[int] = None
    for raw in values:
        val = _parse_content_length(raw, max_bytes)
        if parsed is None:
            parsed = val
        elif parsed != val:
            raise EngineError("conflicting Content-Length headers in HTTP response")
    return parsed


def _parse_port_text(raw: str) -> Optional[int]:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or not s.isascii() or not s.isdigit() or len(s) > 5 or s.startswith("0"):
        return None
    candidate = int(s)
    if 1 <= candidate <= 65535:
        return candidate
    return None


def _validate_http_method(method: Any) -> str:
    if not isinstance(method, str) or method not in _ALLOWED_HTTP_METHODS:
        raise _InvalidArgument(f"unsupported HTTP method: {method!r}")
    return method


def _validate_json_finite(obj: Any, label: str) -> None:
    stack: List[tuple[Any, bool]] = [(obj, False)]
    active: set[int] = set()
    while stack:
        cur, exiting = stack.pop()
        if exiting:
            active.discard(id(cur))
            continue
        if isinstance(cur, float):
            if not math.isfinite(cur):
                raise EngineError(f"augmem {label} contains non-finite float {cur!r}")
        elif isinstance(cur, str):
            _reject_surrogates_in_str(cur, label)
        elif isinstance(cur, Mapping):
            cid = id(cur)
            if cid in active:
                raise EngineError(f"augmem {label} contains cyclic reference")
            active.add(cid)
            stack.append((cur, True))
            for k, v in cur.items():
                if isinstance(k, float) and not math.isfinite(k):
                    raise EngineError(f"augmem {label} contains non-finite float key {k!r}")
                if not isinstance(k, str):
                    raise EngineError(f"augmem {label} JSON object key must be a string, got {type(k).__name__}")
                _reject_surrogates_in_str(k, label)
                stack.append((v, False))
        elif isinstance(cur, (list, tuple)):
            cid = id(cur)
            if cid in active:
                raise EngineError(f"augmem {label} contains cyclic reference")
            active.add(cid)
            stack.append((cur, True))
            for item in cur:
                stack.append((item, False))


def _has_ctrl_or_surrogate(text: str, *, allow_newlines: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if code == 0 or code == 127 or (0xD800 <= code <= 0xDFFF):
            return True
        if code < 32 and not (allow_newlines and ch in ("\n", "\r", "\t")):
            return True
    return False


def _validate_token_str(raw: str, label: str) -> str:
    if not isinstance(raw, str):
        raise EngineError(f"{label} must be a string")
    if len(raw) > _MAX_AUTH_TOKEN_BYTES * 2:
        raise EngineError(f"{label} exceeds maximum size ({_MAX_AUTH_TOKEN_BYTES} bytes)")
    tok = raw.rstrip("\r\n")
    if not tok:
        raise EngineError(f"{label} must not be empty")
    if tok != tok.strip():
        raise EngineError(f"{label} must not have leading or trailing whitespace")
    if not tok.isascii() or any(ch.isspace() for ch in tok):
        raise EngineError(f"{label} must contain only printable ASCII characters without whitespace")
    if _has_ctrl_or_surrogate(tok):
        raise EngineError(f"{label} contains disallowed control or surrogate character")
    if len(tok.encode("utf-8")) > _MAX_AUTH_TOKEN_BYTES:
        raise EngineError(f"{label} exceeds maximum size ({_MAX_AUTH_TOKEN_BYTES} bytes)")
    return tok


def _write_all_fd(fd: int, data: bytes) -> None:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise EngineError("augmem write payload must be bytes-like")
    mv = memoryview(data)
    off = 0
    while off < len(data):
        try:
            written = os.write(fd, mv[off:])
        except InterruptedError:
            continue
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if written <= 0 or written > len(data) - off:
            raise OSError(errno.EIO, f"invalid write count returned: {written}")
        off += written


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise EngineError(f"failed to open directory {path} for fsync: {exc}") from None
    try:
        os.fsync(fd)
    except OSError as exc:
        raise EngineError(f"failed to fsync directory {path}: {exc}") from None
    finally:
        os.close(fd)


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _write_private_atomic(dest: Path, data: bytes, label: str, mode: int = 0o600) -> None:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise EngineError(f"augmem {label} payload must be bytes-like")
    if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0 or mode > 0o777:
        raise EngineError(f"augmem invalid file mode for {label}: {mode!r}")
    _reject_symlink_ancestors(dest, label)
    try:
        st_dest = dest.lstat()
    except FileNotFoundError:
        st_dest = None
    except OSError as exc:
        raise EngineError(f"failed to inspect {label} ({dest}): {exc}") from None
    if st_dest is not None:
        if stat.S_ISLNK(st_dest.st_mode):
            raise EngineError(f"augmem refuses to write {label} to a symlink: {dest}")
        if not stat.S_ISREG(st_dest.st_mode):
            raise EngineError(f"augmem refuses to write {label} to a non-regular path: {dest}")
        if st_dest.st_nlink != 1:
            raise EngineError(f"augmem refuses to overwrite hardlinked {label}: {dest}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        fd = os.open(tmp_path, flags, mode)
    except OSError as exc:
        raise EngineError(f"failed to create temporary {label} ({tmp_path}): {exc}") from None
    try:
        _write_all_fd(fd, data)
        if os.name == "posix":
            os.fchmod(fd, mode)
        os.fsync(fd)
    except OSError as exc:
        os.close(fd)
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to write temporary {label} ({tmp_path}): {exc}") from None
    except Exception:
        os.close(fd)
        _safe_unlink(tmp_path)
        raise
    try:
        os.close(fd)
    except OSError as exc:
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to close temporary {label} ({tmp_path}): {exc}") from None
    try:
        st_post = dest.lstat()
    except FileNotFoundError:
        st_post = None
    except OSError as exc:
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to inspect {label} ({dest}): {exc}") from None
    if st_post is not None and (stat.S_ISLNK(st_post.st_mode) or not stat.S_ISREG(st_post.st_mode) or st_post.st_nlink != 1):
        _safe_unlink(tmp_path)
        raise EngineError(f"augmem refuses to write {label} to a non-regular or hardlinked path: {dest}")
    try:
        os.replace(tmp_path, dest)
    except OSError as exc:
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to replace {label} ({dest}): {exc}") from None
    _fsync_dir(dest.parent)


def _read_stderr_tail(stderr_file: Any, max_bytes: int = _MAX_STDERR_TAIL_BYTES) -> str:
    if stderr_file is None or isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        return ""
    try:
        stderr_file.seek(0, os.SEEK_END)
        size = stderr_file.tell()
        stderr_file.seek(max(0, size - max_bytes), os.SEEK_SET)
        raw = stderr_file.read(max_bytes)
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw)[-max_bytes:]
    except (OSError, ValueError, TypeError, UnicodeDecodeError):
        return ""


def _fchmod_nofollow(path: Path, *, is_dir: bool, mode: int) -> None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if is_dir:
        flags |= getattr(os, "O_DIRECTORY", 0)
    else:
        flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        try:
            st = os.fstat(fd)
            if is_dir and not stat.S_ISDIR(st.st_mode):
                return
            if not is_dir and not stat.S_ISREG(st.st_mode):
                return
            os.fchmod(fd, mode)
        except OSError:
            return
    finally:
        os.close(fd)


def _reject_surrogates_in_str(value: str, label: str) -> str:
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise EngineError(f"augmem {label} contains disallowed surrogate character")
    return value


def _read_bounded_regular(
    path: Path,
    max_bytes: int,
    label: str,
    *,
    strict_mode_0600: bool = False,
) -> bytes:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise EngineError(f"augmem invalid maximum size for {label}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EngineError(f"augmem refuses to read {label} from a symlink") from None
        raise EngineError(f"augmem failed to read {label}: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EngineError(f"augmem refuses to read {label} from a non-regular file")
        if strict_mode_0600 and os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise EngineError(
                f"augmem refuses to read {label} with group/world permissions (expected 0600)"
            )
        if st.st_size < 0 or st.st_size > max_bytes:
            raise EngineError(f"augmem {label} exceeds maximum size ({max_bytes} bytes)")
        if strict_mode_0600 and os.name == "posix" and st.st_nlink != 1:
            raise EngineError(
                f"augmem refuses to read {label} from hardlinked file (expected nlink=1)"
            )
        chunks: List[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
            try:
                buf = os.read(fd, to_read)
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise EngineError(f"augmem {label} exceeds maximum size ({max_bytes} bytes)")
            chunks.append(buf)
        return b"".join(chunks)
    except OSError as exc:
        raise EngineError(f"augmem failed to read {label}: {exc}") from None
    finally:
        os.close(fd)


def _read_bounded_stream(stream: Any, max_bytes: int, label: str) -> bytes:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise EngineError(f"augmem invalid maximum size for {label}")
    chunks: List[bytes] = []
    total = 0
    while True:
        to_read = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
        try:
            buf = stream.read(to_read)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise EngineError(f"augmem failed to read {label}: {exc}") from None
        if not buf:
            break
        if not isinstance(buf, (bytes, bytearray)):
            raise EngineError(f"augmem {label} stream returned non-bytes chunk")
        total += len(buf)
        if total > max_bytes:
            raise EngineError(f"augmem {label} exceeds maximum size ({max_bytes} bytes)")
        chunks.append(bytes(buf))
    return b"".join(chunks)


def _strict_json_loads(raw: Union[bytes, str], label: str) -> Any:
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EngineError(f"augmem {label} returned invalid UTF-8: {exc}") from None
    elif isinstance(raw, str):
        text = raw
    else:
        raise EngineError(f"augmem {label} returned non-text payload")
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise EngineError(f"augmem {label} contains disallowed surrogate character")

    def _no_dups(pairs: List[tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise EngineError(f"augmem {label} contains duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise EngineError(f"augmem {label} contains non-finite JSON token {tok!r}")

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except (ValueError, RecursionError) as exc:
        raise EngineError(f"augmem {label} returned invalid JSON: {exc}") from None

    _validate_json_finite(parsed, label)
    return parsed


def _validate_engine_url(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise EngineError("augmem only talks to an http(s) engine URL")
    if url != url.strip() or not url.isascii() or _has_ctrl_or_surrogate(url) or any(ch.isspace() for ch in url):
        raise EngineError("augmem engine URL must contain only printable ASCII characters without whitespace")
    if "\\" in url:
        raise EngineError("augmem engine URL must not contain backslashes")
    if "?" in url or "#" in url or ";" in url:
        raise EngineError("augmem engine URL must not include query, fragment, or params delimiters")
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        raise EngineError(f"augmem engine URL is malformed: {exc}") from None
    if parsed.scheme not in ("http", "https"):
        raise EngineError("augmem only talks to an http(s) engine URL")
    if parsed.username is not None or parsed.password is not None:
        raise EngineError("augmem engine URL must not include userinfo")
    if parsed.params or parsed.query or parsed.fragment:
        raise EngineError("augmem engine URL must not include params, query, or fragment")
    if parsed.netloc.endswith(":"):
        raise EngineError("augmem engine URL has empty port")
    try:
        port = parsed.port
    except ValueError:
        raise EngineError("augmem engine URL has invalid port") from None
    if port is not None and not (1 <= port <= 65535):
        raise EngineError("augmem engine URL port must be in 1..65535")
    if parsed.path:
        if "//" in parsed.path or "%2f" in parsed.path.lower():
            raise EngineError("augmem engine URL path must not contain empty segments or encoded '/'")
        unquoted_url_path = urllib.parse.unquote(parsed.path)
        if (
            "\\" in unquoted_url_path
            or "//" in unquoted_url_path
            or _has_ctrl_or_surrogate(unquoted_url_path)
            or any(ch.isspace() for ch in unquoted_url_path)
        ):
            raise EngineError("augmem engine URL path contains disallowed encoded character")
        for seg in unquoted_url_path.split("/"):
            if seg in (".", ".."):
                raise EngineError("augmem engine URL path must not contain dot segments")
    _assert_loopback_host(parsed.hostname, port)
    return url.rstrip("/")


def _validate_request_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise _InvalidArgument("request path must start with '/'")
    if not path.isascii() or _has_ctrl_or_surrogate(path) or "#" in path or "\\" in path or any(ch.isspace() for ch in path):
        raise _InvalidArgument(
            "request path contains disallowed control, whitespace, backslash, fragment, or surrogate character"
        )
    path_only = path.split("?", 1)[0]
    if ";" in path_only or "%2f" in path_only.lower():
        raise _InvalidArgument("request path must not contain ';' parameters or encoded '/'")
    unquoted_path = urllib.parse.unquote(path_only)
    if "\\" in unquoted_path or _has_ctrl_or_surrogate(unquoted_path) or any(ch.isspace() for ch in unquoted_path):
        raise _InvalidArgument("request path contains disallowed encoded character")
    if "//" in unquoted_path or any(seg in (".", "..") for seg in unquoted_path.split("/")):
        raise _InvalidArgument("request path must not contain '.', '..' or '//' segments")
    return path


def _redact_secret(message: str, secret: Optional[str]) -> str:
    if not isinstance(message, str) or not isinstance(secret, str) or len(secret) < 4:
        return message
    return message.replace(secret, "[REDACTED]")


def _reject_degenerate_path(raw: Any, path: Path, label: str) -> None:
    raw_fs = os.fspath(raw) if isinstance(raw, (str, os.PathLike)) else ""
    trimmed_raw = raw_fs.rstrip("/\\") if isinstance(raw_fs, str) else ""
    if (
        str(path).strip() in (".", "..")
        or path.name in ("", ".", "..")
        or path.parent == path
        or trimmed_raw.endswith(("/.", "\\.", "/..", "\\.."))
    ):
        raise EngineError(f"augmem refuses filesystem root, '.', or '..' {label} path")


def _reject_symlink_ancestors(p: Path, label: str) -> None:
    for ancestor in p.parents:
        if os.name == "posix" and str(ancestor) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_a = ancestor.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise EngineError(f"augmem failed to inspect {label} ancestor {ancestor}: {exc}") from None
        if stat.S_ISLNK(st_a.st_mode):
            raise EngineError(f"augmem refuses a {label} path with symlink ancestor: {ancestor}")


def _remaining(deadline: float) -> float:
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise EngineError("engine startup deadline must be a finite number")
    try:
        deadline_f = float(deadline)
    except OverflowError:
        raise EngineError("engine startup deadline must be a finite number") from None
    if not math.isfinite(deadline_f):
        raise EngineError("engine startup deadline must be a finite number")
    remaining = deadline_f - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        raise EngineError("engine startup timed out")
    return remaining


@contextmanager
def _store_lock(meta: Path, deadline: float):
    # Keep the file: unlinking after unlock permits two different inodes to
    # serve as the lock. The kernel releases this lock when a process exits.
    lock_path = meta / "bootstrap.lock"
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EngineError("augmem refuses to open symlink bootstrap.lock") from None
        raise EngineError(f"augmem failed to open bootstrap.lock: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EngineError("augmem refuses non-regular bootstrap.lock")
    except OSError as exc:
        os.close(fd)
        raise EngineError(f"augmem failed to inspect bootstrap.lock: {exc}") from None
    except Exception:
        os.close(fd)
        raise
    try:
        lock_file = os.fdopen(fd, "a+b")
    except OSError as exc:
        os.close(fd)
        raise EngineError(f"augmem failed to wrap bootstrap.lock fd: {exc}") from None
    with lock_file as lock:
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
                if exc.errno == errno.EINTR:
                    continue
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise EngineError(f"augmem failed to acquire bootstrap.lock: {exc}") from None
                time.sleep(min(.05, _remaining(deadline)))
        yield


def _validate_search_k(k: Any) -> int:
    """Validate search top-k strictly as an integer in [1, _MAX_SEARCH_K]."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise _InvalidArgument("k must be an integer >= 1")
    if k > _MAX_SEARCH_K:
        raise _InvalidArgument(f"k must be <= {_MAX_SEARCH_K}")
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
    except (TypeError, ValueError, OverflowError):
        return _RETRY_AFTER_DEFAULT_S
    if not math.isfinite(val) or val < 0.0:
        return _RETRY_AFTER_DEFAULT_S
    return min(max(val, _RETRY_AFTER_MIN_S), _RETRY_AFTER_MAX_S)


def _optional_int(value: Any, label: str = "integer field") -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise EngineError(f"augmem {label} must be an integer or None")
    return value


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

    def __post_init__(self) -> None:
        if (
            isinstance(self.id, bool)
            or not isinstance(self.id, int)
            or self.id < 0
            or self.id > _MAX_POSITIVE_INT
        ):
            raise EngineError(f"Hit id must be a non-negative integer <= {_MAX_POSITIVE_INT}")
        if isinstance(self.score, bool) or not isinstance(self.score, (int, float)):
            raise EngineError("Hit score must be a finite number")
        try:
            score_f = float(self.score)
        except OverflowError:
            raise EngineError("Hit score must be a finite number") from None
        if not math.isfinite(score_f):
            raise EngineError("Hit score must be a finite number")
        self.score = score_f
        if not isinstance(self.text, str):
            raise EngineError("Hit text must be a string")
        if "\x00" in self.text:
            raise EngineError("Hit text must not contain NUL bytes")
        _reject_surrogates_in_str(self.text, "Hit text")
        if not isinstance(self.namespace, str):
            raise EngineError("Hit namespace must be a string")
        if "\x00" in self.namespace:
            raise EngineError("Hit namespace must not contain NUL bytes")
        _reject_surrogates_in_str(self.namespace, "Hit namespace")
        if _has_ctrl_or_surrogate(self.namespace, allow_newlines=False):
            raise EngineError("Hit namespace contains disallowed control or surrogate character")
        if not isinstance(self.raw, Mapping):
            raise EngineError("Hit raw must be a mapping")
        _validate_json_finite(dict(self.raw), "Hit raw")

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

    def __post_init__(self) -> None:
        if self.id is not None and (
            isinstance(self.id, bool)
            or not isinstance(self.id, int)
            or self.id < 0
            or self.id > _MAX_POSITIVE_INT
        ):
            raise EngineError(f"Receipt id must be an integer in 0..{_MAX_POSITIVE_INT} or None")
        if not isinstance(self.saved, bool):
            raise EngineError("Receipt saved must be a boolean")
        if not isinstance(self.namespace, str):
            raise EngineError("Receipt namespace must be a string")
        if "\x00" in self.namespace:
            raise EngineError("Receipt namespace must not contain NUL bytes")
        _reject_surrogates_in_str(self.namespace, "Receipt namespace")
        if _has_ctrl_or_surrogate(self.namespace, allow_newlines=False):
            raise EngineError("Receipt namespace contains disallowed control or surrogate character")
        if self.queryable is not None and not isinstance(self.queryable, bool):
            raise EngineError("Receipt queryable must be a boolean or None")
        if self.commit_stamp is not None and (
            isinstance(self.commit_stamp, bool)
            or not isinstance(self.commit_stamp, int)
            or self.commit_stamp < 0
            or self.commit_stamp > _MAX_POSITIVE_INT
        ):
            raise EngineError(f"Receipt commit_stamp must be an integer in 0..{_MAX_POSITIVE_INT} or None")
        if not isinstance(self.raw, Mapping):
            raise EngineError("Receipt raw must be a mapping")
        _validate_json_finite(dict(self.raw), "Receipt raw")

    @classmethod
    def from_payload(cls, payload: Any, namespace: str = "") -> "Receipt":
        if not isinstance(payload, Mapping):
            raise EngineError(f"unexpected save receipt payload: {type(payload).__name__}")
        if not isinstance(namespace, str):
            raise EngineError("receipt fallback namespace must be a string")
        raw = dict(payload)
        raw_ns = raw.get("namespace")
        if raw_ns is not None and not isinstance(raw_ns, str):
            raise EngineError("save receipt field 'namespace' must be a string or None")
        resolved_ns = (
            raw_ns
            if isinstance(raw_ns, str) and raw_ns
            else (namespace if isinstance(namespace, str) else "")
        )
        _reject_surrogates_in_str(resolved_ns, "receipt namespace")
        raw_q = raw.get("queryable")
        if raw_q is not None and not isinstance(raw_q, bool):
            raise EngineError("save receipt field 'queryable' must be a boolean or None")
        q_val = raw_q
        saved_val = raw.get("saved", False)
        if not isinstance(saved_val, bool):
            raise EngineError("save receipt field 'saved' must be a boolean")
        rec_id = _optional_int(raw.get("id"), "save receipt field 'id'")
        if rec_id is not None and (rec_id < 0 or rec_id > _MAX_POSITIVE_INT):
            raise EngineError(f"save receipt field 'id' must be an integer in 0..{_MAX_POSITIVE_INT}")
        c_stamp = _optional_int(raw.get("commit_stamp"), "save receipt field 'commit_stamp'")
        if c_stamp is not None and (c_stamp < 0 or c_stamp > _MAX_POSITIVE_INT):
            raise EngineError(f"save receipt field 'commit_stamp' must be an integer in 0..{_MAX_POSITIVE_INT}")
        return cls(
            id=rec_id,
            saved=saved_val,
            namespace=resolved_ns,
            queryable=bool(q_val) if isinstance(q_val, bool) else None,
            commit_stamp=c_stamp,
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
        if (
            isinstance(self.id, bool)
            or not isinstance(self.id, int)
            or self.id < 0
            or self.id > _MAX_POSITIVE_INT
        ):
            raise EngineError(f"Record id must be a non-negative integer <= {_MAX_POSITIVE_INT}")
        if not isinstance(self.text, str):
            raise EngineError("Record text must be a string")
        if not isinstance(self.content, str):
            raise EngineError("Record content must be a string")
        if "\x00" in self.text or "\x00" in self.content:
            raise EngineError("Record text/content must not contain NUL bytes")
        _reject_surrogates_in_str(self.text, "Record text")
        _reject_surrogates_in_str(self.content, "Record content")
        for sfield in ("namespace", "title", "actor"):
            sval = getattr(self, sfield)
            if not isinstance(sval, str):
                raise EngineError(f"Record {sfield} must be a string")
            if "\x00" in sval:
                raise EngineError(f"Record {sfield} must not contain NUL bytes")
            _reject_surrogates_in_str(sval, f"Record {sfield}")
            if sfield == "namespace" and _has_ctrl_or_surrogate(sval, allow_newlines=False):
                raise EngineError("Record namespace contains disallowed control or surrogate character")
        if not isinstance(self.raw, Mapping):
            raise EngineError("Record raw must be a mapping")
        _validate_json_finite(dict(self.raw), "Record raw")
        if self.created_at is not None and (
            isinstance(self.created_at, bool)
            or not isinstance(self.created_at, int)
            or self.created_at < 0
            or self.created_at > _MAX_POSITIVE_INT
        ):
            raise EngineError(f"Record created_at must be a non-negative integer <= {_MAX_POSITIVE_INT}")
        if self.text and self.content and self.text != self.content:
            raise EngineError("Record text and content conflict when both are non-empty")
        if not self.content and self.text:
            self.content = self.text
        elif not self.text and self.content:
            self.text = self.content

    @classmethod
    def from_payload(cls, payload: Any, fallback_id: Optional[int] = None) -> "Record":
        if not isinstance(payload, Mapping):
            raise EngineError(f"unexpected retrieve record payload: {type(payload).__name__}")
        raw = dict(payload)
        rec_id = _optional_int(raw.get("id"), "retrieve record field 'id'")
        if rec_id is not None and (rec_id < 0 or rec_id > _MAX_POSITIVE_INT):
            raise EngineError(f"retrieve record payload id must be an integer in 0..{_MAX_POSITIVE_INT}")
        if rec_id is None:
            if (
                fallback_id is None
                or isinstance(fallback_id, bool)
                or not isinstance(fallback_id, int)
                or fallback_id < 0
                or fallback_id > _MAX_POSITIVE_INT
            ):
                raise EngineError("retrieve record payload missing integer id")
            rec_id = fallback_id
        raw_content = raw.get("content")
        raw_text = raw.get("text")
        if raw_content is not None and not isinstance(raw_content, str):
            raise EngineError("retrieve record field 'content' must be a string or None")
        if raw_text is not None and not isinstance(raw_text, str):
            raise EngineError("retrieve record field 'text' must be a string or None")
        if raw_content and raw_text and raw_content != raw_text:
            raise EngineError("retrieve record field 'content' and 'text' conflict when both are non-empty")
        body = raw_content if raw_content is not None else (raw_text if raw_text is not None else "")
        raw_ns = raw.get("namespace")
        raw_title = raw.get("title")
        raw_actor = raw.get("actor")
        if raw_ns is not None and not isinstance(raw_ns, str):
            raise EngineError("retrieve record field 'namespace' must be a string or None")
        if raw_title is not None and not isinstance(raw_title, str):
            raise EngineError("retrieve record field 'title' must be a string or None")
        if raw_actor is not None and not isinstance(raw_actor, str):
            raise EngineError("retrieve record field 'actor' must be a string or None")
        ns_s = raw_ns if raw_ns is not None else ""
        title_s = raw_title if raw_title is not None else ""
        actor_s = raw_actor if raw_actor is not None else ""
        _reject_surrogates_in_str(body, "record content")
        _reject_surrogates_in_str(ns_s, "record namespace")
        _reject_surrogates_in_str(title_s, "record title")
        _reject_surrogates_in_str(actor_s, "record actor")
        created_ts = _optional_int(raw.get("created_at"), "retrieve record field 'created_at'")
        if created_ts is not None and (created_ts < 0 or created_ts > _MAX_POSITIVE_INT):
            raise EngineError(f"retrieve record field 'created_at' must be an integer in 0..{_MAX_POSITIVE_INT}")
        return cls(
            id=rec_id,
            text=body,
            content=body,
            namespace=ns_s,
            title=title_s,
            actor=actor_s,
            created_at=created_ts,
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


def _is_executable_regular(path: Path) -> bool:
    try:
        st_c = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(st_c.st_mode) and (os.name == "nt" or os.access(path, os.X_OK))


def _validate_binary_arg(binary: Any) -> str:
    if (
        not isinstance(binary, str)
        or not binary.strip()
        or binary != binary.strip()
        or binary.startswith("-")
        or _has_ctrl_or_surrogate(binary)
    ):
        raise EngineError("augmem binary must be a trimmed non-empty path without leading '-' or control/surrogate characters")
    return binary


def _find_binary() -> str:
    env = os.environ.get("AUGMEM_BIN")
    if env is not None:
        return _validate_binary_arg(env)
    exe_name = "augmem.exe" if os.name == "nt" else "augmem"
    bundled = Path(__file__).resolve().parent / "bin" / exe_name
    if _is_executable_regular(bundled):
        return str(bundled)
    for name in ("augmem", "augmem-engine"):
        found = shutil.which(name)
        if found:
            try:
                st_w = Path(found).lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st_w.st_mode) or not stat.S_ISREG(st_w.st_mode):
                continue
            return found
    venv_bin = Path(sys.prefix) / ("Scripts/augmem.exe" if os.name == "nt" else "bin/augmem")
    if _is_executable_regular(venv_bin):
        return str(venv_bin)
    here = Path(__file__).resolve()
    for parent in here.parents:
        cand = parent / "target" / "release" / exe_name
        if _is_executable_regular(cand):
            return str(cand)
    raise EngineError(
        "engine binary not found: build it with scripts/build.sh or set AUGMEM_BIN"
    )


def _supports_port_file(binary: str) -> bool:
    """Return True if the engine CLI advertises --port-file support."""
    if not isinstance(binary, str) or not binary.strip() or _has_ctrl_or_surrogate(binary):
        return False
    try:
        resolved = binary if Path(binary).is_file() else shutil.which(binary)
    except (OSError, ValueError):
        return False
    if not resolved or not isinstance(resolved, str) or _has_ctrl_or_surrogate(resolved):
        return False
    try:
        st_res = Path(resolved).lstat()
    except OSError:
        return False
    if stat.S_ISLNK(st_res.st_mode) or not stat.S_ISREG(st_res.st_mode):
        return False
    try:
        out = subprocess.run(
            [resolved, "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
        )
    except (OSError, ValueError, TypeError, AttributeError, UnicodeDecodeError, subprocess.SubprocessError):
        return False
    combined = (out.stdout or "") + "\n" + (out.stderr or "")
    return "--port-file" in combined


def default_engine_env(models_dir: Optional[str] = None) -> Dict[str, str]:
    """Environment for the nomic in-process encoder, from AUGMEM_MODELS or ./models."""
    raw_dir = models_dir if models_dir is not None else os.environ.get("AUGMEM_MODELS", "models")
    if not isinstance(raw_dir, str) or not raw_dir.strip() or raw_dir != raw_dir.strip() or _has_ctrl_or_surrogate(raw_dir):
        raise EngineError("AUGMEM_MODELS/models_dir must be a trimmed non-empty path without control or surrogate characters")
    try:
        root = Path(raw_dir).resolve()
    except (OSError, RuntimeError) as exc:
        raise EngineError(f"failed to resolve AUGMEM_MODELS/models_dir ({raw_dir}): {exc}") from None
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
            override = os.environ[key]
            if not isinstance(override, str) or not override.strip() or override != override.strip() or _has_ctrl_or_surrogate(override):
                raise EngineError(f"{key} must be a trimmed non-empty string without control or surrogate characters")
            defaults[key] = override
    return defaults



BOOTSTRAP_NAMESPACE = "augmem/meta"
_CLASSES = "# augmem default: every namespace is ambient\n"


def _run(binary: str, args: List[str], env: Dict[str, str], deadline: Optional[float] = None) -> str:
    binary = _validate_binary_arg(binary)
    _validate_env_mapping(env, "env")
    if isinstance(args, (str, bytes, bytearray, memoryview, Mapping)):
        raise EngineError("augmem CLI args must be an iterable of strings, not str/bytes/mapping")
    try:
        arg_list = list(args)
    except TypeError:
        raise EngineError("augmem CLI args must be an iterable of strings") from None
    for arg in arg_list:
        if not isinstance(arg, str) or "\x00" in arg:
            raise EngineError("augmem CLI argument must be a string without NUL bytes")
        _reject_surrogates_in_str(arg, "CLI argument")
    cmd_label = arg_list[0] if arg_list else binary
    try:
        out = subprocess.run([binary, *arg_list], env=env, capture_output=True, text=True,
                             encoding="utf-8", errors="replace",
                             timeout=None if deadline is None else _remaining(deadline))
    except subprocess.TimeoutExpired as exc:
        raise EngineError(f"engine startup timed out in {cmd_label}") from exc
    except (OSError, ValueError) as exc:
        raise EngineError(f"failed to execute {cmd_label}: {exc}") from None
    if out.returncode != 0:
        err_text = out.stderr if isinstance(out.stderr, str) else ""
        # Older engines print the top-level usage for an unknown subcommand. A typed
        # operation that the engine recognizes keeps its own diagnostic.
        cmd = ""
        if arg_list[:2] == ["init", "--shim"] and err_text.startswith("augmem init: requires --client "):
            cmd = "init --shim"
        elif arg_list and arg_list[0] in ("record", "import-md", "export-md"):
            usage = err_text.splitlines()
            if usage and usage[0].startswith("augmem ") and "USAGE:" in usage:
                if not any(line.split()[:2] == ["augmem", arg_list[0]] for line in usage):
                    cmd = " ".join(arg_list[:2]) if arg_list[0] == "record" else arg_list[0]
        if cmd:
            raise EngineError(f"this augmem engine does not support {cmd}; typed records need an engine "
                              f"that provides the augmem {cmd} command (see https://augmentationai.com/download/)")
        msg = _redact_secret(f"{cmd_label} failed: {err_text[-2000:]}", env.get("AUGMEM_AUTH_TOKEN"))
        raise EngineError(msg)
    if not isinstance(out.stdout, str):
        raise EngineError(f"augmem {cmd_label} returned non-text stdout")
    _reject_surrogates_in_str(out.stdout, f"{cmd_label} stdout")
    if len(out.stdout) > _MAX_HTTP_RESPONSE_BYTES or len(out.stdout.encode("utf-8")) > _MAX_HTTP_RESPONSE_BYTES:
        raise EngineError(f"augmem {cmd_label} output exceeds limit ({_MAX_HTTP_RESPONSE_BYTES} bytes)")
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
    try:
        pin = _read_bounded_regular(pin_file, _MAX_PIN_BYTES, "nomic-profile.blake3").decode("utf-8").strip()
        if len(pin) != 64 or any(c not in "0123456789abcdefABCDEF" for c in pin):
            return False
        parsed = _strict_json_loads(
            _read_bounded_regular(profile, _MAX_PROFILE_BYTES, "nomic-profile.json"),
            "nomic-profile.json",
        )
        return isinstance(parsed, dict) and bool(parsed)
    except (EngineError, OSError, ValueError, UnicodeDecodeError):
        return False


def _ensure_profile(binary: str, env: Dict[str, str], meta: Path, deadline: Optional[float] = None) -> Dict[str, str]:
    """Write (once, atomically) the Nomic compatibility profile for the local weights."""
    profile = meta / "nomic-profile.json"
    pin_file = meta / "nomic-profile.blake3"
    version_file = meta / "nomic-profile.version"
    for p_check, lbl in ((profile, "nomic-profile.json"), (pin_file, "nomic-profile.blake3"), (version_file, "nomic-profile.version")):
        try:
            st_c = p_check.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise EngineError(f"augmem failed to inspect {lbl}: {exc}") from None
        if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISREG(st_c.st_mode):
            raise EngineError(f"augmem refuses non-regular or symlink {lbl}: {p_check}")
    version = _call_run(binary, ["--version"], env, deadline=deadline).strip()
    if not version:
        raise EngineError("cannot determine engine version for Nomic profile")
    _reject_surrogates_in_str(version, "engine version")
    if len(version) > _MAX_VERSION_BYTES or len(version.encode("utf-8")) > _MAX_VERSION_BYTES:
        raise EngineError(f"engine version string exceeds maximum size ({_MAX_VERSION_BYTES} bytes)")
    try:
        cached = _read_bounded_regular(version_file, _MAX_VERSION_BYTES, "nomic-profile.version").decode("utf-8").strip()
    except (EngineError, OSError, UnicodeDecodeError):
        cached = None
    if version != cached or not _valid_profile(profile, pin_file):
        try:
            stage_ctx = tempfile.TemporaryDirectory(prefix=".profile-", dir=meta)
        except OSError as exc:
            raise EngineError(f"failed to create temporary profile directory: {exc}") from None
        with stage_ctx as stage:
            tmp_profile = Path(stage) / "profile.json"
            try:
                out = _call_run(binary, ["nomic-profile", "--out", str(tmp_profile)], env, deadline=deadline).strip().splitlines()
            except EngineError as exc:
                if deadline is not None:
                    _remaining(deadline)
                model_path = env.get("AUGMEM_MODEL_PATH", "")
                tok_path = env.get("AUGMEM_TOKENIZER_PATH", "")
                missing = []
                for p in (model_path, tok_path):
                    if not p:
                        continue
                    try:
                        if not Path(p).is_file():
                            missing.append(p)
                    except (OSError, ValueError):
                        missing.append(p)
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
            prof_bytes = _read_bounded_regular(tmp_profile, _MAX_PROFILE_BYTES, "nomic-profile.json")
            _write_private_atomic(profile, prof_bytes, "nomic-profile.json", 0o600)
            _write_private_atomic(pin_file, (pin + "\n").encode("utf-8"), "nomic-profile.blake3", 0o600)
            _write_private_atomic(version_file, (version + "\n").encode("utf-8"), "nomic-profile.version", 0o600)
    raw_pin = _read_bounded_regular(pin_file, _MAX_PIN_BYTES, "nomic-profile.blake3")
    try:
        pin_text = raw_pin.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise EngineError(f"augmem failed to decode nomic-profile.blake3: {exc}") from None
    if len(pin_text) != 64 or any(c not in "0123456789abcdefABCDEF" for c in pin_text):
        raise EngineError("nomic-profile.blake3 contains an invalid BLAKE3 pin")
    return {
        "AUGMEM_NOMIC_COMPATIBILITY": str(profile),
        "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3": pin_text,
    }


def _harden_store_perms(path: Path) -> None:
    """Set 0700 on store directories/subdirs and 0600 on regular files without following symlinks."""
    if os.name != "posix":
        return
    try:
        st_root = path.lstat()
    except OSError:
        return
    if stat.S_ISLNK(st_root.st_mode):
        return
    if stat.S_ISDIR(st_root.st_mode):
        _fchmod_nofollow(path, is_dir=True, mode=0o700)
        for root, dirs, files in os.walk(path, followlinks=False):
            root_p = Path(root)
            for d in dirs:
                dp = root_p / d
                try:
                    if not stat.S_ISLNK(dp.lstat().st_mode):
                        _fchmod_nofollow(dp, is_dir=True, mode=0o700)
                except OSError:
                    continue
            for f in files:
                fp = root_p / f
                try:
                    if stat.S_ISREG(fp.lstat().st_mode):
                        _fchmod_nofollow(fp, is_dir=False, mode=0o600)
                except OSError:
                    continue
    elif stat.S_ISREG(st_root.st_mode):
        _fchmod_nofollow(path, is_dir=False, mode=0o600)


def _check_bootstrap_store_target(store: Path, action: str) -> None:
    try:
        st_store = store.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise EngineError(f"augmem failed to inspect store path: {exc}") from None
    if stat.S_ISLNK(st_store.st_mode):
        raise EngineError(f"augmem refuses to {action} symlink store path: {store}")
    if not (stat.S_ISDIR(st_store.st_mode) or stat.S_ISREG(st_store.st_mode)):
        raise EngineError(f"augmem refuses to {action} non-regular special store path: {store}")
    if stat.S_ISREG(st_store.st_mode) and st_store.st_nlink != 1:
        raise EngineError(f"augmem refuses to {action} hardlinked regular store file: {store}")


def _bootstrap_store(binary: str, env: Dict[str, str], store: Path, meta: Path, deadline: Optional[float] = None) -> None:
    """Atomically seed and encode a brand-new store so an interrupted setup leaves no broken DB."""
    _reject_symlink_ancestors(store, "store")
    _check_bootstrap_store_target(store, "replace")
    try:
        store.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineError(f"augmem failed to create store parent directory ({store.parent}): {exc}") from None
    conf = meta / "classes.conf"
    _write_private_atomic(conf, _CLASSES.encode("utf-8"), "classes.conf", 0o600)
    seed = meta / "seed.jsonl"
    seed_line = (
        json.dumps({
            "id": 1, "namespace": BOOTSTRAP_NAMESPACE, "content": "augmem store initialised",
            "importance": 0.0, "actor": "system:augmem", "source": "augmem-bootstrap",
        }) + "\n"
    ).encode("utf-8")
    _write_private_atomic(seed, seed_line, "seed.jsonl", 0o600)
    try:
        stage_ctx = tempfile.TemporaryDirectory(dir=store.parent, prefix=f".{store.name}.bootstrap.")
    except OSError as exc:
        raise EngineError(f"augmem failed to create bootstrap staging directory: {exc}") from None
    with stage_ctx as stage:
        tmp_store = Path(stage) / "store"
        _call_run(binary, ["ingest", "--from", str(seed), "--store", str(tmp_store), "--conf", str(conf)], env, deadline=deadline)
        _call_run(binary, ["encode", "--store", str(tmp_store)], env, deadline=deadline)
        _harden_store_perms(tmp_store)
        if deadline is not None:
            _remaining(deadline)
        _check_bootstrap_store_target(store, "replace")
        try:
            os.replace(tmp_store, store)
        except OSError as exc:
            raise EngineError(f"augmem failed to install bootstrapped store at {store}: {exc}") from None
        _fsync_dir(store.parent)


def _assert_loopback_host(hostname: Optional[str], port: Optional[int]) -> None:
    """Verify hostname is a numeric loopback IP, or 'localhost' resolving exclusively to loopback."""
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535)):
        raise EngineError("augmem engine URL port must be an integer in 1..65535")
    if not isinstance(hostname, str) or not hostname:
        raise EngineError("augmem only talks to a loopback engine")
    if _has_ctrl_or_surrogate(hostname) or any(ch.isspace() for ch in hostname) or "%" in hostname:
        raise EngineError("augmem refused invalid hostname characters")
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
            if not isinstance(info, (tuple, list)) or len(info) < 5:
                raise EngineError("augmem localhost resolved to malformed address entry")
            sockaddr = info[4]
            if not isinstance(sockaddr, (tuple, list)) or not sockaddr or not isinstance(sockaddr[0], str):
                raise EngineError("augmem localhost resolved to malformed socket address")
            addr = sockaddr[0].split("%", 1)[0]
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
    overwrite = _validate_bool("overwrite", overwrite)
    dest = _validate_path_arg("path", path)
    _reject_degenerate_path(path, dest, "auth_token_file")
    _reject_symlink_ancestors(dest, "auth_token_file")
    try:
        st_dest = dest.lstat()
    except FileNotFoundError:
        st_dest = None
    except OSError as exc:
        raise EngineError(f"failed to inspect auth token file {dest}: {exc}") from exc
    if st_dest is not None:
        if stat.S_ISLNK(st_dest.st_mode):
            raise EngineError(f"augmem refuses to write auth_token_file to a symlink: {dest}")
        if not stat.S_ISREG(st_dest.st_mode):
            raise EngineError(f"augmem refuses to write auth_token_file to a non-regular path: {dest}")
        if st_dest.st_nlink != 1:
            raise EngineError(f"augmem refuses to overwrite hardlinked auth_token_file: {dest}")
    if token is None:
        secret_tok = secrets.token_urlsafe(32)
    else:
        secret_tok = _validate_token_str(token, "augmem auth token")
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineError(f"failed to create directory for auth token file {dest}: {exc}") from None
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    payload = (secret_tok + "\n").encode("utf-8")
    if not overwrite:
        try:
            fd = os.open(dest, flags, 0o600)
        except FileExistsError as exc:
            raise EngineError(f"auth token file already exists: {dest}") from exc
        except OSError as exc:
            raise EngineError(f"failed to create auth token file {dest}: {exc}") from exc
        try:
            _write_all_fd(fd, payload)
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            os.fsync(fd)
        except OSError as exc:
            os.close(fd)
            _safe_unlink(dest)
            raise EngineError(f"failed to write auth token file {dest}: {exc}") from None
        except Exception:
            os.close(fd)
            _safe_unlink(dest)
            raise
        try:
            os.close(fd)
        except OSError as exc:
            _safe_unlink(dest)
            raise EngineError(f"failed to close auth token file {dest}: {exc}") from None
        _fsync_dir(dest.parent)
        return dest
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except OSError as exc:
        raise EngineError(f"failed to create temporary auth token file {tmp_path}: {exc}") from exc
    try:
        _write_all_fd(fd, payload)
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        os.fsync(fd)
    except OSError as exc:
        os.close(fd)
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to write temporary auth token file {tmp_path}: {exc}") from None
    except Exception:
        os.close(fd)
        _safe_unlink(tmp_path)
        raise
    try:
        os.close(fd)
    except OSError as exc:
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to close temporary auth token file ({tmp_path}): {exc}") from None
    try:
        st_post = dest.lstat()
    except FileNotFoundError:
        st_post = None
    except OSError as exc:
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to inspect auth token file {dest}: {exc}") from exc
    if st_post is not None and (stat.S_ISLNK(st_post.st_mode) or not stat.S_ISREG(st_post.st_mode) or st_post.st_nlink != 1):
        _safe_unlink(tmp_path)
        raise EngineError(f"augmem refuses to write auth_token_file to a non-regular or hardlinked path: {dest}")
    try:
        os.replace(tmp_path, dest)
    except OSError as exc:
        _safe_unlink(tmp_path)
        raise EngineError(f"failed to replace auth token file {dest}: {exc}") from None
    _fsync_dir(dest.parent)
    return dest


def _load_auth_token(
    auth_token: Optional[str],
    auth_token_file: Optional[str],
    *,
    strict_token_perms: Optional[bool] = None,
) -> Optional[str]:
    """Load optional HTTP bearer token from explicit arg, file, or environment."""
    if strict_token_perms is not None:
        strict_token_perms = _validate_bool("strict_token_perms", strict_token_perms)
    if auth_token is not None and auth_token_file is not None:
        raise EngineError("pass either auth_token= or auth_token_file=, not both")
    if auth_token is not None:
        return _validate_token_str(auth_token, "augmem auth_token")
    token_path: Optional[str] = os.environ.get("AUGMEM_AUTH_TOKEN_FILE") if auth_token_file is None else auth_token_file
    if token_path is not None:
        p = _validate_path_arg("auth_token_file", token_path)
        _reject_symlink_ancestors(p, "auth_token_file")
        strict = (
            strict_token_perms
            if strict_token_perms is not None
            else os.environ.get("AUGMEM_STRICT_TOKEN_PERMS", "").strip() == "1"
        )
        raw = _read_bounded_regular(
            p,
            _MAX_AUTH_TOKEN_BYTES,
            "auth_token_file",
            strict_mode_0600=strict,
        )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EngineError(f"augmem failed to decode auth_token_file: {exc}") from None
        return _validate_token_str(text, "augmem auth_token_file")
    env_tok = os.environ.get("AUGMEM_AUTH_TOKEN")
    if env_tok is not None:
        return _validate_token_str(env_tok, "AUGMEM_AUTH_TOKEN")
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
        if auth_token_file is not None:
            if isinstance(auth_token_file, (str, os.PathLike)):
                try:
                    atf_s = os.fspath(auth_token_file)
                except (TypeError, ValueError, OSError) as exc:
                    raise EngineError(f"auth_token_file must be a valid filesystem path: {exc}") from None
                if not isinstance(atf_s, str) or not atf_s.strip() or _has_ctrl_or_surrogate(atf_s):
                    raise EngineError("auth_token_file must be a non-empty path without control or surrogate characters")
            else:
                raise EngineError("auth_token_file must be a path string or PathLike")
        self._auth_token: Optional[str] = _load_auth_token(
            auth_token, auth_token_file, strict_token_perms=strict_token_perms
        )
        if store is not None and url is not None:
            raise EngineError("pass either store=PATH or url=..., not both")
        if url is not None:
            if extra_env is not None:
                _validate_env_mapping(extra_env, "extra_env")
            if binary is not None:
                _validate_binary_arg(binary)
            if models_dir is not None:
                if (
                    not isinstance(models_dir, str)
                    or not models_dir.strip()
                    or models_dir != models_dir.strip()
                    or _has_ctrl_or_surrogate(models_dir)
                ):
                    raise EngineError(
                        "AUGMEM_MODELS/models_dir must be a trimmed non-empty path without control or surrogate characters"
                    )
            self.url = _validate_engine_url(url)
        else:
            if not store:
                raise EngineError("pass store=PATH (new engine) or url=... (existing engine)")
            validated_store = _validate_store_arg(store)
            if extra_env is not None:
                _validate_env_mapping(extra_env, "extra_env")
                if (auth_token is not None or auth_token_file is not None) and (
                    extra_env.get("AUGMEM_AUTH_TOKEN_FILE") or extra_env.get("AUGMEM_AUTH_TOKEN")
                ):
                    raise EngineError(
                        "cannot combine AUGMEM_AUTH_TOKEN/AUGMEM_AUTH_TOKEN_FILE in extra_env with explicit auth_token/auth_token_file"
                    )
            binary = _find_binary() if binary is None else _validate_binary_arg(binary)
            env = dict(os.environ)
            selected_models = (extra_env or {}).get("AUGMEM_MODELS") if models_dir is None else models_dir
            env.update(default_engine_env(selected_models))
            env.update(extra_env or {})
            try:
                store_path = Path(validated_store).resolve()
            except (OSError, RuntimeError) as exc:
                raise EngineError(f"augmem failed to resolve store path: {exc}") from None
            meta = Path(str(store_path) + ".augmem")
            try:
                st_meta = meta.lstat()
            except FileNotFoundError:
                st_meta = None
            except OSError as exc:
                raise EngineError(f"augmem failed to inspect meta dir {meta}: {exc}") from None
            if st_meta is not None and (stat.S_ISLNK(st_meta.st_mode) or not stat.S_ISDIR(st_meta.st_mode)):
                raise EngineError(f"augmem refuses non-directory or symlink meta dir: {meta}")
            try:
                meta.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise EngineError(f"augmem failed to create meta dir {meta}: {exc}") from None
            if os.name == "posix":
                _fchmod_nofollow(meta, is_dir=True, mode=0o700)
            with _store_lock(meta, deadline):
                profile_keys = ("AUGMEM_NOMIC_COMPATIBILITY", "AUGMEM_NOMIC_COMPATIBILITY_BLAKE3")
                provided = [key in env for key in profile_keys]
                if any(provided) and not all(provided):
                    raise EngineError("set both Nomic compatibility profile and BLAKE3 pin")
                if all(provided):
                    for key in profile_keys:
                        pval = env.get(key)
                        if not isinstance(pval, str) or not pval.strip() or pval != pval.strip() or _has_ctrl_or_surrogate(pval):
                            raise EngineError(f"{key} must be a trimmed non-empty string without control or surrogate characters")
                if not all(provided):
                    env.update(_ensure_profile(binary, env, meta, deadline=deadline))
                try:
                    st_store = store_path.lstat()
                except FileNotFoundError:
                    st_store = None
                except OSError as exc:
                    raise EngineError(f"augmem failed to inspect store path: {exc}") from None
                if st_store is not None:
                    if stat.S_ISLNK(st_store.st_mode):
                        raise EngineError("augmem refuses a symlink store path")
                    if not (stat.S_ISDIR(st_store.st_mode) or stat.S_ISREG(st_store.st_mode)):
                        raise EngineError("augmem refuses a non-regular special store path")
                    if stat.S_ISREG(st_store.st_mode) and st_store.st_nlink != 1:
                        raise EngineError("augmem refuses a hardlinked regular store file")
                if st_store is None or st_store.st_size == 0:
                    _bootstrap_store(binary, env, store_path, meta, deadline=deadline)
            _remaining(deadline)
            use_port_file = _supports_port_file(binary)
            # stderr goes to a temp file, not a pipe, so a chatty engine can never block on a full pipe
            try:
                self._stderr = tempfile.TemporaryFile()
            except OSError as exc:
                raise EngineError(f"failed to create temporary stderr file: {exc}") from None
            port_dir: Optional[tempfile.TemporaryDirectory[str]] = None
            port_file: Optional[Path] = None
            if use_port_file:
                try:
                    port_dir = tempfile.TemporaryDirectory(prefix="augmem-port-")
                except OSError as exc:
                    self.close()
                    raise EngineError(f"failed to create temporary port directory: {exc}") from None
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
                try:
                    port = _free_port()
                except OSError as exc:
                    self.close()
                    raise EngineError(f"failed to allocate loopback port: {exc}") from None
                cmd = [binary, "start", "--store", str(store_path), "--port", str(port)]
            if auth_token_file:
                try:
                    atf_check = _validate_path_arg("auth_token_file", auth_token_file)
                    _reject_symlink_ancestors(atf_check, "auth_token_file")
                    strict_atf = (
                        strict_token_perms
                        if strict_token_perms is not None
                        else os.environ.get("AUGMEM_STRICT_TOKEN_PERMS", "").strip() == "1"
                    )
                    _read_bounded_regular(
                        atf_check,
                        _MAX_AUTH_TOKEN_BYTES,
                        "auth_token_file",
                        strict_mode_0600=strict_atf,
                    )
                except Exception:
                    self.close()
                    raise
                cmd.extend(["--auth-token-file", str(atf_check)])
            elif self._auth_token is not None and not env.get("AUGMEM_AUTH_TOKEN_FILE"):
                env["AUGMEM_AUTH_TOKEN"] = self._auth_token
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=self._stderr,
                )
            except (OSError, ValueError) as exc:
                if port_dir is not None:
                    port_dir.cleanup()
                self.close()
                raise EngineError(f"failed to start augmem engine ({binary}): {exc}") from None
            if port_file is not None:
                try:
                    bound_port = 0
                    while _remaining(deadline) > 0:
                        if self._proc.poll() is not None:
                            err_tail = _redact_secret(_read_stderr_tail(self._stderr), self._auth_token)[-2000:]
                            raise EngineError(f"augmem engine exited during startup: {err_tail}")
                        try:
                            raw_port = _read_bounded_regular(port_file, _MAX_PORT_FILE_BYTES, "port_file").decode("utf-8").strip()
                        except (EngineError, UnicodeDecodeError):
                            raw_port = ""
                        candidate = _parse_port_text(raw_port)
                        if candidate is not None:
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
                        try:
                            port_dir.cleanup()
                        except OSError:
                            pass
            self.url = f"http://127.0.0.1:{port}"
        try:
            self._wait_ready(deadline)
        except BaseException:
            if self._proc and self._proc.poll() is None:
                try:
                    self._proc.kill()
                    self._proc.wait()
                except OSError:
                    pass
            self.close()
            raise

    # -- lifecycle -----------------------------------------------------------
    def close(self) -> None:
        proc = self._proc
        self._proc = None
        try:
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                else:
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait()
                        except OSError:
                            pass
                    except OSError:
                        pass
        finally:
            stderr = self._stderr
            self._stderr = None
            if stderr is not None:
                try:
                    stderr.close()
                except OSError:
                    pass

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
        method = _validate_http_method(method)
        timeout = _validate_request_timeout(timeout)
        path = _validate_request_path(path)
        if body is not None:
            if not isinstance(body, Mapping):
                raise _InvalidArgument("request JSON body must be a mapping")
            _validate_json_finite(dict(body), "request body")
            try:
                data = json.dumps(body, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, RecursionError) as exc:
                raise _InvalidArgument(f"invalid request JSON body: {exc}") from None
            if len(data) > _MAX_HTTP_RESPONSE_BYTES:
                raise _InvalidArgument(f"request JSON body exceeds limit ({_MAX_HTTP_RESPONSE_BYTES} bytes)")
        else:
            data = None
        try:
            req = urllib.request.Request(self.url + path, data=data, method=method)
        except ValueError as exc:
            raise _InvalidArgument(
                _redact_secret(f"invalid engine request URL: {exc}", self._auth_token)
            ) from None
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self._auth_token is not None:
            if (
                not isinstance(self._auth_token, str)
                or not self._auth_token.strip()
                or not self._auth_token.isascii()
                or any(ch.isspace() for ch in self._auth_token)
                or _has_ctrl_or_surrogate(self._auth_token)
            ):
                raise EngineError("augmem auth_token contains disallowed control, whitespace, non-ASCII, or surrogate character")
            req.add_header("Authorization", f"Bearer {self._auth_token}")
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                expected_len = _validate_content_length_headers(resp.headers, _MAX_HTTP_RESPONSE_BYTES)
                raw = _read_bounded_stream(resp, _MAX_HTTP_RESPONSE_BYTES, "HTTP response")
                if method != "HEAD" and expected_len is not None and len(raw) != expected_len:
                    raise EngineError(
                        f"HTTP response body length ({len(raw)}) does not match Content-Length ({expected_len})"
                    )
        except urllib.error.HTTPError as e:
            try:
                expected_err_len = _validate_content_length_headers(e.headers, _MAX_HTTP_ERROR_BYTES)
                raw = _read_bounded_stream(e, _MAX_HTTP_ERROR_BYTES, "HTTP error response")
                if method != "HEAD" and expected_err_len is not None and len(raw) != expected_err_len:
                    raise EngineError(
                        f"HTTP error response body length ({len(raw)}) does not match Content-Length ({expected_err_len})"
                    )
            finally:
                e.close()
            try:
                payload = _strict_json_loads(raw, f"{method} {path} error")
            except EngineError:
                payload = raw.decode("utf-8", errors="replace")
            if (e.code in (408, 429) or 500 <= e.code < 600) and isinstance(payload, dict) and payload.get("retryable") is True:
                return payload
            err_msg = _redact_secret(f"{method} {path} -> HTTP {e.code}: {payload}", self._auth_token)
            raise EngineError(err_msg) from None
        except (urllib.error.URLError, ConnectionError, socket.timeout, http.client.HTTPException) as e:
            raise _EngineUnavailable(
                _redact_secret(f"engine unreachable at {self.url}: {e}", self._auth_token)
            ) from None
        return _strict_json_loads(raw, f"{method} {path}") if raw else None

    def _wait_ready(self, deadline: float) -> None:
        while True:
            remaining = _remaining(deadline)
            if self._proc and self._proc.poll() is not None:
                err = _redact_secret(_read_stderr_tail(self._stderr), self._auth_token)
                raise EngineError(f"engine exited early: {err[-2000:]}")
            try:
                alive_payload = self._request("GET", "/alive", timeout=min(2, remaining))
            except _EngineUnavailable:
                pass
            else:
                if alive_payload is not None and not isinstance(alive_payload, dict):
                    raise EngineError(f"unexpected /alive response payload: {type(alive_payload).__name__}")
                if isinstance(alive_payload, dict):
                    if "alive" in alive_payload:
                        alive_val = alive_payload["alive"]
                        if not isinstance(alive_val, bool):
                            raise EngineError("unexpected non-boolean /alive field 'alive'")
                        if alive_val is True:
                            return
                    if alive_payload.get("error") is not None or alive_payload.get("retryable") is False:
                        raise EngineError(_redact_secret(f"/alive failed: {alive_payload}", self._auth_token))
            time.sleep(min(.25, _remaining(deadline)))

    # -- public API ----------------------------------------------------------
    def store(self, text: str, namespace: str = "default", actor: Optional[str] = None,
              retries: int = 60) -> Receipt:
        """Save one memory. Returns a Receipt supporting both attribute and dict access."""
        if isinstance(retries, bool) or not isinstance(retries, int) or retries <= 0:
            raise _InvalidArgument("retries must be an integer >= 1")
        if retries > _MAX_STORE_RETRIES:
            raise _InvalidArgument(f"retries must be <= {_MAX_STORE_RETRIES}")
        if not isinstance(text, str) or "\x00" in text:
            raise _InvalidArgument("text must be a string without NUL bytes")
        _reject_surrogates_in_str(text, "text")
        if not isinstance(namespace, str) or _has_ctrl_or_surrogate(namespace):
            raise _InvalidArgument("namespace must be a string without control or surrogate characters")
        if (
            not namespace.strip()
            or namespace != namespace.strip()
            or namespace.startswith("/")
            or namespace.endswith("/")
            or "\\" in namespace
            or "//" in namespace
            or any(not seg.strip() or seg in (".", "..") for seg in namespace.split("/"))
        ):
            raise _InvalidArgument("namespace must be a trimmed non-empty relative path without leading/trailing '/', empty/whitespace segments, '.', '..', '//', or backslashes")
        body: Dict[str, Any] = {"namespace": namespace, "content": text}
        if actor is not None:
            if not isinstance(actor, str) or _has_ctrl_or_surrogate(actor):
                raise _InvalidArgument("actor must be a string without control or surrogate characters")
            if not actor.strip() or actor != actor.strip():
                raise _InvalidArgument("actor must be a trimmed non-empty string when specified")
            body["actor"] = actor
        out: Any = None
        for attempt in range(retries):
            out = self._request("POST", "/save", body)
            if isinstance(out, dict):
                if "retryable" in out and not isinstance(out["retryable"], bool):
                    raise EngineError("save response field 'retryable' must be a boolean")
                if "saved" in out and not isinstance(out["saved"], bool):
                    raise EngineError("save response field 'saved' must be a boolean")
                if out.get("retryable") is True and out.get("saved") is not True:
                    if attempt + 1 < retries:
                        time.sleep(_clamp_retry_after(out.get("retry_after_s")))
                    continue
                if out.get("saved") is not True and (out.get("error") is not None or out.get("retryable") is False):
                    raise EngineError(_redact_secret(f"save failed: {out}", self._auth_token))
            return Receipt.from_payload(out, namespace=namespace)
        raise EngineError(f"save did not complete: {out}")

    @staticmethod
    def _normalize_ns_prefix(namespace: Optional[str]) -> Optional[str]:
        if namespace is None:
            return None
        if not isinstance(namespace, str):
            raise EngineError("augmem namespace must be a string")
        if _has_ctrl_or_surrogate(namespace):
            raise EngineError("augmem namespace contains disallowed control or surrogate character")
        if "\\" in namespace:
            raise EngineError("augmem namespace must not contain backslashes")
        stripped = namespace.strip()
        if stripped.startswith("/") or "//" in stripped:
            raise EngineError("augmem namespace must not start with '/' or contain '.', '..', empty or '//' segments")
        cleaned = stripped.rstrip("/")
        if cleaned and any((not seg.strip()) or seg.strip() in (".", "..") for seg in cleaned.split("/")):
            raise EngineError("augmem namespace must not start with '/' or contain '.', '..', empty or '//' segments")
        return cleaned or None

    @staticmethod
    def _normalize_project_param(project_id: Optional[str]) -> Optional[str]:
        if project_id is None:
            return None
        if not isinstance(project_id, str):
            raise EngineError("augmem project_id must be a string")
        if _has_ctrl_or_surrogate(project_id):
            raise EngineError("augmem project_id contains disallowed control or surrogate character")
        if "\\" in project_id:
            raise EngineError("augmem project_id must not contain backslashes")
        cleaned = project_id.strip()
        if cleaned[:8].lower() == "project:":
            cleaned = cleaned[8:].strip()
        if cleaned and (
            cleaned.startswith("/")
            or "//" in cleaned
            or ("/" in cleaned and not cleaned.rstrip("/"))
            or any(not seg.strip() or seg in (".", "..") for seg in cleaned.rstrip("/").split("/"))
        ):
            raise EngineError("augmem project_id must not start with '/' or contain empty, whitespace, '.', '..', or '//' segments")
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
        if not isinstance(query, str) or "\x00" in query:
            raise _InvalidArgument("query must be a string without NUL bytes")
        _reject_surrogates_in_str(query, "query")
        k = _validate_search_k(k)
        ns_prefix = self._normalize_ns_prefix(namespace)
        proj = self._normalize_project_param(project_id)
        params: Dict[str, Any] = {"q": query, "k": k + 1}
        if ns_prefix is not None:
            params["ns"] = ns_prefix
        if proj is not None:
            params["project"] = proj
        q = urllib.parse.urlencode(params)
        raw_rows = self._request("GET", f"/query?{q}")
        rows = [] if raw_rows is None else raw_rows
        if isinstance(rows, dict):
            reason = rows.get("reason") or rows.get("error") or rows
            raise EngineError(f"search not available yet: {reason}")
        if not isinstance(rows, list):
            raise EngineError(f"unexpected search response payload: {type(rows).__name__}")
        hits: List[Hit] = []
        for row in rows:
            if isinstance(row, list):
                if len(row) < 2:
                    raise EngineError("malformed search hit row")
                raw_id, raw_score = row[0], row[1]
            elif isinstance(row, Mapping):
                raw_id, raw_score = row.get("id"), row.get("score", 0.0)
            else:
                raise EngineError(f"malformed search hit entry: {type(row).__name__}")
            if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id < 0 or raw_id > _MAX_POSITIVE_INT:
                raise EngineError("search hit id must be a bounded non-negative integer")
            if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
                raise EngineError("search hit score must be a finite number")
            try:
                score_f = float(raw_score)
            except OverflowError:
                raise EngineError("search hit score must be a finite number") from None
            if not math.isfinite(score_f):
                raise EngineError("search hit score must be a finite number")
            node = self.retrieve(raw_id)
            if node is None:
                continue
            ns = node.namespace
            if not isinstance(ns, str):
                raise EngineError("retrieved record namespace must be a string")
            if ns == BOOTSTRAP_NAMESPACE:
                continue
            if ns_prefix is not None and not (ns == ns_prefix or ns.startswith(ns_prefix + "/")):
                continue
            if not isinstance(node.text, str):
                raise EngineError("retrieved record text must be a string")
            raw_node = node.raw if isinstance(node, Record) else (dict(node) if isinstance(node, Mapping) else {})
            hits.append(Hit(id=raw_id, score=score_f, text=node.text,
                            namespace=ns, raw=raw_node))
            if len(hits) == k:
                break
        return hits

    def retrieve(self, node_id: int) -> Optional[Record]:
        """Fetch one stored record by id as a Record (attribute + dict hybrid)."""
        if isinstance(node_id, bool) or not isinstance(node_id, int) or node_id < 0 or node_id > _MAX_POSITIVE_INT:
            raise _InvalidArgument(f"augmem node_id must be an integer in 0..{_MAX_POSITIVE_INT}")
        out = self._request("GET", f"/node/{node_id}")
        if out is None:
            return None
        if (
            isinstance(out, Mapping)
            and "content" not in out
            and "text" not in out
            and (out.get("error") is not None or out.get("retryable") is not None)
        ):
            raise EngineError(_redact_secret(f"retrieve failed: {out}", self._auth_token))
        rec = Record.from_payload(out, fallback_id=node_id)
        if rec.id != node_id:
            raise EngineError(f"augmem retrieved record id mismatch: expected {node_id}, got {rec.id}")
        return rec

    def context(
        self,
        query: str,
        k: int = 8,
        namespace: Optional[str] = None,
        project_id: Optional[str] = None,
        render: Optional[str] = None,
    ) -> Any:
        """Model-ready, source-cited context block for a question (GET /context)."""
        if not isinstance(query, str) or "\x00" in query:
            raise _InvalidArgument("query must be a string without NUL bytes")
        _reject_surrogates_in_str(query, "query")
        k = _validate_search_k(k)
        ns_prefix = self._normalize_ns_prefix(namespace)
        proj = self._normalize_project_param(project_id)
        params: Dict[str, Any] = {"q": query, "k": k}
        if ns_prefix is not None:
            params["ns"] = ns_prefix
        if proj is not None:
            params["project"] = proj
        if render is not None:
            if not isinstance(render, str) or render not in ("v2", "v3"):
                raise EngineError("augmem render must be 'v2' or 'v3'")
            params["render"] = render
        q = urllib.parse.urlencode(params)
        out = self._request("GET", f"/context?{q}")
        if (
            isinstance(out, Mapping)
            and "context" not in out
            and "text" not in out
            and "blocks" not in out
            and (out.get("error") is not None or out.get("retryable") is not None)
        ):
            raise EngineError(_redact_secret(f"context failed: {out}", self._auth_token))
        if out is not None and not isinstance(out, (Mapping, str)):
            raise EngineError(f"unexpected context response payload: {type(out).__name__}")
        return out

    def health(self) -> Any:
        out = self._request("GET", "/health")
        if out is not None and not isinstance(out, Mapping):
            raise EngineError(f"unexpected /health response payload: {type(out).__name__}")
        if isinstance(out, Mapping) and (out.get("error") is not None or out.get("retryable") is False):
            raise EngineError(_redact_secret(f"/health failed: {out}", self._auth_token))
        return out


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
        self._open_lock_loop: Optional[asyncio.AbstractEventLoop] = None

    def _get_open_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._open_lock is None or self._open_lock_loop is not loop:
            self._open_lock = asyncio.Lock()
            self._open_lock_loop = loop
        return self._open_lock

    @classmethod
    async def connect(cls, *args: Any, **kwargs: Any) -> "AsyncMemory":
        client = cls(*args, **kwargs)
        await client.open()
        return client

    async def open(self) -> "AsyncMemory":
        if self._mem is not None:
            return self
        async with self._get_open_lock():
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
        if self._open_lock is not None and self._open_lock_loop is asyncio.get_running_loop():
            async with self._open_lock:
                mem = self._mem
                self._mem = None
                if mem is not None:
                    await asyncio.to_thread(mem.close)
        else:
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

    def __post_init__(self) -> None:
        if (
            isinstance(self.id, bool)
            or not isinstance(self.id, int)
            or self.id <= 0
            or self.id > _MAX_POSITIVE_INT
        ):
            raise EngineError(f"augmem typed record field 'id' must be a positive integer <= {_MAX_POSITIVE_INT}")
        if self.supersedes is not None and (
            isinstance(self.supersedes, bool)
            or not isinstance(self.supersedes, int)
            or self.supersedes <= 0
            or self.supersedes > _MAX_POSITIVE_INT
        ):
            raise EngineError(
                f"augmem typed record field 'supersedes' must be a positive integer <= {_MAX_POSITIVE_INT} or null"
            )
        if self.superseded_by is not None and (
            isinstance(self.superseded_by, bool)
            or not isinstance(self.superseded_by, int)
            or self.superseded_by <= 0
            or self.superseded_by > _MAX_POSITIVE_INT
        ):
            raise EngineError(
                f"augmem typed record field 'superseded_by' must be a positive integer <= {_MAX_POSITIVE_INT} or null"
            )
        if self.supersedes == self.id or self.superseded_by == self.id or (
            self.supersedes is not None and self.supersedes == self.superseded_by
        ):
            raise EngineError("augmem typed record contains self-referential or cyclic supersession link")
        if (
            isinstance(self.created_at, bool)
            or not isinstance(self.created_at, int)
            or self.created_at < 0
            or self.created_at > _MAX_POSITIVE_INT
        ):
            raise EngineError(
                f"augmem typed record field 'created_at' must be a non-negative integer <= {_MAX_POSITIVE_INT}"
            )
        for sfield in ("kind", "slug", "title", "scope", "body"):
            sval = getattr(self, sfield)
            if not isinstance(sval, str):
                raise EngineError(f"augmem typed record field {sfield!r} must be a string")
            if "\x00" in sval:
                raise EngineError(f"augmem typed record field {sfield!r} must not contain NUL bytes")
            _reject_surrogates_in_str(sval, f"typed record {sfield}")
            if sfield in ("kind", "slug", "scope"):
                if not sval.strip() or sval != sval.strip():
                    raise EngineError(f"augmem typed record field {sfield!r} must be a non-empty trimmed string")
                if _has_ctrl_or_surrogate(sval, allow_newlines=False):
                    raise EngineError(
                        f"augmem typed record field {sfield!r} contains disallowed control or surrogate character"
                    )
        if self.kind not in TYPED_KINDS:
            raise EngineError(f"augmem typed record field 'kind' must be one of {', '.join(TYPED_KINDS)}")
        if not isinstance(self.triggers, list):
            raise EngineError("augmem typed record field 'triggers' must be a list")
        for t in self.triggers:
            if not isinstance(t, str):
                raise EngineError("augmem typed record field 'triggers' entries must be strings")
            if not t.strip():
                raise EngineError("augmem typed record field 'triggers' entries must not be empty")
            if "\x00" in t:
                raise EngineError("augmem typed record field 'triggers' entries must not contain NUL bytes")
            _reject_surrogates_in_str(t, "typed record trigger")
            if _has_ctrl_or_surrogate(t, allow_newlines=False):
                raise EngineError("augmem typed record field 'triggers' contains disallowed control character")
        if not isinstance(self.feedback, Mapping):
            raise EngineError("augmem typed record field 'feedback' must be a mapping")
        _validate_json_finite(dict(self.feedback), "typed record feedback")
        if not isinstance(self.score, Mapping):
            raise EngineError("augmem typed record field 'score' must be a mapping")
        _validate_json_finite(dict(self.score), "typed record score")
        if not isinstance(self.raw, Mapping):
            raise EngineError("augmem typed record field 'raw' must be a mapping")
        _validate_json_finite(dict(self.raw), "typed record raw")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TypedRecord":
        if not isinstance(data, dict):
            raise EngineError("augmem typed record payload must be a JSON object")
        for req in ("id", "kind", "slug", "title", "scope", "body"):
            if req not in data:
                raise EngineError(f"augmem typed record payload missing field {req!r}")
        raw_id = data["id"]
        if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0 or raw_id > _MAX_POSITIVE_INT:
            raise EngineError(f"augmem typed record field 'id' must be a positive integer <= {_MAX_POSITIVE_INT}")
        sup = data.get("supersedes")
        if sup is not None and (
            isinstance(sup, bool) or not isinstance(sup, int) or sup <= 0 or sup > _MAX_POSITIVE_INT
        ):
            raise EngineError(
                f"augmem typed record field 'supersedes' must be a positive integer <= {_MAX_POSITIVE_INT} or null"
            )
        sup_by = data.get("superseded_by")
        if sup_by is not None and (
            isinstance(sup_by, bool) or not isinstance(sup_by, int) or sup_by <= 0 or sup_by > _MAX_POSITIVE_INT
        ):
            raise EngineError(
                f"augmem typed record field 'superseded_by' must be a positive integer <= {_MAX_POSITIVE_INT} or null"
            )
        if sup == raw_id or sup_by == raw_id or (sup is not None and sup == sup_by):
            raise EngineError("augmem typed record contains self-referential or cyclic supersession link")
        raw_created = data.get("created_at", 0)
        if raw_created is None:
            raw_created = 0
        if isinstance(raw_created, bool) or not isinstance(raw_created, int) or raw_created < 0 or raw_created > _MAX_POSITIVE_INT:
            raise EngineError(f"augmem typed record field 'created_at' must be a non-negative integer <= {_MAX_POSITIVE_INT}")
        for sfield in ("kind", "slug", "title", "scope", "body"):
            sval = data[sfield]
            if not isinstance(sval, str):
                raise EngineError(f"augmem typed record field {sfield!r} must be a string")
            _reject_surrogates_in_str(sval, f"typed record {sfield}")
        raw_triggers = data.get("triggers")
        if raw_triggers is None:
            raw_triggers = []
        if not isinstance(raw_triggers, list):
            raise EngineError("augmem typed record field 'triggers' must be a list")
        trig_list: List[str] = []
        for t in raw_triggers:
            if not isinstance(t, str):
                raise EngineError("augmem typed record field 'triggers' entries must be strings")
            _reject_surrogates_in_str(t, "typed record trigger")
            trig_list.append(t)
        raw_feedback = data.get("feedback")
        if raw_feedback is None:
            raw_feedback = {}
        if not isinstance(raw_feedback, dict):
            raise EngineError("augmem typed record field 'feedback' must be a JSON object")
        _validate_json_finite(raw_feedback, "typed record feedback")
        raw_score = data.get("score")
        if raw_score is None:
            raw_score = {}
        if not isinstance(raw_score, dict):
            raise EngineError("augmem typed record field 'score' must be a JSON object")
        _validate_json_finite(raw_score, "typed record score")
        return cls(
            id=raw_id,
            kind=data["kind"],
            slug=data["slug"],
            title=data["title"],
            scope=data["scope"],
            body=data["body"],
            triggers=trig_list,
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

    def __post_init__(self) -> None:
        if not isinstance(self.record, TypedRecord):
            raise EngineError("augmem typed match field 'record' must be a TypedRecord")
        if not isinstance(self.matched_triggers, list):
            raise EngineError("augmem typed match field 'matched_triggers' must be a list")
        for t in self.matched_triggers:
            if not isinstance(t, str):
                raise EngineError("augmem typed match field 'matched_triggers' entries must be strings")
            if not t.strip():
                raise EngineError("augmem typed match field 'matched_triggers' entries must not be empty")
            if "\x00" in t:
                raise EngineError("augmem typed match field 'matched_triggers' entries must not contain NUL bytes")
            _reject_surrogates_in_str(t, "typed match trigger")
            if _has_ctrl_or_surrogate(t, allow_newlines=False):
                raise EngineError("augmem typed match field 'matched_triggers' contains disallowed control character")
        if not isinstance(self.matched_discriminating_tokens, list):
            raise EngineError("augmem typed match field 'matched_discriminating_tokens' must be a list")
        for t in self.matched_discriminating_tokens:
            if not isinstance(t, str):
                raise EngineError("augmem typed match field 'matched_discriminating_tokens' entries must be strings")
            if not t.strip():
                raise EngineError("augmem typed match field 'matched_discriminating_tokens' entries must not be empty")
            if "\x00" in t:
                raise EngineError("augmem typed match field 'matched_discriminating_tokens' entries must not contain NUL bytes")
            _reject_surrogates_in_str(t, "typed match token")
            if _has_ctrl_or_surrogate(t, allow_newlines=False):
                raise EngineError(
                    "augmem typed match field 'matched_discriminating_tokens' contains disallowed control character"
                )
        if not isinstance(self.raw, Mapping):
            raise EngineError("augmem typed match field 'raw' must be a mapping")
        _validate_json_finite(dict(self.raw), "typed match raw")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TypedMatch":
        if not isinstance(data, dict) or not isinstance(data.get("record"), dict):
            raise EngineError("augmem typed match payload missing 'record' object")
        mt = data.get("matched_triggers")
        if mt is None:
            mt = []
        if not isinstance(mt, list):
            raise EngineError("augmem typed match field 'matched_triggers' must be a list")
        mt_list: List[str] = []
        for t in mt:
            if not isinstance(t, str):
                raise EngineError("augmem typed match field 'matched_triggers' entries must be strings")
            _reject_surrogates_in_str(t, "typed match trigger")
            mt_list.append(t)
        mdt = data.get("matched_discriminating_tokens")
        if mdt is None:
            mdt = []
        if not isinstance(mdt, list):
            raise EngineError("augmem typed match field 'matched_discriminating_tokens' must be a list")
        mdt_list: List[str] = []
        for t in mdt:
            if not isinstance(t, str):
                raise EngineError("augmem typed match field 'matched_discriminating_tokens' entries must be strings")
            _reject_surrogates_in_str(t, "typed match token")
            mdt_list.append(t)
        return cls(
            record=TypedRecord.from_dict(data["record"]),
            matched_triggers=mt_list,
            matched_discriminating_tokens=mdt_list,
            raw=dict(data),
        )


def _validate_text(label: str, value: Any, *, allow_newlines: bool = False, trimmed: bool = False) -> str:
    if not isinstance(value, str):
        raise EngineError(f"augmem {label} must be a string")
    if not value.strip():
        raise EngineError(f"augmem {label} must not be empty")
    if trimmed and value != value.strip():
        raise EngineError(f"augmem {label} must not have leading or trailing whitespace")
    if _has_ctrl_or_surrogate(value, allow_newlines=allow_newlines):
        raise EngineError(f"augmem {label} contains disallowed control or surrogate character")
    return value


def _validate_positive_int(label: str, value: Any, *, max_value: int = _MAX_POSITIVE_INT) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0 or value > max_value:
        raise EngineError(f"augmem {label} must be an integer in 1..{max_value}")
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
    if isinstance(items, (str, bytes, bytearray, memoryview, Mapping)):
        raise EngineError(f"augmem {label} must be an iterable of strings, not a single string or mapping")
    try:
        it = iter(items)
    except TypeError:
        raise EngineError(f"augmem {label} must be an iterable of strings") from None
    cleaned: List[str] = []
    for item in it:
        if len(cleaned) >= _MAX_CSV_ITEMS:
            raise EngineError(f"augmem {label} exceeds maximum item count ({_MAX_CSV_ITEMS})")
        s = _validate_text(label, item, trimmed=True)
        if "," in s:
            raise EngineError(f"augmem {label} item must not contain comma ','")
        if len(s) > _MAX_CSV_ITEM_LEN:
            raise EngineError(f"augmem {label} item exceeds maximum length ({_MAX_CSV_ITEM_LEN})")
        cleaned.append(s)
    return cleaned


def _validate_shim_targets(targets: Iterable[str]) -> List[str]:
    items = _validate_csv_items("targets", targets)
    if not items:
        raise EngineError("augmem targets must not be empty when specified")
    seen: set[str] = set()
    for name in items:
        if name in (".", "..") or "/" in name or "\\" in name or ".." in name:
            raise EngineError(f"augmem shim target contains disallowed path segment: {name!r}")
        if name.startswith("-") or any(ch.isspace() for ch in name):
            raise EngineError(f"augmem shim target must not start with '-' or contain whitespace: {name!r}")
        if name in seen:
            raise EngineError(f"augmem shim targets contain duplicate entry: {name!r}")
        seen.add(name)
    return items


def _validate_path_arg(label: str, raw: Union[str, os.PathLike[str]]) -> Path:
    if not isinstance(raw, (str, os.PathLike)):
        raise EngineError(f"augmem {label} must be a filesystem path")
    try:
        fs_val = os.fspath(raw)
    except (TypeError, ValueError, OSError) as exc:
        raise EngineError(f"augmem {label} must be a filesystem path: {exc}") from None
    text = _validate_text(label, fs_val)
    if text != text.strip():
        raise EngineError(f"augmem {label} path must not have leading or trailing whitespace")
    return Path(text)


def _validate_store_arg(store: Union[str, os.PathLike[str]]) -> str:
    p = _validate_path_arg("store", store)
    _reject_degenerate_path(store, p, "store")
    try:
        st = p.lstat()
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise EngineError(f"augmem failed to inspect store path: {exc}") from None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise EngineError("augmem refuses a symlink store path")
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise EngineError("augmem refuses a non-regular special store path")
        if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
            raise EngineError("augmem refuses a hardlinked regular store file")
    _reject_symlink_ancestors(p, "store")
    return str(p)


def _validate_env_mapping(env: Any, label: str = "augmem env") -> None:
    if not isinstance(env, Mapping):
        raise EngineError(f"{label} must be a mapping of strings")
    for ek, ev in env.items():
        if (
            not isinstance(ek, str)
            or not ek.strip()
            or any(ch.isspace() for ch in ek)
            or "\x00" in ek
            or "=" in ek
            or _has_ctrl_or_surrogate(ek)
        ):
            raise EngineError(f"{label} keys must be non-empty strings without whitespace, NUL, control, surrogate, or '='")
        if not isinstance(ev, str) or "\x00" in ev:
            raise EngineError(f"{label} values must be strings without NUL bytes")
        _reject_surrogates_in_str(ek, f"{label} key")
        _reject_surrogates_in_str(ev, f"{label} value")


def _cli_env(extra_env: Optional[Dict[str, str]] = None, *, strip_store: bool = True) -> Dict[str, str]:
    strip_store = _validate_bool("strip_store", strip_store)
    env = dict(os.environ)
    if strip_store:
        env.pop("AUGMEM_STORE", None)
    if extra_env is not None:
        _validate_env_mapping(extra_env, "augmem env")
        env.update(extra_env)
    return env


def _run_json_cli(binary: Optional[str], args: List[str], env: Dict[str, str]) -> Dict[str, Any]:
    bin_path = _find_binary() if binary is None else _validate_binary_arg(binary)
    cmd_label = args[0] if args else "cli"
    raw = _run(bin_path, args, env).strip()
    if not raw:
        raise EngineError(f"augmem {cmd_label} produced empty JSON output")
    _reject_surrogates_in_str(raw, cmd_label)
    if len(raw) > _MAX_HTTP_RESPONSE_BYTES or len(raw.encode("utf-8")) > _MAX_HTTP_RESPONSE_BYTES:
        raise EngineError(f"augmem {cmd_label} output exceeds limit ({_MAX_HTTP_RESPONSE_BYTES} bytes)")
    parsed = _strict_json_loads(raw, cmd_label)
    if not isinstance(parsed, dict):
        raise EngineError(f"augmem {cmd_label} returned non-object JSON payload")
    if "ok" in parsed and not isinstance(parsed["ok"], bool):
        raise EngineError(f"augmem {cmd_label} returned non-boolean 'ok' field")
    if parsed.get("ok") is False or parsed.get("error") is not None:
        err_msg = _redact_secret(
            f"augmem {cmd_label} reported failure: {parsed}",
            env.get("AUGMEM_AUTH_TOKEN") if isinstance(env, Mapping) else None,
        )
        raise EngineError(err_msg)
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
    slug_s = _validate_text("slug", slug, trimmed=True)
    title_s = _validate_text("title", title)
    body_s = _validate_text("body", body, allow_newlines=True)
    scope_s = _validate_text("scope", scope, trimmed=True)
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
        args.extend(["--actor", _validate_text("actor", actor, trimmed=True)])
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
        args.extend(["--scope", _validate_text("scope", scope, trimmed=True)])
    if _validate_bool("include_superseded", include_superseded):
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
    lim = _validate_positive_int("limit", limit, max_value=_MAX_MATCH_LIMIT)
    args = ["record", "match", "--store", store_str, "--query", query_s, "--limit", str(lim)]
    if scope is not None:
        args.extend(["--scope", _validate_text("scope", scope, trimmed=True)])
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
        args.extend(["--actor", _validate_text("actor", actor, trimmed=True)])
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
    _reject_symlink_ancestors(src, "Markdown source")
    try:
        st_src = src.lstat()
    except FileNotFoundError:
        raise EngineError(f"augmem Markdown source file not found: {src}") from None
    except OSError as exc:
        raise EngineError(f"augmem failed to inspect Markdown source file: {exc}") from None
    if stat.S_ISLNK(st_src.st_mode):
        raise EngineError("augmem refuses to import Markdown from a symlink")
    if not stat.S_ISREG(st_src.st_mode):
        raise EngineError(f"augmem Markdown source is not a regular file: {src}")
    if st_src.st_size < 0 or st_src.st_size > _MAX_HTTP_RESPONSE_BYTES:
        raise EngineError(f"augmem Markdown source file exceeds maximum size ({_MAX_HTTP_RESPONSE_BYTES} bytes): {src}")
    try:
        src_res = src.resolve()
        store_res = Path(store_str).resolve()
        meta_res = Path(str(store_res) + ".augmem").resolve()
        if (
            src_res == store_res
            or store_res in src_res.parents
            or src_res == meta_res
            or meta_res in src_res.parents
        ):
            raise EngineError("augmem refuses Markdown import from store or metadata path")
    except (OSError, RuntimeError) as exc:
        raise EngineError(f"augmem failed to resolve Markdown source path: {exc}") from None
    args = [
        "import-md",
        "--store",
        store_str,
        "--from",
        str(src),
        "--kind",
        _validate_kind(kind),
        "--scope",
        _validate_text("scope", scope, trimmed=True),
    ]
    if actor is not None:
        args.extend(["--actor", _validate_text("actor", actor, trimmed=True)])
    if _validate_bool("dry_run", dry_run):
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
        args.extend(["--scope", _validate_text("scope", scope, trimmed=True)])
    if _validate_bool("include_superseded", include_superseded):
        args.append("--include-superseded")
    if out is not None:
        out_p = _validate_path_arg("out", out)
        _reject_degenerate_path(out, out_p, "Markdown export target")
        _reject_symlink_ancestors(out_p, "Markdown export")
        try:
            st_out = out_p.lstat()
        except FileNotFoundError:
            st_out = None
        except OSError as exc:
            raise EngineError(f"augmem failed to inspect Markdown export target: {exc}") from None
        if st_out is not None:
            if stat.S_ISLNK(st_out.st_mode):
                raise EngineError("augmem refuses to write Markdown export to a symlink")
            if stat.S_ISDIR(st_out.st_mode):
                raise EngineError(f"augmem Markdown export target is a directory: {out_p}")
            if not stat.S_ISREG(st_out.st_mode):
                raise EngineError(f"augmem refuses to write Markdown export to a non-regular path: {out_p}")
            if st_out.st_nlink != 1:
                raise EngineError(f"augmem refuses to write Markdown export to a hardlinked file: {out_p}")
        try:
            out_res = out_p.resolve()
            store_res = Path(store_str).resolve()
            meta_res = Path(str(store_res) + ".augmem").resolve()
            if (
                out_res == store_res
                or store_res in out_res.parents
                or out_res == meta_res
                or meta_res in out_res.parents
            ):
                raise EngineError("augmem refuses Markdown export inside or overwriting store path")
        except (OSError, RuntimeError) as exc:
            raise EngineError(f"augmem failed to resolve Markdown export target: {exc}") from None
        args.extend(["--out", str(out_p)])
        return _run_json_cli(binary, args, _cli_env(env))
    bin_path = _find_binary() if binary is None else _validate_binary_arg(binary)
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
    _reject_symlink_ancestors(root_p, "shim root")
    try:
        st_root = root_p.lstat()
    except FileNotFoundError:
        raise EngineError(f"augmem shim root directory not found: {root_p}") from None
    except OSError as exc:
        raise EngineError(f"augmem failed to inspect shim root directory: {exc}") from None
    if stat.S_ISLNK(st_root.st_mode):
        raise EngineError("augmem refuses a symlink shim root directory")
    if not stat.S_ISDIR(st_root.st_mode):
        raise EngineError(f"augmem shim root directory not found: {root_p}")
    args = ["init", "--shim", "--root", str(root_p)]
    if store is not None:
        args.extend(["--store", _validate_store_arg(store)])
    if targets is not None:
        target_list = _validate_shim_targets(targets)
        args.extend(["--targets", ",".join(target_list)])
    if bin_path is not None:
        args.extend(["--bin", _validate_binary_arg(bin_path)])
    if _validate_bool("dry_run", dry_run):
        args.append("--dry-run")
    return _run_json_cli(binary, args, _cli_env(env, strip_store=store is not None))
