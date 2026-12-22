#!/usr/bin/env python3
"""Fail if a Linux binary needs a newer glibc than the declared floor (default 2.36, Debian 12).

Reads the version tags in the binary's dynamic section with `readelf` (binutils): required versions (`readelf -V`) and the
versions on undefined symbols (`readelf --dyn-syms`), weak ones included. A weak reference to a newer glibc does not stop
the program, but the dynamic loader prints "weak version `GLIBC_2.39' not found" on every start on an older system, which is
what v0.3.0 and v0.3.1 did on Debian 12.

usage: check-glibc-floor.py [--max 2.36] BINARY      exit 0 = within the floor, 1 = above it, 2 = could not check
       check-glibc-floor.py --self-test               checks the parser on built-in samples
"""
from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys

TAG = re.compile(r"\bGLIBC_(\d{1,8}(?:\.\d{1,8}){1,5})(?![.\w])", re.ASCII)
FLOOR_RE = re.compile(r"^\d{1,8}(?:\.\d{1,8}){1,5}$", re.ASCII)
PRIVATE = re.compile(r"\bGLIBC_PRIVATE\b")  # the C library's own internal version: no stock system promises it, so a reference is refused
_MAX_READELF_BYTES = 64 * 1024 * 1024


def _has_ctrl_or_surrogate(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _validate_floor_tuple(floor: tuple[int, ...]) -> tuple[int, ...]:
    if not isinstance(floor, tuple) or len(floor) < 2 or len(floor) > 6:
        raise ValueError(f"invalid glibc floor tuple: {floor!r}")
    for part in floor:
        if isinstance(part, bool) or not isinstance(part, int) or part < 0 or part > 99_999_999:
            raise ValueError(f"invalid glibc floor component: {floor!r}")
    if floor[0] < 1:
        raise ValueError(f"invalid glibc major version in floor tuple: {floor!r}")
    return floor


def _ver_key(ver: tuple[int, ...]) -> tuple[int, ...]:
    ver = _validate_floor_tuple(ver)
    trimmed = list(ver)
    while len(trimmed) > 1 and trimmed[-1] == 0:
        trimmed.pop()
    return tuple(trimmed)


def _parse_floor(raw: str) -> tuple[int, ...]:
    if not isinstance(raw, str) or not raw.isascii() or not FLOOR_RE.fullmatch(raw):
        raise ValueError(f"invalid glibc floor version: {raw!r}")
    parts = raw.split(".")
    if any(p != "0" and p.startswith("0") for p in parts) or int(parts[0]) < 1:
        raise ValueError(f"invalid glibc floor version: {raw!r}")
    return tuple(int(p) for p in parts)


def parse_versions(text: str) -> list[tuple[int, ...]]:
    if not isinstance(text, str):
        raise ValueError(f"parse_versions requires text string, got {type(text).__name__}")
    if "\x00" in text:
        raise ValueError("parse_versions input contains unexpected NUL byte")
    if any(
        (ord(ch) < 32 and ch not in ("\n", "\r", "\t")) or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in text
    ):
        raise ValueError("parse_versions input contains disallowed control or surrogate character")
    if len(text) > _MAX_READELF_BYTES:
        raise ValueError(f"parse_versions input exceeded cap ({_MAX_READELF_BYTES} chars)")
    found: set[tuple[int, ...]] = set()
    for m in TAG.finditer(text):
        found.add(_parse_floor(m.group(1)))
    return sorted(found, key=_ver_key)


def readelf(args: list[str], path: str) -> str:
    if not isinstance(path, str) or not path.strip() or path != path.strip() or _has_ctrl_or_surrogate(path):
        raise ValueError(f"invalid binary path: {path!r}")
    if not isinstance(args, (list, tuple)) or not args or any(
        not isinstance(arg, str)
        or not arg.strip()
        or _has_ctrl_or_surrogate(arg)
        or any(ch.isspace() for ch in arg)
        or not arg.startswith("-")
        or arg in ("-", "--")
        for arg in args
    ):
        raise ValueError(f"invalid readelf args: {args!r}")
    out = subprocess.run(
        ["readelf", "--wide", *args, "--", path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    ).stdout
    if not isinstance(out, str) or len(out) > _MAX_READELF_BYTES:
        raise ValueError(f"readelf output exceeded cap ({_MAX_READELF_BYTES} chars)")
    if "\x00" in out:
        raise ValueError("readelf output contains unexpected NUL byte")
    if any(
        (ord(ch) < 32 and ch not in ("\n", "\r", "\t")) or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in out
    ):
        raise ValueError("readelf output contains disallowed control or surrogate character")
    return out


def check(path: str, floor: tuple[int, ...]) -> tuple[bool, list[tuple[int, ...]], bool]:
    if not isinstance(path, str) or not path.strip() or path != path.strip() or _has_ctrl_or_surrogate(path):
        raise ValueError(f"invalid binary path: {path!r}")
    floor = _validate_floor_tuple(floor)
    from pathlib import Path as _Path
    for anc in _Path(path).parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"binary ancestor directory not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise ValueError(f"refusing symlink or non-directory ancestor for binary: {anc}")
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError(f"refusing symlink or non-regular/hardlinked binary: {path}")
    if st.st_size < 4:
        raise ValueError(f"binary too small to be a valid ELF executable ({st.st_size} bytes): {path}")
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        raise ValueError(f"failed to open binary {path}: {exc}") from None
    try:
        st_open = os.fstat(fd)
        if (
            not stat.S_ISREG(st_open.st_mode)
            or st_open.st_nlink != 1
            or (st_open.st_dev, st_open.st_ino, st_open.st_mode, st_open.st_size, st_open.st_mtime_ns)
            != (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)
        ):
            raise ValueError(f"binary modified during pre-readelf check: {path}")
        magic = os.read(fd, 4)
    finally:
        os.close(fd)
    if magic != b"\x7fELF":
        raise ValueError(f"binary is not an ELF executable: {path}")
    ver_text = readelf(["-V"], path)
    try:
        st_mid = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"binary disappeared or inaccessible mid-check ({path}): {exc}") from None
    if (
        stat.S_ISLNK(st_mid.st_mode)
        or not stat.S_ISREG(st_mid.st_mode)
        or st_mid.st_nlink != 1
        or (st_mid.st_dev, st_mid.st_ino, st_mid.st_mode, st_mid.st_size, st_mid.st_mtime_ns)
        != (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)
    ):
        raise ValueError(f"binary replaced or modified mid-glibc floor check: {path}")
    text = ver_text + "\n" + readelf(["--dyn-syms"], path)
    try:
        st_post = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"binary disappeared or inaccessible after check ({path}): {exc}") from None
    if (
        stat.S_ISLNK(st_post.st_mode)
        or not stat.S_ISREG(st_post.st_mode)
        or st_post.st_nlink != 1
        or (st_post.st_dev, st_post.st_ino, st_post.st_mode, st_post.st_size, st_post.st_mtime_ns)
        != (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)
    ):
        raise ValueError(f"binary replaced or modified during glibc floor check: {path}")
    seen = parse_versions(text)
    private = bool(PRIVATE.search(text))
    if not seen:
        raise ValueError("no GLIBC version tags found (not a glibc-linked ELF binary?)")
    return _ver_key(max(seen, key=_ver_key)) <= _ver_key(floor) and not private, seen, private


def self_test() -> int:
    need = "  0x0010:   Name: GLIBC_2.39  Flags: none  Version: 9\n  0x0020:   Name: GLIBC_2.17  Flags: none  Version: 8\n"
    syms = "     8: 0000000000000000     0 FUNC    WEAK   DEFAULT  UND pidfd_spawnp@GLIBC_2.39 (9)\n"
    fine = "     3: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND memcpy@GLIBC_2.14 (2)\n     4: 0 0 FUNC GLOBAL DEFAULT UND x@GLIBC_2.2.5 (3)\n"
    ok = (
        parse_versions(need) == [(2, 17), (2, 39)]
        and parse_versions(syms) == [(2, 39)]
        and parse_versions(fine) == [(2, 2, 5), (2, 14)]
        and max(parse_versions(fine)) <= (2, 36)
        and max(parse_versions(need + syms)) > (2, 36)
        and parse_versions("GLIBCXX_3.4.30 libc.so.6") == []
        and PRIVATE.search("x@GLIBC_PRIVATE (4)") is not None
        and PRIVATE.search(need + syms + fine) is None
        and PRIVATE.search("GLIBC_PRIVATEX") is None
    )
    print("self-test " + ("ok" if ok else "BAD"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", nargs="?")
    ap.add_argument("--max", default="2.36")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not a.binary:
        ap.error("a binary path is required")
    try:
        floor = _parse_floor(a.max)
        ok, seen, private = check(a.binary, floor)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"glibc floor: could not check {a.binary}: {e}", file=sys.stderr)
        return 2
    top_ver = max(seen, key=_ver_key)
    above = _ver_key(top_ver) > _ver_key(floor)
    top = ".".join(map(str, top_ver))
    print(f"glibc floor: {a.binary} needs GLIBC_{top} at most; floor is GLIBC_{a.max}: {'OK' if ok else ('ABOVE THE FLOOR' if above else 'REFUSED')}")
    if not ok:
        if above:
            print("  above the floor: " + ", ".join("GLIBC_" + ".".join(map(str, v)) for v in seen if _ver_key(v) > _ver_key(floor)), file=sys.stderr)
        if private:
            print("  GLIBC_PRIVATE is referenced (internal to the C library, not available on every system)", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
