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
import re
import subprocess
import sys

TAG = re.compile(r"\bGLIBC_(\d+(?:\.\d+)+)\b")
PRIVATE = re.compile(r"\bGLIBC_PRIVATE\b")  # the C library's own internal version: no stock system promises it, so a reference is refused


def parse_versions(text: str) -> list[tuple[int, ...]]:
    return sorted({tuple(int(p) for p in m.group(1).split(".")) for m in TAG.finditer(text)})


def readelf(args: list[str], path: str) -> str:
    return subprocess.run(["readelf", "--wide", *args, "--", path], capture_output=True, text=True, check=True).stdout


def check(path: str, floor: tuple[int, ...]) -> tuple[bool, list[tuple[int, ...]], bool]:
    text = readelf(["-V"], path) + readelf(["--dyn-syms"], path)
    seen = parse_versions(text)
    private = bool(PRIVATE.search(text))
    if not seen:
        raise ValueError("no GLIBC version tags found (not a glibc-linked ELF binary?)")
    return max(seen) <= floor and not private, seen, private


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
        floor = tuple(int(p) for p in a.max.split("."))
        ok, seen, private = check(a.binary, floor)
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"glibc floor: could not check {a.binary}: {e}", file=sys.stderr)
        return 2
    top = ".".join(map(str, max(seen)))
    print(f"glibc floor: {a.binary} needs GLIBC_{top} at most; floor is GLIBC_{a.max}: {'OK' if ok else ('ABOVE THE FLOOR' if max(seen) > floor else 'REFUSED')}")
    if not ok:
        if max(seen) > floor:
            print("  above the floor: " + ", ".join("GLIBC_" + ".".join(map(str, v)) for v in seen if v > floor), file=sys.stderr)
        if private:
            print("  GLIBC_PRIVATE is referenced (internal to the C library, not available on every system)", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
