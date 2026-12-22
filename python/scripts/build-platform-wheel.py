"""Assemble a PEP-427 platform wheel bundling the augmem native engine binary."""

import argparse
import base64
import csv
import hashlib
import io
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


SUPPORTED_PLAT_TAGS = {
    "manylinux_2_28_x86_64",
    "manylinux_2_28_aarch64",
    "win_amd64",
    "macosx_11_0_arm64",
    "macosx_10_15_x86_64",
}

HOST_TARGET_TO_PLAT = {
    ("Linux", "x86_64"): "manylinux_2_28_x86_64",
    ("Linux", "amd64"): "manylinux_2_28_x86_64",
    ("Linux", "aarch64"): "manylinux_2_28_aarch64",
    ("Linux", "arm64"): "manylinux_2_28_aarch64",
    ("Windows", "AMD64"): "win_amd64",
    ("Windows", "x86_64"): "win_amd64",
    ("Darwin", "arm64"): "macosx_11_0_arm64",
    ("Darwin", "x86_64"): "macosx_10_15_x86_64",
}


def default_plat_tag() -> str:
    import platform

    key = (platform.system(), platform.machine())
    if key not in HOST_TARGET_TO_PLAT:
        raise SystemExit(f"unsupported host platform for wheel tag: {key}")
    return HOST_TARGET_TO_PLAT[key]


def _urlsafe_sha256(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


_ARCHIVE_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z._+!-]{0,63}$")
_ARCHIVE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")


def _validate_archive_path(arcname: str) -> str:
    if not isinstance(arcname, str) or not arcname:
        raise SystemExit(f"invalid empty archive entry name: {arcname!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in arcname):
        raise SystemExit(f"archive entry contains control or surrogate char: {arcname!r}")
    if arcname.startswith("/") or "\\" in arcname:
        raise SystemExit(f"archive entry must be a relative POSIX path: {arcname!r}")
    segs = arcname.split("/")
    if any(seg in ("", ".", "..") for seg in segs):
        raise SystemExit(f"archive entry contains disallowed path segment: {arcname!r}")
    return arcname


def _read_prefix(path: Path, nbytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise SystemExit(f"failed to open binary {path}: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"binary must be a regular non-symlink file: {path}")
        chunks: List[bytes] = []
        remaining = nbytes
        while remaining > 0:
            buf = os.read(fd, remaining)
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


_MAX_WHEEL_ENTRY_BYTES = 256 * 1024 * 1024
_MAX_METADATA_FILE_BYTES = 8 * 1024 * 1024
_MAX_READELF_BYTES = 64 * 1024 * 1024
_MAX_EPOCH = 4102444800  # 2100-01-01T00:00:00Z


def _validate_epoch(epoch: int) -> int:
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0 or epoch > _MAX_EPOCH:
        raise SystemExit(f"invalid SOURCE_DATE_EPOCH: {epoch!r}")
    return epoch


def _parse_base_wheel_stem(wheel_name: str) -> Tuple[str, str]:
    if not isinstance(wheel_name, str) or not wheel_name.endswith(".whl"):
        raise SystemExit(f"invalid base wheel filename: {wheel_name!r}")
    stem_parts = wheel_name[:-4].split("-")
    if len(stem_parts) not in (5, 6) or any(not p or p != p.strip() for p in stem_parts):
        raise SystemExit(f"malformed base wheel filename: {wheel_name!r}")
    pkg, ver = stem_parts[0], stem_parts[1]
    if not _ARCHIVE_NAME_RE.fullmatch(pkg) or not _ARCHIVE_VERSION_RE.fullmatch(ver):
        raise SystemExit(f"invalid package or version in base wheel filename: {wheel_name!r}")
    return pkg, ver


def _read_regular_bounded(path: Path, max_bytes: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise SystemExit(f"failed to open {label} {path}: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"{label} must be a regular non-symlink file: {path}")
        if st.st_size > max_bytes:
            raise SystemExit(f"{label} exceeds size cap ({max_bytes} bytes): {path}")
        chunks: List[bytes] = []
        total = 0
        while True:
            to_read = min(65536, max_bytes + 1 - total)
            buf = os.read(fd, to_read)
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
            if total > max_bytes:
                raise SystemExit(f"{label} exceeds size cap ({max_bytes} bytes): {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _is_special_zip_mode(external_attr: int) -> bool:
    ftype = stat.S_IFMT((external_attr >> 16) & 0xFFFF)
    return ftype in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK)


def _validate_header_value(label: str, value: str) -> str:
    if not isinstance(value, str):
        raise SystemExit(f"invalid non-string {label} metadata value")
    if any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise SystemExit(f"{label} metadata contains disallowed control or surrogate char")
    return value


def _assert_regular_nonsymlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SystemExit(f"{label} not accessible: {path}: {exc}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"{label} must be a non-symlink regular file: {path}")


def _rewrite_wheel_metadata(wheel_txt: str, plat_tag: str) -> str:
    if not isinstance(wheel_txt, str):
        raise SystemExit("WHEEL metadata must be text")
    if plat_tag not in SUPPORTED_PLAT_TAGS:
        raise SystemExit(
            f"unsupported plat tag {plat_tag!r}; expected one of {sorted(SUPPORTED_PLAT_TAGS)}"
        )
    if "\r" in wheel_txt or any(
        (ord(ch) < 32 and ch != "\n") or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in wheel_txt
    ):
        raise SystemExit("WHEEL metadata contains disallowed CR, control, or surrogate char")
    lines = [line for line in wheel_txt.split("\n") if line.strip()]
    if not lines:
        raise SystemExit("empty WHEEL metadata")
    out: List[str] = []
    saw_root = False
    saw_wheel_ver = False
    replaced_tags = False
    for line in lines:
        if line != line.lstrip():
            raise SystemExit(f"WHEEL metadata line must not have leading whitespace: {line!r}")
        if ":" not in line:
            raise SystemExit(f"malformed WHEEL metadata line: {line!r}")
        hdr_key = line.split(":", 1)[0]
        if not hdr_key or hdr_key != hdr_key.strip() or any(ch.isspace() for ch in hdr_key):
            raise SystemExit(f"malformed WHEEL metadata header name: {line!r}")
        if line.startswith("Wheel-Version:"):
            if saw_wheel_ver:
                raise SystemExit("duplicate Wheel-Version in WHEEL metadata")
            wv_val = line.split(":", 1)[1].strip()
            if not wv_val:
                raise SystemExit("WHEEL metadata has empty Wheel-Version")
            if not re.fullmatch(r"\d{1,4}(?:\.\d{1,4}){1,2}", wv_val):
                raise SystemExit(f"WHEEL metadata has malformed Wheel-Version: {wv_val!r}")
            saw_wheel_ver = True
            out.append(line)
        elif line.startswith("Root-Is-Purelib:"):
            rip_val = line.split(":", 1)[1].strip().lower()
            if rip_val not in ("true", "false"):
                raise SystemExit(f"WHEEL metadata has invalid Root-Is-Purelib: {rip_val!r}")
            if not saw_root:
                out.append("Root-Is-Purelib: false")
                saw_root = True
        elif line.startswith("Tag:"):
            if not line.split(":", 1)[1].strip():
                raise SystemExit("WHEEL metadata has empty Tag")
            if not replaced_tags:
                out.append(f"Tag: py3-none-{plat_tag}")
                replaced_tags = True
        else:
            out.append(line)
    if not saw_wheel_ver:
        raise SystemExit("WHEEL metadata missing Wheel-Version")
    if not saw_root:
        out.append("Root-Is-Purelib: false")
    if not replaced_tags:
        out.append(f"Tag: py3-none-{plat_tag}")
    return "\n".join(out) + "\n"


def _build_base_pure_wheel(source: Path, stage: Path, epoch: int) -> Path:
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = str(epoch)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--outdir",
            str(stage),
            str(source),
        ],
        env=env,
        timeout=300,
        check=True,
    )
    wheels = list(stage.glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"expected 1 wheel in {stage}, found {len(wheels)}")
    _assert_regular_nonsymlink(wheels[0], "base wheel")
    return wheels[0]


def _build_from_source_fallback(source: Path, dist_dir: Path, plat_tag: str, binary: Path, epoch: int) -> Path:
    """Build a PEP-427 wheel directly using pyproject metadata if python -m build is unavailable."""
    pyproject_path = source / "pyproject.toml"
    try:
        st_toml = os.lstat(pyproject_path)
    except OSError as exc:
        raise SystemExit(f"pyproject.toml not accessible ({pyproject_path}): {exc}") from None
    if stat.S_ISLNK(st_toml.st_mode) or not stat.S_ISREG(st_toml.st_mode) or st_toml.st_nlink != 1:
        raise SystemExit(f"pyproject.toml must be a non-symlink single-link regular file: {pyproject_path}")
    raw_pyproject = _read_regular_bounded(pyproject_path, _MAX_METADATA_FILE_BYTES, "pyproject.toml")
    try:
        pyproject = tomllib.loads(raw_pyproject.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(f"malformed pyproject.toml: {exc}") from None
    proj = pyproject.get("project") if isinstance(pyproject, dict) else None
    if not isinstance(proj, dict):
        raise SystemExit("pyproject.toml missing [project] table")
    name = proj.get("name")
    version = proj.get("version")
    if not isinstance(name, str) or not name.strip():
        raise SystemExit(f"invalid project name in pyproject.toml: {name!r}")
    if not isinstance(version, str) or not _ARCHIVE_VERSION_RE.fullmatch(version):
        raise SystemExit(f"invalid project version for wheel metadata: {version!r}")
    norm_name = re.sub(r"[-_.]+", "_", name).lower()
    if not _ARCHIVE_NAME_RE.fullmatch(norm_name):
        raise SystemExit(f"invalid normalized package name for wheel: {norm_name!r}")
    dist_info = f"{norm_name}-{version}.dist-info"
    exe_name = "augmem.exe" if plat_tag.startswith("win") else "augmem"
    out_wheel = dist_dir / f"{norm_name}-{version}-py3-none-{plat_tag}.whl"

    license_file = source / "LICENSE"
    if not os.path.lexists(license_file):
        license_file = source.parent / "LICENSE"
    has_license = os.path.lexists(license_file)
    if has_license:
        _assert_regular_nonsymlink(license_file, "LICENSE")
    readme_file = source / "README.md"
    has_readme = os.path.lexists(readme_file)
    if has_readme:
        _assert_regular_nonsymlink(readme_file, "README.md")

    entries: Dict[str, Tuple[bytes, int]] = {}
    pkg_src = source / "src" / "augmem"
    if not pkg_src.exists() or os.path.islink(pkg_src) or not pkg_src.is_dir():
        raise SystemExit(f"missing non-symlink package source directory: {pkg_src}")
    for p in sorted(pkg_src.rglob("*")):
        st_p = p.lstat()
        if stat.S_ISLNK(st_p.st_mode):
            raise SystemExit(f"refusing symlink inside wheel source tree: {p}")
        if stat.S_ISREG(st_p.st_mode) and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
            rel = _validate_archive_path("augmem/" + p.relative_to(pkg_src).as_posix())
            entries[rel] = (_read_regular_bounded(p, _MAX_WHEEL_ENTRY_BYTES, "package source file"), 0o644)
    if not any(k.endswith(".py") for k in entries):
        raise SystemExit(f"no Python source files found under {pkg_src}")

    entries[f"augmem/bin/{exe_name}"] = (_read_regular_bounded(binary, _MAX_WHEEL_ENTRY_BYTES, "engine binary"), 0o755)
    if has_license:
        entries[f"{dist_info}/licenses/LICENSE"] = (
            _read_regular_bounded(license_file, _MAX_METADATA_FILE_BYTES, "LICENSE"),
            0o644,
        )

    desc_val = proj.get("description", "")
    req_py_val = proj.get("requires-python", ">=3.9")
    meta_lines = [
        "Metadata-Version: 2.1",
        f"Name: {_validate_header_value('Name', name)}",
        f"Version: {_validate_header_value('Version', version)}",
        f"Summary: {_validate_header_value('Summary', desc_val)}",
        f"Requires-Python: {_validate_header_value('Requires-Python', req_py_val)}",
    ]
    if "keywords" in proj:
        raw_kw = proj["keywords"]
        if not isinstance(raw_kw, list):
            raise SystemExit("pyproject.toml project.keywords must be a list of strings")
        kw_vals = [_validate_header_value("Keywords", kw) for kw in raw_kw]
        meta_lines.append("Keywords: " + ",".join(kw_vals))
    raw_cls = proj.get("classifiers", [])
    if not isinstance(raw_cls, list):
        raise SystemExit("pyproject.toml project.classifiers must be a list of strings")
    for c in raw_cls:
        meta_lines.append(f"Classifier: {_validate_header_value('Classifier', c)}")
    raw_urls = proj.get("urls", {})
    if not isinstance(raw_urls, dict):
        raise SystemExit("pyproject.toml project.urls must be a table of strings")
    for k, v in raw_urls.items():
        meta_lines.append(
            f"Project-URL: {_validate_header_value('Project-URL key', k)}, "
            f"{_validate_header_value('Project-URL value', v)}"
        )
    meta_body = "\n".join(meta_lines) + "\n"
    if has_readme:
        try:
            readme_text = _read_regular_bounded(readme_file, _MAX_METADATA_FILE_BYTES, "README.md").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SystemExit(f"README.md is not valid UTF-8: {exc}") from None
        meta_body += "\n" + readme_text
    entries[f"{dist_info}/METADATA"] = (meta_body.encode("utf-8"), 0o644)

    wheel_txt = (
        "Wheel-Version: 1.0\n"
        "Generator: augmem-platform-wheel\n"
        "Root-Is-Purelib: false\n"
        f"Tag: py3-none-{plat_tag}\n"
    )
    entries[f"{dist_info}/WHEEL"] = (wheel_txt.encode("utf-8"), 0o644)

    _write_wheel_zip(out_wheel, entries, f"{dist_info}/RECORD", epoch)
    return out_wheel


def _write_wheel_zip(
    out_wheel: Path,
    entries: Dict[str, Tuple[bytes, int]],
    record_path: str,
    epoch: int,
) -> None:
    if not str(out_wheel.name).endswith(".whl"):
        raise SystemExit(f"wheel output path must end with '.whl': {out_wheel}")
    if not isinstance(entries, dict) or not entries:
        raise SystemExit("wheel entries must be a non-empty mapping")
    if len(entries) > 4096:
        raise SystemExit(f"wheel exceeds archive member cap (4096): {len(entries)}")
    _validate_archive_path(record_path)
    if not record_path.endswith(".dist-info/RECORD") or record_path.count("/") != 1:
        raise SystemExit(f"invalid RECORD archive path in wheel: {record_path!r}")
    for arcname, val in entries.items():
        _validate_archive_path(arcname)
        if not isinstance(val, tuple) or len(val) != 2 or not isinstance(val[0], bytes):
            raise SystemExit(f"invalid wheel entry payload for {arcname!r}")
        if len(val[0]) > _MAX_WHEEL_ENTRY_BYTES:
            raise SystemExit(f"wheel entry exceeds size cap ({_MAX_WHEEL_ENTRY_BYTES} bytes): {arcname!r}")
    if record_path in entries:
        raise SystemExit(f"duplicate RECORD entry in wheel: {record_path!r}")

    _validate_epoch(epoch)
    for arcname, (_data, mode) in entries.items():
        if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0 or (mode & ~0o777):
            raise SystemExit(f"disallowed file mode {oct(mode) if isinstance(mode, int) else mode!r} for {arcname!r}")

    dt = (2026, 1, 1, 0, 0, 0)
    if epoch > 0:
        import datetime

        t = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
        if t.year >= 1980:
            dt = (t.year, t.month, t.day, t.hour, t.minute, t.second)

    try:
        st_parent = os.lstat(out_wheel.parent)
    except OSError as exc:
        raise SystemExit(f"wheel output parent directory not accessible: {out_wheel.parent}: {exc}") from None
    if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
        raise SystemExit(f"wheel output parent must be a non-symlink directory: {out_wheel.parent}")
    if os.path.lexists(out_wheel):
        st_out = os.lstat(out_wheel)
        if stat.S_ISLNK(st_out.st_mode) or not stat.S_ISREG(st_out.st_mode) or st_out.st_nlink != 1:
            raise SystemExit(f"wheel output target must be a non-symlink single-link regular file: {out_wheel}")

    rows: List[Tuple[str, str, str]] = []
    tmp_wheel = out_wheel.parent / f".{out_wheel.name}.{os.getpid()}.tmp"
    created_tmp = False
    try:
        tmp_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            tmp_fd = os.open(tmp_wheel, tmp_flags, 0o644)
        except OSError as exc:
            raise SystemExit(f"refusing pre-existing or unsafe temp wheel {tmp_wheel}: {exc}") from None
        created_tmp = True
        with os.fdopen(tmp_fd, "wb") as raw_tmp:
            with zipfile.ZipFile(raw_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arcname in sorted(entries):
                    data, mode = entries[arcname]
                    zi = zipfile.ZipInfo(filename=arcname, date_time=dt)
                    zi.external_attr = ((stat.S_IFREG | mode) & 0xFFFF) << 16
                    zf.writestr(zi, data)
                    rows.append((arcname, _urlsafe_sha256(data), str(len(data))))
                rows.append((record_path, "", ""))
                buf = io.StringIO()
                writer = csv.writer(buf, lineterminator="\n")
                writer.writerows(rows)
                zi_rec = zipfile.ZipInfo(filename=record_path, date_time=dt)
                zi_rec.external_attr = ((stat.S_IFREG | 0o644) & 0xFFFF) << 16
                zf.writestr(zi_rec, buf.getvalue().encode("utf-8"))
            raw_tmp.flush()
            os.fsync(raw_tmp.fileno())
        if os.path.lexists(out_wheel):
            st_post = os.lstat(out_wheel)
            if stat.S_ISLNK(st_post.st_mode) or not stat.S_ISREG(st_post.st_mode) or st_post.st_nlink != 1:
                raise SystemExit(
                    f"wheel output target changed before replace (expected non-symlink single-link regular file): {out_wheel}"
                )
        os.replace(tmp_wheel, out_wheel)
    except OSError as exc:
        if created_tmp:
            try:
                tmp_wheel.unlink(missing_ok=True)
            except OSError:
                pass
        raise SystemExit(f"failed to write wheel {out_wheel}: {exc}") from None
    except BaseException:
        if created_tmp:
            try:
                tmp_wheel.unlink(missing_ok=True)
            except OSError:
                pass
        raise


ELF_MACHINE_ARCH = {
    62: ("Advanced Micro Devices X86-64", "x86_64"),
    183: ("AArch64", "aarch64"),
}
MANYLINUX_RE = re.compile(r"^manylinux_(\d+)_(\d+)_(x86_64|aarch64)$")
GLIBC_TAG_RE = re.compile(r"\bGLIBC_(\d{1,8}(?:\.\d{1,8}){1,5})(?![.\w])")
GLIBC_PRIVATE_RE = re.compile(r"\bGLIBC_PRIVATE\b")


def _ver_key(ver: Tuple[int, ...]) -> Tuple[int, ...]:
    if not isinstance(ver, tuple) or len(ver) < 2 or len(ver) > 6:
        raise SystemExit(f"invalid glibc version tuple: {ver!r}")
    for part in ver:
        if isinstance(part, bool) or not isinstance(part, int) or part < 0 or part > 99_999_999:
            raise SystemExit(f"invalid glibc version component: {ver!r}")
    trimmed = list(ver)
    while len(trimmed) > 1 and trimmed[-1] == 0:
        trimmed.pop()
    return tuple(trimmed)


def _parse_version_tuple(raw: str) -> Tuple[int, ...]:
    if not isinstance(raw, str) or not re.fullmatch(r"\d{1,8}(?:\.\d{1,8}){1,5}", raw):
        raise SystemExit(f"invalid version string: {raw!r}")
    parts = raw.split(".")
    if any(p != "0" and p.startswith("0") for p in parts) or int(parts[0]) < 1:
        raise SystemExit(f"invalid version string: {raw!r}")
    return tuple(int(p) for p in parts)


def _verify_elf_for_manylinux(binary: Path, plat_tag: str, max_glibc: Optional[str]) -> None:
    m = MANYLINUX_RE.match(plat_tag)
    if not m:
        raise SystemExit(f"unsupported manylinux tag format: {plat_tag!r}")
    tag_floor = (int(m.group(1)), int(m.group(2)))
    want_arch = m.group(3)
    if max_glibc is not None:
        req_floor = _parse_version_tuple(max_glibc)
        if _ver_key(req_floor) > _ver_key(tag_floor):
            raise SystemExit(
                f"refusing --max-glibc {max_glibc} newer than claimed tag {plat_tag} "
                f"(floor {tag_floor[0]}.{tag_floor[1]})"
            )
        floor = req_floor
    else:
        floor = tag_floor

    raw_hdr = _read_prefix(binary, 24)
    if len(raw_hdr) < 20 or raw_hdr[:4] != b"\x7fELF":
        raise SystemExit(f"binary for {plat_tag} must be an ELF executable: {binary}")
    if raw_hdr[4] not in (1, 2):
        raise SystemExit(f"invalid ELF EI_CLASS byte {raw_hdr[4]} in {binary}")
    if raw_hdr[5] not in (1, 2):
        raise SystemExit(f"invalid ELF EI_DATA byte {raw_hdr[5]} in {binary}")
    endian = "<" if raw_hdr[5] == 1 else ">"
    (e_machine,) = struct.unpack_from(endian + "H", raw_hdr, 18)

    try:
        hdr_out = subprocess.run(
            ["readelf", "--wide", "-h", "--", str(binary)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"failed to inspect ELF header via readelf for {binary}: {exc}")
    if len(hdr_out) > _MAX_READELF_BYTES:
        raise SystemExit(f"readelf header output exceeded cap ({_MAX_READELF_BYTES} chars)")

    machine_line = ""
    for line in hdr_out.splitlines():
        if line.lstrip().startswith("Machine:"):
            machine_line = line.split("Machine:", 1)[1].strip()
            break

    expected_info = ELF_MACHINE_ARCH.get(e_machine)
    if expected_info is None or expected_info[0] != machine_line:
        raise SystemExit(
            f"unsupported or mismatched ELF e_machine={e_machine} ({machine_line!r}) in {binary}"
        )
    actual_arch = expected_info[1]
    if actual_arch != want_arch:
        raise SystemExit(
            f"ELF architecture mismatch: {binary} is {actual_arch} (e_machine={e_machine}), "
            f"expected {want_arch} for {plat_tag}"
        )

    try:
        ver_out = subprocess.run(
            ["readelf", "--wide", "-V", "--", str(binary)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
        ).stdout
        sym_out = subprocess.run(
            ["readelf", "--wide", "--dyn-syms", "--", str(binary)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"failed to inspect glibc symbols via readelf for {binary}: {exc}")
    if len(ver_out) > _MAX_READELF_BYTES or len(sym_out) > _MAX_READELF_BYTES:
        raise SystemExit(f"readelf symbol output exceeded cap ({_MAX_READELF_BYTES} chars)")

    combined = ver_out + "\n" + sym_out
    if GLIBC_PRIVATE_RE.search(combined):
        raise SystemExit(f"GLIBC_PRIVATE referenced in {binary}; unsafe for {plat_tag}")
    seen = sorted({_parse_version_tuple(mm.group(1)) for mm in GLIBC_TAG_RE.finditer(combined)}, key=_ver_key)
    if not seen:
        raise SystemExit(f"no GLIBC version tags found in {binary} for {plat_tag}")
    top_ver = max(seen, key=_ver_key)
    if _ver_key(top_ver) > _ver_key(floor):
        top = ".".join(map(str, top_ver))
        fl_str = ".".join(map(str, floor))
        raise SystemExit(
            f"glibc floor exceeded for {plat_tag}: {binary} requires GLIBC_{top}, floor is GLIBC_{fl_str}"
        )


def _verify_binary_compatibility(binary: Path, plat_tag: str, max_glibc: Optional[str] = None) -> None:
    if plat_tag.startswith("manylinux_"):
        _verify_elf_for_manylinux(binary, plat_tag, max_glibc)
        return
    if max_glibc is not None:
        raise SystemExit(f"--max-glibc is only valid for manylinux_* tags, not {plat_tag!r}")
    head = _read_prefix(binary, 4096)
    if plat_tag == "win_amd64":
        if len(head) < 64 or head[:2] != b"MZ":
            raise SystemExit(f"binary for {plat_tag} must be a Windows PE executable: {binary}")
        (pe_off,) = struct.unpack_from("<I", head, 60)
        if pe_off < 64 or pe_off + 6 > len(head) or head[pe_off:pe_off + 4] != b"PE\x00\x00":
            raise SystemExit(f"invalid PE header in {binary}")
        (pe_mach,) = struct.unpack_from("<H", head, pe_off + 4)
        if pe_mach != 0x8664:
            raise SystemExit(f"PE machine mismatch in {binary}: 0x{pe_mach:x} != 0x8664")
    elif plat_tag.startswith("macosx_"):
        if len(head) < 8 or head[:4] not in (
            b"\xcf\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xca\xfe\xba\xbe",
        ):
            raise SystemExit(f"binary for {plat_tag} must be a Mach-O executable: {binary}")
        if head[:4] == b"\xca\xfe\xba\xbe":
            (nfat_arch,) = struct.unpack_from(">I", head, 4)
            if not (1 <= nfat_arch <= 16):
                raise SystemExit(f"invalid Mach-O fat header (nfat_arch={nfat_arch}) in {binary}")
        elif head[:4] == b"\xcf\xfa\xed\xfe":
            (cputype,) = struct.unpack_from("<I", head, 4)
            want_cpu = 0x0100000C if plat_tag.endswith("_arm64") else 0x01000007
            if cputype != want_cpu:
                raise SystemExit(
                    f"Mach-O cputype mismatch in {binary}: 0x{cputype:x} != 0x{want_cpu:x} for {plat_tag}"
                )


def _validate_outdir_nonsymlink(outdir: Path) -> None:
    for anc in outdir.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SystemExit(f"output directory ancestor not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise SystemExit(f"output directory ancestor must be a non-symlink directory: {anc}")
    if os.path.lexists(outdir):
        st_out = os.lstat(outdir)
        if stat.S_ISLNK(st_out.st_mode) or not stat.S_ISDIR(st_out.st_mode):
            raise SystemExit(f"output directory must be a non-symlink directory: {outdir}")


def _assert_binary_unchanged(binary: Path, initial_stat: os.stat_result) -> None:
    try:
        st_now = os.lstat(binary)
    except OSError as exc:
        raise SystemExit(f"engine binary modified or inaccessible before packaging ({binary}): {exc}") from None
    if (
        stat.S_ISLNK(st_now.st_mode)
        or not stat.S_ISREG(st_now.st_mode)
        or st_now.st_nlink != 1
        or (st_now.st_dev, st_now.st_ino, st_now.st_mode, st_now.st_size, st_now.st_mtime_ns)
        != (
            initial_stat.st_dev,
            initial_stat.st_ino,
            initial_stat.st_mode,
            initial_stat.st_size,
            initial_stat.st_mtime_ns,
        )
    ):
        raise SystemExit(f"engine binary modified or swapped during wheel build: {binary}")


def build_platform_wheel(
    *,
    source: Path,
    binary: Path,
    plat_tag: str,
    outdir: Path,
    epoch: Optional[int] = None,
    max_glibc: Optional[str] = None,
    dry_run: bool = False,
) -> Path:
    if plat_tag not in SUPPORTED_PLAT_TAGS:
        raise SystemExit(
            f"unsupported plat tag {plat_tag!r}; expected one of {sorted(SUPPORTED_PLAT_TAGS)}"
        )
    try:
        st = os.lstat(binary)
    except OSError as exc:
        raise SystemExit(f"engine binary not accessible: {binary}: {exc}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise SystemExit(f"engine binary must be a non-symlink single-link regular file: {binary}")
    _verify_binary_compatibility(binary, plat_tag, max_glibc=max_glibc)

    _validate_outdir_nonsymlink(outdir)
    for anc in source.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            raise SystemExit(f"source ancestor directory missing: {anc}") from None
        except OSError as exc:
            raise SystemExit(f"source ancestor directory not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise SystemExit(f"source ancestor directory must be a non-symlink directory: {anc}")
    try:
        st_src = os.lstat(source)
    except OSError as exc:
        raise SystemExit(f"source directory not accessible: {source}: {exc}") from None
    if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISDIR(st_src.st_mode):
        raise SystemExit(f"source directory must be a non-symlink directory: {source}")
    if epoch is not None:
        _validate_epoch(epoch)

    pyproject_path = source / "pyproject.toml"
    try:
        st_toml = os.lstat(pyproject_path)
    except OSError as exc:
        raise SystemExit(f"pyproject.toml not accessible ({pyproject_path}): {exc}") from None
    if stat.S_ISLNK(st_toml.st_mode) or not stat.S_ISREG(st_toml.st_mode) or st_toml.st_nlink != 1:
        raise SystemExit(f"pyproject.toml must be a non-symlink single-link regular file: {pyproject_path}")
    raw_pyproject = _read_regular_bounded(pyproject_path, _MAX_METADATA_FILE_BYTES, "pyproject.toml")
    try:
        pyproject = tomllib.loads(raw_pyproject.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(f"malformed pyproject.toml: {exc}") from None
    proj = pyproject.get("project") if isinstance(pyproject, dict) else None
    if not isinstance(proj, dict):
        raise SystemExit("pyproject.toml missing [project] table")
    pkg_name = proj.get("name")
    pkg_ver = proj.get("version")
    if not isinstance(pkg_name, str) or not pkg_name.strip() or not isinstance(pkg_ver, str) or not pkg_ver.strip():
        raise SystemExit("pyproject.toml missing valid project name/version strings")
    norm_name = re.sub(r"[-_.]+", "_", pkg_name).lower()
    if not _ARCHIVE_NAME_RE.fullmatch(norm_name):
        raise SystemExit(f"invalid normalized package name in pyproject.toml: {norm_name!r}")
    if not _ARCHIVE_VERSION_RE.fullmatch(pkg_ver):
        raise SystemExit(f"invalid project version in pyproject.toml: {pkg_ver!r}")
    planned_out = outdir / f"{norm_name}-{pkg_ver}-py3-none-{plat_tag}.whl"
    if dry_run:
        return planned_out

    if epoch is None:
        git_root = source.parent if (source.parent / ".git").exists() else source
        if (git_root / ".git").exists():
            try:
                raw_epoch = subprocess.check_output(
                    ["git", "-C", str(git_root), "show", "-s", "--format=%ct", "HEAD"],
                    text=True,
                    timeout=30,
                ).strip()
            except (OSError, subprocess.SubprocessError) as exc:
                raise SystemExit(f"failed to read git commit timestamp from {git_root}: {exc}") from None
            if not re.fullmatch(r"\d{1,12}", raw_epoch):
                raise SystemExit(f"invalid git commit timestamp for SOURCE_DATE_EPOCH: {raw_epoch!r}")
            epoch = int(raw_epoch)
            _validate_epoch(epoch)
        else:
            epoch = 1767225600

    with tempfile.TemporaryDirectory(prefix="augmem-plat-wheel-") as tmp:
        stage = Path(tmp)
        try:
            base_whl = _build_base_pure_wheel(source, stage, epoch)
        except subprocess.CalledProcessError:
            _assert_binary_unchanged(binary, st)
            _validate_outdir_nonsymlink(outdir)
            outdir.mkdir(parents=True, exist_ok=True)
            return _build_from_source_fallback(source, outdir, plat_tag, binary, epoch)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SystemExit(f"base wheel build failed: {exc}") from None

        exe_name = "augmem.exe" if plat_tag.startswith("win") else "augmem"
        entries: Dict[str, Tuple[bytes, int]] = {}
        dist_info: Optional[str] = None
        try:
            with zipfile.ZipFile(base_whl) as zf:
                total_base = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    _validate_archive_path(info.filename)
                    if "__pycache__" in info.filename.split("/") or info.filename.endswith(".pyc"):
                        raise SystemExit(f"refusing Python cache entry in base wheel: {info.filename!r}")
                    if _is_special_zip_mode(info.external_attr):
                        raise SystemExit(f"refusing symlink or special entry in base wheel: {info.filename!r}")
                    if info.filename in entries:
                        raise SystemExit(f"duplicate entry in base wheel: {info.filename!r}")
                    if (
                        info.file_size < 0
                        or info.file_size > _MAX_WHEEL_ENTRY_BYTES
                        or total_base + info.file_size > _MAX_WHEEL_ENTRY_BYTES * 2
                    ):
                        raise SystemExit(f"base wheel entry exceeds size cap: {info.filename!r}")
                    total_base += info.file_size
                    if info.filename.endswith(".dist-info/RECORD"):
                        dist_info = info.filename.rsplit("/", 1)[0]
                        continue
                    data = zf.read(info.filename)
                    mode = (info.external_attr >> 16) & 0o777
                    if not mode:
                        mode = 0o644
                    if info.filename.endswith(".dist-info/WHEEL"):
                        dist_info = info.filename.rsplit("/", 1)[0]
                        data = _rewrite_wheel_metadata(data.decode("utf-8"), plat_tag).encode("utf-8")
                    entries[info.filename] = (data, mode)
        except (zipfile.BadZipFile, OSError, UnicodeDecodeError) as exc:
            raise SystemExit(f"failed to read base wheel {base_whl}: {exc}") from None
        if not dist_info:
            raise SystemExit("built wheel missing .dist-info metadata")
        if f"{dist_info}/WHEEL" not in entries or f"{dist_info}/METADATA" not in entries:
            raise SystemExit("built wheel missing required METADATA or WHEEL entry")
        _assert_binary_unchanged(binary, st)
        entries[f"augmem/bin/{exe_name}"] = (
            _read_regular_bounded(binary, _MAX_WHEEL_ENTRY_BYTES, "engine binary"),
            0o755,
        )
        pkg_part, ver_part = _parse_base_wheel_stem(base_whl.name)
        out_name = f"{pkg_part}-{ver_part}-py3-none-{plat_tag}.whl"
        _validate_outdir_nonsymlink(outdir)
        outdir.mkdir(parents=True, exist_ok=True)
        out_wheel = outdir / out_name
        _write_wheel_zip(out_wheel, entries, f"{dist_info}/RECORD", epoch)
        return out_wheel


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("python"), help="Path to python/ package root")
    parser.add_argument("--binary", type=Path, required=True, help="Path to native augmem engine binary")
    parser.add_argument("--plat-tag", default=None, help="PEP-427 platform tag")
    parser.add_argument("--outdir", type=Path, default=Path("dist"), help="Output wheel directory")
    parser.add_argument("--max-glibc", default=None, help="Optional glibc cap (cannot exceed manylinux tag floor)")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print output wheel path without writing")
    parser.add_argument("--epoch", type=int, default=None, help="Optional SOURCE_DATE_EPOCH override")
    args = parser.parse_args(argv)

    plat_tag = args.plat_tag or default_plat_tag()
    binary_abs = Path(os.path.abspath(str(args.binary)))
    try:
        st = os.lstat(binary_abs)
    except OSError as exc:
        raise SystemExit(f"engine binary not accessible: {binary_abs}: {exc}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise SystemExit(f"engine binary must be a non-symlink single-link regular file: {binary_abs}")
    try:
        st_src = os.lstat(args.source)
    except OSError as exc:
        raise SystemExit(f"source directory not accessible: {args.source}: {exc}") from None
    if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISDIR(st_src.st_mode):
        raise SystemExit(f"source directory must be a non-symlink directory: {args.source}")
    _validate_outdir_nonsymlink(args.outdir)
    out = build_platform_wheel(
        source=args.source.resolve(),
        binary=binary_abs,
        plat_tag=plat_tag,
        outdir=args.outdir.resolve(),
        epoch=args.epoch,
        max_glibc=args.max_glibc,
        dry_run=args.dry_run,
    )
    if args.dry_run:
        print(f"DRY-RUN platform wheel: {out}")
    else:
        print(f"Built platform wheel: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
