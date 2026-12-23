"""Check the published contact, links and keywords in both built SDK packages."""
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import zipfile

_MAX_MEMBER_BYTES = 64 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 4096


def _validate_metadata_bytes(data: bytes, label: str) -> None:
    if not isinstance(data, (bytes, bytearray)):
        raise SystemExit(f"{label} must be bytes")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"{label} is not valid UTF-8: {exc}") from None
    if text.startswith("\ufeff"):
        raise SystemExit(f"{label} contains disallowed UTF-8 BOM")
    header_part = text.split("\n\n", 1)[0]
    if not header_part.strip():
        raise SystemExit(f"{label} headers must not be empty")
    if "\r" in header_part:
        raise SystemExit(f"{label} headers contain disallowed CR/CRLF byte")
    for ch in header_part:
        code = ord(ch)
        if (code < 32 and ch not in ("\n", "\t")) or code == 127 or 0xD800 <= code <= 0xDFFF:
            raise SystemExit(f"{label} headers contain disallowed control or surrogate char")
    for hdr_idx, line in enumerate(header_part.split("\n")):
        if not line:
            continue
        if line[0] in (" ", "\t"):
            if hdr_idx == 0:
                raise SystemExit(f"{label} starts with unexpected folded whitespace line: {line!r}")
            continue
        if ":" not in line:
            raise SystemExit(f"{label} contains malformed header line: {line!r}")
        hdr_key = line.split(":", 1)[0]
        if not hdr_key or hdr_key != hdr_key.strip() or any(ch.isspace() for ch in hdr_key):
            raise SystemExit(f"{label} contains malformed header field name: {line!r}")


def _verify_wheel_record(wheel_files: dict[str, bytes], wheel_name: str) -> list[str]:
    errors: list[str] = []
    rec_names = [n for n in wheel_files if n.endswith(".dist-info/RECORD")]
    if len(rec_names) != 1:
        return [f"{wheel_name}: expected 1 RECORD file, found {len(rec_names)}"]
    rec_path = rec_names[0]
    try:
        rec_text = wheel_files[rec_path].decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"{wheel_name}: RECORD invalid UTF-8: {exc}"]
    if any((ord(ch) < 32 and ch != "\n") or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in rec_text):
        return [f"{wheel_name}: RECORD contains disallowed control or surrogate char"]
    recorded: set[str] = set()
    try:
        rows = list(csv.reader(io.StringIO(rec_text)))
    except csv.Error as exc:
        return [f"{wheel_name}: RECORD CSV parse error: {exc}"]
    if len(rows) > _MAX_ARCHIVE_MEMBERS:
        return [f"{wheel_name}: RECORD exceeds member row cap ({_MAX_ARCHIVE_MEMBERS})"]
    for row in rows:
        if not row:
            continue
        if len(row) != 3:
            errors.append(f"{wheel_name}: malformed RECORD row: {row!r}")
            continue
        fname, digest, size_s = row
        _validate_member_path(fname)
        if fname in recorded:
            errors.append(f"{wheel_name}: duplicate RECORD entry: {fname}")
            continue
        recorded.add(fname)
        if fname == rec_path:
            if digest != "" or size_s != "":
                errors.append(f"{wheel_name}: RECORD self-entry must have empty hash/size")
            continue
        if fname not in wheel_files:
            errors.append(f"{wheel_name}: RECORD references missing file: {fname}")
            continue
        data = wheel_files[fname]
        want_digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        if digest != want_digest:
            errors.append(f"{wheel_name}: RECORD hash mismatch for {fname}")
        if size_s != str(len(data)):
            errors.append(f"{wheel_name}: RECORD size mismatch for {fname}")
    for fname in sorted(set(wheel_files) - recorded):
        errors.append(f"{wheel_name}: unrecorded file in wheel: {fname}")
    return errors


def _validate_member_path(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise SystemExit(f"invalid empty archive entry: {name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in name):
        raise SystemExit(f"archive entry contains control or surrogate char: {name!r}")
    if name.startswith("/") or "\\" in name:
        raise SystemExit(f"archive entry must be a relative POSIX path: {name!r}")
    if any(seg in ("", ".", "..") for seg in name.split("/")):
        raise SystemExit(f"archive entry contains disallowed path segment: {name!r}")


def _assert_regular_nonsymlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SystemExit(f"{label} not accessible: {path}: {exc}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"{label} must be a non-symlink regular file: {path}")


def _read_wheel_safe(wheel: Path) -> dict[str, bytes]:
    if not isinstance(wheel, Path) or not str(wheel.name).endswith(".whl"):
        raise SystemExit(f"wheel archive must have '.whl' suffix: {wheel!r}")
    _assert_regular_nonsymlink(wheel, "wheel archive")
    st_pre = os.lstat(wheel)
    out: dict[str, bytes] = {}
    total = 0
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(wheel, open_flags)
    except OSError as exc:
        raise SystemExit(f"{wheel.name}: unable to open wheel safely: {exc}") from None
    try:
        st_open = os.fstat(fd)
        if (
            not stat.S_ISREG(st_open.st_mode)
            or (st_open.st_dev, st_open.st_ino, st_open.st_mode, st_open.st_size)
            != (st_pre.st_dev, st_pre.st_ino, st_pre.st_mode, st_pre.st_size)
            or st_open.st_size > _MAX_MEMBER_BYTES * 2
        ):
            raise SystemExit(f"{wheel.name}: wheel modified or exceeds size limit before read")
    except BaseException:
        os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as raw_w, zipfile.ZipFile(raw_w) as archive:
            for info in archive.infolist():
                if stat.S_IFMT((info.external_attr >> 16) & 0xFFFF) in (
                    stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK
                ):
                    raise SystemExit(f"{wheel.name}: refusing symlink or special entry {info.filename!r}")
                if info.is_dir():
                    _validate_member_path(info.filename.rstrip("/"))
                    continue
                if len(out) >= _MAX_ARCHIVE_MEMBERS:
                    raise SystemExit(f"{wheel.name}: archive exceeds member count cap ({_MAX_ARCHIVE_MEMBERS})")
                _validate_member_path(info.filename)
                if info.filename.endswith(".pyc") or "__pycache__" in info.filename.split("/"):
                    raise SystemExit(f"{wheel.name}: refusing Python bytecode entry {info.filename!r}")
                if stat.S_IFMT((info.external_attr >> 16) & 0xFFFF) in (
                    stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK
                ):
                    raise SystemExit(f"{wheel.name}: refusing symlink or special entry {info.filename!r}")
                if info.filename in out:
                    raise SystemExit(f"{wheel.name}: duplicate entry {info.filename!r}")
                if (
                    info.file_size < 0
                    or info.file_size > _MAX_MEMBER_BYTES
                    or total + info.file_size > _MAX_MEMBER_BYTES * 2
                ):
                    raise SystemExit(f"{wheel.name}: member exceeds size cap: {info.filename!r}")
                data = archive.read(info.filename)
                if len(data) != info.file_size:
                    raise SystemExit(f"{wheel.name}: size mismatch for member {info.filename!r}")
                total += len(data)
                out[info.filename] = data
    except (zipfile.BadZipFile, OSError) as exc:
        raise SystemExit(f"{wheel.name}: invalid or unreadable wheel archive: {exc}") from None
    return out


def _read_sdist_safe(sdist: Path) -> dict[str, bytes]:
    if not isinstance(sdist, Path) or not str(sdist.name).endswith(".tar.gz"):
        raise SystemExit(f"sdist archive must have '.tar.gz' suffix: {sdist!r}")
    _assert_regular_nonsymlink(sdist, "sdist archive")
    st_pre = os.lstat(sdist)
    out: dict[str, bytes] = {}
    total = 0
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(sdist, open_flags)
    except OSError as exc:
        raise SystemExit(f"{sdist.name}: unable to open sdist safely: {exc}") from None
    try:
        st_open = os.fstat(fd)
        if (
            not stat.S_ISREG(st_open.st_mode)
            or (st_open.st_dev, st_open.st_ino, st_open.st_mode, st_open.st_size)
            != (st_pre.st_dev, st_pre.st_ino, st_pre.st_mode, st_pre.st_size)
            or st_open.st_size > _MAX_MEMBER_BYTES * 2
        ):
            raise SystemExit(f"{sdist.name}: sdist modified or exceeds size limit before read")
    except BaseException:
        os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as raw_f, tarfile.open(fileobj=raw_f, mode="r:gz") as archive:
            for entry in archive:
                _validate_member_path(entry.name)
                if entry.name.endswith(".pyc") or "__pycache__" in entry.name.split("/"):
                    raise SystemExit(f"{sdist.name}: refusing Python bytecode entry {entry.name!r}")
                if entry.issym() or entry.islnk() or entry.isdev() or entry.isfifo():
                    raise SystemExit(f"{sdist.name}: refusing non-regular entry {entry.name!r}")
                if not (entry.isdir() or entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE)):
                    raise SystemExit(f"{sdist.name}: refusing unsupported tar entry type {entry.type!r}: {entry.name!r}")
                if entry.linkname:
                    raise SystemExit(f"{sdist.name}: refusing tar entry with unexpected linkname {entry.name!r}: {entry.linkname!r}")
                if entry.isdir() and entry.size != 0:
                    raise SystemExit(f"{sdist.name}: refusing tar directory entry with non-zero size: {entry.name!r}")
                for pk, pv in (entry.pax_headers or {}).items():
                    if not isinstance(pk, str) or any(
                        ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in pk
                    ):
                        raise SystemExit(f"{sdist.name}: invalid pax key on {entry.name!r}: {pk!r}")
                    if not isinstance(pv, str) or any(
                        ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in pv
                    ):
                        raise SystemExit(f"{sdist.name}: invalid pax value on {entry.name!r}: {pk!r}")
                    if pk in ("linkpath", "type"):
                        raise SystemExit(f"{sdist.name}: refusing disallowed tar pax header {pk!r} on {entry.name!r}")
                if entry.isdir():
                    continue
                if len(out) >= _MAX_ARCHIVE_MEMBERS:
                    raise SystemExit(f"{sdist.name}: archive exceeds member count cap ({_MAX_ARCHIVE_MEMBERS})")
                if entry.name in out:
                    raise SystemExit(f"{sdist.name}: duplicate entry {entry.name!r}")
                if (
                    entry.size < 0
                    or entry.size > _MAX_MEMBER_BYTES
                    or total + entry.size > _MAX_MEMBER_BYTES * 2
                ):
                    raise SystemExit(f"{sdist.name}: member exceeds size cap: {entry.name!r}")
                fobj = archive.extractfile(entry)
                if fobj is None:
                    raise SystemExit(f"{sdist.name}: cannot extract {entry.name!r}")
                data = fobj.read(_MAX_MEMBER_BYTES + 1)
                if len(data) > _MAX_MEMBER_BYTES:
                    raise SystemExit(f"{sdist.name}: extracted member exceeds size cap: {entry.name!r}")
                if len(data) != entry.size:
                    raise SystemExit(f"{sdist.name}: size mismatch for member {entry.name!r}")
                total += len(data)
                out[entry.name] = data
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise SystemExit(f"{sdist.name}: invalid or unreadable sdist archive: {exc}") from None
    return out


CONTACT = "Augmentation AI <admin@augmentationai.com>"
KEYWORDS = "augmem,memory,ai-agents,mcp,bm25,retrieval,local-first,scripted-tools"
SUMMARY = 'Python client for the augmem local-first Rust memory engine (store, retrieve, search, typed records, scripted tools).'
CLASSIFIERS = [
    "Development Status :: 4 - Beta",
    "Intended Audience :: Developers",
    "License :: OSI Approved :: GNU Affero General Public License v3 or later (AGPLv3+)",
    "Operating System :: OS Independent",
    "Programming Language :: Python :: 3",
    "Programming Language :: Python :: 3.9",
    "Programming Language :: Python :: 3.10",
    "Programming Language :: Python :: 3.11",
    "Programming Language :: Python :: 3.12",
    "Topic :: Scientific/Engineering :: Artificial Intelligence",
]
URLS = [
    "Homepage, https://augmentationai.com",
    "Documentation, https://augmentationai.com/docs/",
    "Download, https://augmentationai.com/download/",
]


def _check_meta_identity_parity(wheel_meta, sdist_meta, wheel_name: str, sdist_name: str) -> list[str]:
    errors: list[str] = []
    for pkg_name, meta in ((wheel_name, wheel_meta), (sdist_name, sdist_meta)):
        for req_key in ("Metadata-Version", "Name", "Version"):
            vals = meta.get_all(req_key, [])
            if len(vals) != 1 or not isinstance(vals[0], str) or not vals[0].strip():
                errors.append(f"{pkg_name}: expected exactly 1 non-empty {req_key} header")
                continue
            v_str = vals[0].strip()
            if req_key == "Metadata-Version" and (not v_str.isascii() or not re.fullmatch(r"\d+\.\d+", v_str, re.ASCII)):
                errors.append(f"{pkg_name}: invalid Metadata-Version format: {v_str!r}")
            elif req_key in ("Name", "Version") and any(ch.isspace() for ch in v_str):
                errors.append(f"{pkg_name}: {req_key} must not contain whitespace: {v_str!r}")
    w_names = wheel_meta.get_all("Name", [])
    s_names = sdist_meta.get_all("Name", [])
    if len(w_names) == 1 and len(s_names) == 1 and isinstance(w_names[0], str) and isinstance(s_names[0], str):
        norm_w = re.sub(r"[-_.]+", "_", w_names[0].strip()).lower()
        norm_s = re.sub(r"[-_.]+", "_", s_names[0].strip()).lower()
        if norm_w != norm_s:
            errors.append(f"Name mismatch between {wheel_name} ({w_names[0]!r}) and {sdist_name} ({s_names[0]!r})")
    w_vers = wheel_meta.get_all("Version", [])
    s_vers = sdist_meta.get_all("Version", [])
    if len(w_vers) == 1 and len(s_vers) == 1 and isinstance(w_vers[0], str) and isinstance(s_vers[0], str):
        if w_vers[0].strip() != s_vers[0].strip():
            errors.append(f"Version mismatch between {wheel_name} ({w_vers[0]!r}) and {sdist_name} ({s_vers[0]!r})")
    return errors


def check(dist):
    for anc in dist.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            raise SystemExit(f"dist ancestor directory missing: {anc}") from None
        except OSError as exc:
            raise SystemExit(f"dist ancestor directory not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise SystemExit(f"dist ancestor directory must be a non-symlink directory: {anc}")
    try:
        st_dist = os.lstat(dist)
    except OSError as exc:
        raise SystemExit(f"dist directory not accessible: {dist}: {exc}") from None
    if stat.S_ISLNK(st_dist.st_mode) or not stat.S_ISDIR(st_dist.st_mode):
        raise SystemExit(f"dist must be a non-symlink directory: {dist}")
    wheels = list(dist.glob("*.whl"))
    sdists = list(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise SystemExit(f"expected 1 wheel and 1 sdist in {dist}, found {len(wheels)} and {len(sdists)}")
    wheel, sdist = wheels[0], sdists[0]
    wheel_files = _read_wheel_safe(wheel)
    sdist_files = _read_sdist_safe(sdist)

    errors = []
    errors.extend(_verify_wheel_record(wheel_files, wheel.name))
    lic_path = Path(__file__).resolve().parents[1] / "LICENSE"
    try:
        st_lic = lic_path.lstat()
    except OSError as exc:
        raise SystemExit(f"LICENSE missing or unreadable: {exc}") from None
    if stat.S_ISLNK(st_lic.st_mode) or not stat.S_ISREG(st_lic.st_mode):
        raise SystemExit("LICENSE must be a non-symlink regular file")
    package_license = lic_path.read_bytes()
    retired_contact = b"augmentationaiadmin" + b"@" + b"gmail.com"
    wheel_licenses = [
        content
        for name, content in wheel_files.items()
        if name.endswith(".dist-info/licenses/LICENSE") or name.endswith(".dist-info/LICENSE")
    ]
    if wheel_licenses != [package_license]:
        errors.append(f"{wheel.name}: LICENSE missing or differs from project license")
    sdist_licenses = [
        content
        for name, content in sdist_files.items()
        if name.count("/") == 1 and name.endswith("/LICENSE")
    ]
    if sdist_licenses != [package_license]:
        errors.append(f"{sdist.name}: LICENSE missing or differs from project license")
    for package, files in [(wheel, wheel_files), (sdist, sdist_files)]:
        for name, content in files.items():
            if retired_contact in name.lower().encode() or retired_contact in content.lower():
                errors.append(f"{package.name}: obsolete contact in {name}")
    if any(name.endswith(".dist-info/entry_points.txt") for name in wheel_files):
        errors.append(f"{wheel.name}: unexpected entry points for the published SDK")
    wheel_file_names = [name for name in wheel_files if name.endswith(".dist-info/WHEEL")]
    if len(wheel_file_names) != 1:
        raise SystemExit(f"{wheel.name}: expected 1 WHEEL file, found {len(wheel_file_names)}")
    wheel_file_bytes = wheel_files[wheel_file_names[0]]
    _validate_metadata_bytes(wheel_file_bytes, f"{wheel.name} WHEEL")
    parsed_wheel_file = BytesParser().parsebytes(wheel_file_bytes, headersonly=True)
    wv = parsed_wheel_file.get_all("Wheel-Version", [])
    rip = parsed_wheel_file.get_all("Root-Is-Purelib", [])
    raw_tags = parsed_wheel_file.get_all("Tag", [])
    tags: list[str] = []
    for raw_tag in raw_tags:
        if not isinstance(raw_tag, str) or not raw_tag.strip() or any(ch.isspace() for ch in raw_tag.strip()):
            errors.append(f"{wheel.name}: WHEEL invalid Tag header: {raw_tag!r}")
        else:
            tags.append(raw_tag.strip())
    if len(wv) != 1 or not isinstance(wv[0], str) or not wv[0].strip():
        errors.append(f"{wheel.name}: WHEEL missing valid Wheel-Version header")
    elif not wv[0].strip().isascii() or not re.fullmatch(r"\d{1,4}(?:\.\d{1,4}){1,2}", wv[0].strip(), re.ASCII):
        errors.append(f"{wheel.name}: WHEEL invalid Wheel-Version header: {wv[0].strip()!r}")
    if len(rip) != 1 or not isinstance(rip[0], str) or rip[0].strip().lower() not in ("true", "false"):
        errors.append(f"{wheel.name}: WHEEL missing valid Root-Is-Purelib header")
    if not tags:
        errors.append(f"{wheel.name}: WHEEL missing Tag header")
    wheel_meta_names = [name for name in wheel_files if name.endswith(".dist-info/METADATA")]
    sdist_meta_names = [name for name in sdist_files if name.count("/") == 1 and name.endswith("/PKG-INFO")]
    if len(wheel_meta_names) != 1:
        raise SystemExit(f"{wheel.name}: expected 1 METADATA file, found {len(wheel_meta_names)}")
    if len(sdist_meta_names) != 1:
        raise SystemExit(f"{sdist.name}: expected 1 PKG-INFO file, found {len(sdist_meta_names)}")
    dist_info_prefixes = {
        name.split(".dist-info/", 1)[0] + ".dist-info"
        for name in (
            [n for n in wheel_files if ".dist-info/" in n]
        )
    }
    if len(dist_info_prefixes) != 1:
        raise SystemExit(f"{wheel.name}: expected 1 .dist-info directory, found {sorted(dist_info_prefixes)!r}")
    wheel_metadata, sdist_metadata = wheel_files[wheel_meta_names[0]], sdist_files[sdist_meta_names[0]]
    _validate_metadata_bytes(wheel_metadata, f"{wheel.name} METADATA")
    _validate_metadata_bytes(sdist_metadata, f"{sdist.name} PKG-INFO")
    parsed_wheel_meta = BytesParser().parsebytes(wheel_metadata, headersonly=True)
    parsed_sdist_meta = BytesParser().parsebytes(sdist_metadata, headersonly=True)
    errors.extend(_check_meta_identity_parity(parsed_wheel_meta, parsed_sdist_meta, wheel.name, sdist.name))
    w_name_vals = parsed_wheel_meta.get_all("Name", [])
    w_ver_vals = parsed_wheel_meta.get_all("Version", [])
    if len(w_name_vals) == 1 and len(w_ver_vals) == 1 and isinstance(w_name_vals[0], str) and isinstance(w_ver_vals[0], str):
        raw_name = w_name_vals[0].strip()
        norm_name = re.sub(r"[-_.]+", "_", raw_name).lower()
        ver_s = w_ver_vals[0].strip()
        want_prefix = f"{norm_name}-{ver_s}"
        if not wheel.name.startswith(f"{want_prefix}-"):
            errors.append(f"{wheel.name}: filename mismatch against metadata identity {want_prefix!r}")
        if sdist.name not in (f"{norm_name}-{ver_s}.tar.gz", f"{raw_name}-{ver_s}.tar.gz"):
            errors.append(f"{sdist.name}: filename mismatch against metadata identity {want_prefix!r}")
        if wheel_meta_names[0] != f"{want_prefix}.dist-info/METADATA":
            errors.append(f"{wheel.name}: .dist-info directory mismatch against metadata identity {want_prefix!r}")
        if sdist_meta_names[0] not in (f"{norm_name}-{ver_s}/PKG-INFO", f"{raw_name}-{ver_s}/PKG-INFO"):
            errors.append(f"{sdist.name}: top-level sdist directory mismatch against metadata identity {want_prefix!r}")
        else:
            sdist_top_prefix = sdist_meta_names[0].split("/", 1)[0] + "/"
            for sdist_member in sorted(sdist_files):
                if not sdist_member.startswith(sdist_top_prefix):
                    errors.append(f"{sdist.name}: stray member outside top-level directory {sdist_top_prefix!r}: {sdist_member!r}")
    wheel_stem_parts = wheel.name[:-4].split("-")
    if len(wheel_stem_parts) < 5:
        errors.append(f"{wheel.name}: invalid wheel filename tag structure")
    else:
        filename_tag = f"{wheel_stem_parts[-3]}-{wheel_stem_parts[-2]}-{wheel_stem_parts[-1]}"
        if tags and filename_tag not in tags:
            errors.append(
                f"{wheel.name}: WHEEL Tag header {tags!r} does not match wheel filename tag {filename_tag!r}"
            )
    for package, metadata in [(wheel, parsed_wheel_meta), (sdist, parsed_sdist_meta)]:
        for key, expected in [("Author-email", [CONTACT]), ("Maintainer-email", [CONTACT]),
                              ("Project-URL", URLS), ("Keywords", [KEYWORDS]),
                              ("Summary", [SUMMARY]), ("Classifier", CLASSIFIERS)]:
            actual = metadata.get_all(key, [])
            if any(not isinstance(value, str) for value in actual):
                errors.append(f"{package.name}: {key} contains non-ASCII or malformed header")
                continue
            if key == "Keywords":
                actual = [",".join(part.strip() for part in value.split(",")) for value in actual]
            if sorted(actual) != sorted(expected):
                errors.append(f"{package.name}: {key} mismatch")
    if errors:
        raise SystemExit("\n".join(errors))
    print("Release metadata verified in wheel METADATA and sdist PKG-INFO")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: test-python-release-metadata.py DIST_DIR")
    check(Path(sys.argv[1]))
