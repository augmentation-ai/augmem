"""Build the SDK release pair once, using the release commit timestamp."""

import gzip
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile


def _validate_tar_member(member: tarfile.TarInfo) -> None:
    name = member.name
    if not isinstance(name, str) or not name:
        raise SystemExit(f"invalid empty tar entry name: {name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in name):
        raise SystemExit(f"tar entry contains control or surrogate char: {name!r}")
    if name.startswith("/") or "\\" in name:
        raise SystemExit(f"tar entry must be a relative POSIX path: {name!r}")
    segs = name.split("/")
    if any(seg in ("", ".", "..") for seg in segs):
        raise SystemExit(f"tar entry contains disallowed path segment: {name!r}")
    if name.endswith(".pyc") or "__pycache__" in segs:
        raise SystemExit(f"tar entry contains disallowed Python bytecode artifact: {name!r}")
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        raise SystemExit(f"refusing unsafe non-regular tar entry: {name!r}")
    if not (member.isdir() or member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)):
        raise SystemExit(f"refusing unsupported tar entry type {member.type!r}: {name!r}")
    if member.linkname:
        raise SystemExit(f"refusing tar entry with unexpected linkname on {name!r}: {member.linkname!r}")
    if member.isdir() and member.size != 0:
        raise SystemExit(f"refusing tar directory entry with non-zero size ({member.size}): {name!r}")
    if member.size < 0:
        raise SystemExit(f"refusing tar entry with negative size ({member.size}): {name!r}")
    if member.mode < 0:
        raise SystemExit(f"refusing tar entry with negative mode ({member.mode}): {name!r}")
    for pk, pv in (member.pax_headers or {}).items():
        if not isinstance(pk, str) or any(
            ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in pk
        ):
            raise SystemExit(f"tar entry pax header key invalid on {name!r}: {pk!r}")
        if not isinstance(pv, str) or any(
            ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in pv
        ):
            raise SystemExit(f"tar entry pax header value invalid on {name!r}: {pk!r}")
        if pk in ("linkpath", "type"):
            raise SystemExit(f"refusing disallowed tar pax header {pk!r} on {name!r}")


_MAX_EPOCH = 4102444800  # 2100-01-01T00:00:00Z
_MAX_SDIST_MEMBERS = 4096
_MAX_SDIST_MEMBER_BYTES = 64 * 1024 * 1024
_MAX_SDIST_TOTAL_BYTES = 128 * 1024 * 1024


def _normalize_sdist(source_archive: Path, epoch: int) -> None:
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0 or epoch > _MAX_EPOCH:
        raise SystemExit(f"invalid SOURCE_DATE_EPOCH: {epoch!r}")
    if not isinstance(source_archive, Path) or not str(source_archive.name).endswith(".tar.gz"):
        raise SystemExit(f"sdist archive must have '.tar.gz' suffix: {source_archive!r}")
    for anc in source_archive.parents:
        if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
            continue
        try:
            st_anc = os.lstat(anc)
        except FileNotFoundError:
            raise SystemExit(f"sdist parent directory missing: {anc}") from None
        except OSError as exc:
            raise SystemExit(f"sdist ancestor directory not accessible ({anc}): {exc}") from None
        if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
            raise SystemExit(f"sdist ancestor directory must be a non-symlink directory: {anc}")
    try:
        st_arc = os.lstat(source_archive)
    except OSError as exc:
        raise SystemExit(f"sdist archive not accessible: {source_archive}: {exc}") from None
    if stat.S_ISLNK(st_arc.st_mode) or not stat.S_ISREG(st_arc.st_mode) or st_arc.st_nlink != 1:
        raise SystemExit(f"sdist archive must be a non-symlink single-link regular file: {source_archive}")
    normalized = source_archive.with_suffix(".normalized")
    seen: set[str] = set()
    created_normalized = False
    try:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(normalized, flags, 0o644)
        except OSError as exc:
            raise SystemExit(f"refusing pre-existing or unsafe temp archive {normalized}: {exc}") from None
        created_normalized = True
        in_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd_in = os.open(source_archive, in_flags)
        except OSError as exc:
            raise SystemExit(f"failed to open sdist archive safely ({source_archive}): {exc}") from None
        try:
            st_in = os.fstat(fd_in)
            if (
                not stat.S_ISREG(st_in.st_mode)
                or st_in.st_nlink != 1
                or st_in.st_size <= 0
                or st_in.st_size > _MAX_SDIST_TOTAL_BYTES * 2
                or (st_in.st_dev, st_in.st_ino, st_in.st_mode, st_in.st_size)
                != (st_arc.st_dev, st_arc.st_ino, st_arc.st_mode, st_arc.st_size)
            ):
                raise SystemExit(f"sdist archive invalid, empty, oversized, or changed before normalization open: {source_archive}")
        except BaseException:
            os.close(fd_in)
            raise
        try:
            with os.fdopen(fd_in, "rb") as raw_in, tarfile.open(fileobj=raw_in, mode="r:gz") as original, os.fdopen(fd, "wb") as raw:
                members: list[tarfile.TarInfo] = []
                for member in original:
                    if len(members) >= _MAX_SDIST_MEMBERS:
                        raise SystemExit(f"sdist exceeds member count cap ({_MAX_SDIST_MEMBERS})")
                    _validate_tar_member(member)
                    if member.name in seen:
                        raise SystemExit(f"duplicate tar entry: {member.name!r}")
                    if member.size < 0 or member.size > _MAX_SDIST_MEMBER_BYTES:
                        raise SystemExit(f"sdist member exceeds size cap: {member.name!r}")
                    seen.add(member.name)
                    members.append(member)
                if not members:
                    raise SystemExit(f"sdist archive contains no entries: {source_archive}")
                total_bytes = 0
                with gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=epoch) as zipped:
                    with tarfile.open(fileobj=zipped, mode="w|") as archive:
                        for member in sorted(members, key=lambda entry: entry.name):
                            member.mode = member.mode & 0o777
                            member.mtime = epoch
                            member.uid = member.gid = 0
                            member.uname = member.gname = ""
                            member.pax_headers.pop("mtime", None)
                            fileobj = None
                            if member.isfile():
                                extracted = original.extractfile(member)
                                if extracted is None:
                                    raise SystemExit(f"failed to extract regular tar entry: {member.name!r}")
                                data = extracted.read(_MAX_SDIST_MEMBER_BYTES + 1)
                                if len(data) > _MAX_SDIST_MEMBER_BYTES:
                                    raise SystemExit(f"extracted sdist member exceeds size cap: {member.name!r}")
                                if len(data) != member.size:
                                    raise SystemExit(f"truncated or mismatched sdist member size: {member.name!r}")
                                total_bytes += len(data)
                                if total_bytes > _MAX_SDIST_TOTAL_BYTES:
                                    raise SystemExit(f"sdist exceeds total extracted size cap ({_MAX_SDIST_TOTAL_BYTES})")
                                member.size = len(data)
                                fileobj = io.BytesIO(data)
                            archive.addfile(member, fileobj)
                raw.flush()
                os.fsync(raw.fileno())
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise SystemExit(f"failed to normalize sdist archive {source_archive}: {exc}") from None
        try:
            st_norm = os.lstat(normalized)
        except OSError as exc:
            raise SystemExit(f"normalized archive missing before replace: {normalized}: {exc}") from None
        if stat.S_ISLNK(st_norm.st_mode) or not stat.S_ISREG(st_norm.st_mode) or st_norm.st_nlink != 1:
            raise SystemExit(f"normalized archive modified or symlinked before replace: {normalized}")
        try:
            st_pre_replace = os.lstat(source_archive)
        except OSError as exc:
            raise SystemExit(f"sdist archive disappeared before replace: {source_archive}: {exc}") from None
        if (
            stat.S_ISLNK(st_pre_replace.st_mode)
            or not stat.S_ISREG(st_pre_replace.st_mode)
            or st_pre_replace.st_nlink != 1
            or (
                st_pre_replace.st_dev,
                st_pre_replace.st_ino,
                st_pre_replace.st_mode,
                st_pre_replace.st_size,
                st_pre_replace.st_mtime_ns,
            )
            != (st_arc.st_dev, st_arc.st_ino, st_arc.st_mode, st_arc.st_size, st_arc.st_mtime_ns)
        ):
            raise SystemExit(f"sdist archive modified concurrently during normalization: {source_archive}")
        os.replace(normalized, source_archive)
    except BaseException:
        if created_normalized:
            try:
                normalized.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def main():
    os.umask(0o022)
    if len(sys.argv) != 3:
        raise SystemExit("usage: build-python-release.py SOURCE OUTPUT")
    for raw_arg in sys.argv[1:]:
        if not raw_arg.strip() or raw_arg != raw_arg.strip() or any(
            ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in raw_arg
        ):
            raise SystemExit(f"invalid CLI path argument: {raw_arg!r}")
    source, output = map(Path, sys.argv[1:])
    for label, p in (("source", source), ("output", output)):
        for anc in p.parents:
            if os.name == "posix" and str(anc) in ("/var", "/tmp", "/etc"):
                continue
            try:
                st_anc = os.lstat(anc)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise SystemExit(f"release {label} ancestor path not accessible ({anc}): {exc}") from None
            if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
                raise SystemExit(f"release {label} ancestor path must be a non-symlink directory: {anc}")
    try:
        st_src = os.lstat(source)
    except OSError as exc:
        raise SystemExit(f"release source path not accessible: {source}: {exc}") from None
    if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISDIR(st_src.st_mode):
        raise SystemExit(f"release source path must be a non-symlink directory: {source}")
    # Both the reviewer and the release runner build from the checked-out release commit.
    try:
        raw_epoch = subprocess.check_output(
            ["git", "-C", str(source), "show", "-s", "--format=%ct", "HEAD"],
            text=True,
            timeout=30,
        ).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"failed to read git commit timestamp from {source}: {exc}") from None
    if not raw_epoch.isascii() or not re.fullmatch(r"\d{1,12}", raw_epoch, re.ASCII):
        raise SystemExit(f"invalid git commit timestamp for SOURCE_DATE_EPOCH: {raw_epoch!r}")
    epoch = int(raw_epoch)
    if epoch < 0 or epoch > _MAX_EPOCH:
        raise SystemExit(f"invalid SOURCE_DATE_EPOCH: {epoch!r}")
    os.environ["SOURCE_DATE_EPOCH"] = str(epoch)
    if os.path.lexists(output):
        st_out = os.lstat(output)
        if stat.S_ISLNK(st_out.st_mode) or not stat.S_ISDIR(st_out.st_mode):
            raise SystemExit(f"release output path must be a non-symlink directory: {output}")
    try:
        src_res = source.resolve()
        out_res = output.resolve()
    except (OSError, RuntimeError) as exc:
        raise SystemExit(f"failed to resolve release paths: {exc}") from None
    if out_res == src_res or src_res in out_res.parents:
        raise SystemExit(f"release output directory must not overlap source checkout ({output})")
    output.mkdir(parents=True, exist_ok=True)
    st_out_post = os.lstat(output)
    if stat.S_ISLNK(st_out_post.st_mode) or not stat.S_ISDIR(st_out_post.st_mode):
        raise SystemExit(f"release output path must remain a non-symlink directory: {output}")
    if any(output.iterdir()):
        raise SystemExit("use an empty release directory")
    pyproject = source / "pyproject.toml"
    try:
        st_toml = os.lstat(pyproject)
    except OSError as exc:
        raise SystemExit(f"release pyproject.toml missing or unreadable ({pyproject}): {exc}") from None
    if stat.S_ISLNK(st_toml.st_mode) or not stat.S_ISREG(st_toml.st_mode) or st_toml.st_nlink != 1:
        raise SystemExit(f"release pyproject.toml must be a non-symlink single-link regular file: {pyproject}")
    if st_toml.st_size < 0 or st_toml.st_size > _MAX_SDIST_MEMBER_BYTES:
        raise SystemExit(f"release pyproject.toml exceeds size cap ({_MAX_SDIST_MEMBER_BYTES} bytes): {pyproject}")
    try:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "build",
                "--no-isolation",
                "--outdir",
                str(output.resolve()),
                str(source.resolve()),
            ],
            timeout=300,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"python release build failed: {exc}") from None

    # Setuptools records staging-file mtimes and gzip's creation time in its sdist.
    # Preserve the packaged files and their modes, using release metadata for the tar.
    archives = list(output.glob("*.tar.gz"))
    if len(archives) != 1:
        raise SystemExit(f"expected 1 sdist archive in {output}, found {len(archives)}")
    _normalize_sdist(archives[0], epoch)


if __name__ == "__main__":
    main()
