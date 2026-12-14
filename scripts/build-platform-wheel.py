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


def _rewrite_wheel_metadata(wheel_txt: str, plat_tag: str) -> str:
    lines = [line for line in wheel_txt.splitlines() if line.strip()]
    out: List[str] = []
    saw_root = False
    replaced_tags = False
    for line in lines:
        if line.startswith("Root-Is-Purelib:"):
            out.append("Root-Is-Purelib: false")
            saw_root = True
        elif line.startswith("Tag:"):
            if not replaced_tags:
                out.append(f"Tag: py3-none-{plat_tag}")
                replaced_tags = True
        else:
            out.append(line)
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
        check=True,
    )
    wheels = list(stage.glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"expected 1 wheel in {stage}, found {len(wheels)}")
    return wheels[0]


def _build_from_source_fallback(source: Path, dist_dir: Path, plat_tag: str, binary: Path, epoch: int) -> Path:
    """Build a PEP-427 wheel directly using pyproject metadata if python -m build is unavailable."""
    pyproject = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
    proj = pyproject["project"]
    name = proj["name"]
    version = proj["version"]
    norm_name = re.sub(r"[-_.]+", "_", name).lower()
    dist_info = f"{norm_name}-{version}.dist-info"
    exe_name = "augmem.exe" if plat_tag.startswith("win") else "augmem"
    out_wheel = dist_dir / f"{norm_name}-{version}-py3-none-{plat_tag}.whl"

    license_file = source / "LICENSE"
    if not license_file.is_file():
        license_file = source.parent / "LICENSE"
    readme_file = source / "README.md"

    entries: Dict[str, Tuple[bytes, int]] = {}
    pkg_src = source / "src" / "augmem"
    for p in sorted(pkg_src.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
            rel = "augmem/" + p.relative_to(pkg_src).as_posix()
            entries[rel] = (p.read_bytes(), 0o644)

    entries[f"augmem/bin/{exe_name}"] = (binary.read_bytes(), 0o755)
    if license_file.is_file():
        entries[f"{dist_info}/licenses/LICENSE"] = (license_file.read_bytes(), 0o644)

    meta_lines = [
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
        f"Summary: {proj.get('description', '')}",
        f"Requires-Python: {proj.get('requires-python', '>=3.9')}",
    ]
    if "keywords" in proj:
        meta_lines.append("Keywords: " + ",".join(proj["keywords"]))
    for c in proj.get("classifiers", []):
        meta_lines.append(f"Classifier: {c}")
    for k, v in proj.get("urls", {}).items():
        meta_lines.append(f"Project-URL: {k}, {v}")
    meta_body = "\n".join(meta_lines) + "\n"
    if readme_file.is_file():
        meta_body += "\n" + readme_file.read_text(encoding="utf-8")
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
    dt = (2026, 1, 1, 0, 0, 0)
    if epoch > 0:
        import datetime

        t = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
        if t.year >= 1980:
            dt = (t.year, t.month, t.day, t.hour, t.minute, t.second)

    rows: List[Tuple[str, str, str]] = []
    with zipfile.ZipFile(out_wheel, "w", compression=zipfile.ZIP_DEFLATED) as zf:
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


ELF_MACHINE_ARCH = {
    62: ("Advanced Micro Devices X86-64", "x86_64"),
    183: ("AArch64", "aarch64"),
}
MANYLINUX_RE = re.compile(r"^manylinux_(\d+)_(\d+)_(x86_64|aarch64)$")
GLIBC_TAG_RE = re.compile(r"\bGLIBC_(\d+(?:\.\d+)+)\b")
GLIBC_PRIVATE_RE = re.compile(r"\bGLIBC_PRIVATE\b")


def _parse_version_tuple(raw: str) -> Tuple[int, ...]:
    if not re.fullmatch(r"\d+(?:\.\d+)+", raw):
        raise SystemExit(f"invalid version string: {raw!r}")
    return tuple(int(p) for p in raw.split("."))


def _verify_elf_for_manylinux(binary: Path, plat_tag: str, max_glibc: Optional[str]) -> None:
    m = MANYLINUX_RE.match(plat_tag)
    if not m:
        raise SystemExit(f"unsupported manylinux tag format: {plat_tag!r}")
    tag_floor = (int(m.group(1)), int(m.group(2)))
    want_arch = m.group(3)
    if max_glibc is not None:
        req_floor = _parse_version_tuple(max_glibc)
        if req_floor > tag_floor:
            raise SystemExit(
                f"refusing --max-glibc {max_glibc} newer than claimed tag {plat_tag} "
                f"(floor {tag_floor[0]}.{tag_floor[1]})"
            )
        floor = req_floor
    else:
        floor = tag_floor

    raw_hdr = binary.read_bytes()[:24]
    if len(raw_hdr) < 20 or raw_hdr[:4] != b"\x7fELF":
        raise SystemExit(f"binary for {plat_tag} must be an ELF executable: {binary}")
    endian = "<" if raw_hdr[5] == 1 else ">"
    (e_machine,) = struct.unpack_from(endian + "H", raw_hdr, 18)

    try:
        hdr_out = subprocess.run(
            ["readelf", "--wide", "-h", "--", str(binary)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"failed to inspect ELF header via readelf for {binary}: {exc}")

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
            check=True,
        ).stdout
        sym_out = subprocess.run(
            ["readelf", "--wide", "--dyn-syms", "--", str(binary)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"failed to inspect glibc symbols via readelf for {binary}: {exc}")

    combined = ver_out + sym_out
    if GLIBC_PRIVATE_RE.search(combined):
        raise SystemExit(f"GLIBC_PRIVATE referenced in {binary}; unsafe for {plat_tag}")
    seen = sorted({_parse_version_tuple(mm.group(1)) for mm in GLIBC_TAG_RE.finditer(combined)})
    if not seen:
        raise SystemExit(f"no GLIBC version tags found in {binary} for {plat_tag}")
    if max(seen) > floor:
        top = ".".join(map(str, max(seen)))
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
    head = binary.read_bytes()[:4096]
    if plat_tag == "win_amd64":
        if len(head) < 64 or head[:2] != b"MZ":
            raise SystemExit(f"binary for {plat_tag} must be a Windows PE executable: {binary}")
        (pe_off,) = struct.unpack_from("<I", head, 60)
        if pe_off + 6 > len(head) or head[pe_off:pe_off + 4] != b"PE\x00\x00":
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
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"engine binary must be a non-symlink regular file: {binary}")
    _verify_binary_compatibility(binary, plat_tag, max_glibc=max_glibc)

    pyproject = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
    proj = pyproject["project"]
    norm_name = re.sub(r"[-_.]+", "_", proj["name"]).lower()
    planned_out = outdir / f"{norm_name}-{proj['version']}-py3-none-{plat_tag}.whl"
    if dry_run:
        return planned_out

    if epoch is None:
        git_root = source.parent if (source.parent / ".git").exists() else source
        if (git_root / ".git").exists():
            epoch = int(
                subprocess.check_output(
                    ["git", "-C", str(git_root), "show", "-s", "--format=%ct", "HEAD"],
                    text=True,
                ).strip()
            )
        else:
            epoch = 1767225600

    with tempfile.TemporaryDirectory(prefix="augmem-plat-wheel-") as tmp:
        stage = Path(tmp)
        try:
            base_whl = _build_base_pure_wheel(source, stage, epoch)
        except subprocess.CalledProcessError:
            outdir.mkdir(parents=True, exist_ok=True)
            return _build_from_source_fallback(source, outdir, plat_tag, binary, epoch)

        exe_name = "augmem.exe" if plat_tag.startswith("win") else "augmem"
        entries: Dict[str, Tuple[bytes, int]] = {}
        dist_info: Optional[str] = None
        with zipfile.ZipFile(base_whl) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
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
        if not dist_info:
            raise SystemExit("built wheel missing .dist-info metadata")
        entries[f"augmem/bin/{exe_name}"] = (binary.read_bytes(), 0o755)
        stem_parts = base_whl.name[:-4].split("-")
        out_name = f"{stem_parts[0]}-{stem_parts[1]}-py3-none-{plat_tag}.whl"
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
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"engine binary must be a non-symlink regular file: {binary_abs}")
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
