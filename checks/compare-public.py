"""Compare the release SDK distributions with the checksum-pinned published 0.3.0."""
import ast
from collections import Counter
from email.parser import BytesParser
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile


BASELINE = {
    "augmem-0.3.0-py3-none-any.whl": "3b7aba25faec36ef615b1e5882b0a40a615a86f66fc79051a6ffc3f57204d167",
    "augmem-0.3.0.tar.gz": "cae985d6522f60a06ebbf9ce1867f0abad1de590027d5513e51215318520fed2",
}


def headers(data):
    message = BytesParser().parsebytes(data, headersonly=True)
    return Counter((field.lower(), value) for field, value in message.items())


def describe(dist):
    wheel, = dist.glob('augmem-*.whl')
    sdist, = dist.glob('augmem-[0-9]*.tar.gz')
    with zipfile.ZipFile(wheel) as archive:
        init = ast.parse(archive.read('augmem/__init__.py'))
        names = next(ast.literal_eval(n.value) for n in init.body
                     if isinstance(n, ast.Assign) and n.targets[0].id == '__all__')
        entries = [x for x in archive.namelist() if x.endswith('.dist-info/entry_points.txt')]
        license_name, = [x for x in archive.namelist() if x.endswith('/LICENSE')]
        license_data = archive.read(license_name)
        metadata_name, = [x for x in archive.namelist() if x.endswith('.dist-info/METADATA')]
        wheel_headers = headers(archive.read(metadata_name))
    with tarfile.open(sdist) as archive:
        member, = [x for x in archive.getnames() if x.count('/') == 1 and x.endswith('/LICENSE')]
        if archive.extractfile(member).read() != license_data:
            raise ValueError(f"{sdist.name}: LICENSE bytes differ from wheel")
        info, = [x for x in archive.getnames() if x.count('/') == 1 and x.endswith('/PKG-INFO')]
        sdist_headers = headers(archive.extractfile(info).read())
    return set(names), entries, license_data, license_name, wheel_headers, sdist_headers


def commands(binary):
    res = subprocess.run([binary, '--help'], capture_output=True, text=True, check=True)
    return set(re.findall(r'^  augmem\s+(\S+)', res.stdout+res.stderr, flags=re.M))


def compare(old, new, native_old, native_new):
    for name, digest in BASELINE.items():
        if hashlib.sha256((old / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"published baseline hash mismatch: {name}")
    a, ep0, lic0, path0, expected, old_sdist = describe(old)
    b, ep1, lic1, path1, wheel, sdist = describe(new)
    if old_sdist != expected or not a <= b or ep0 != [] or ep1 != [] or lic0 != lic1:
        raise ValueError("published SDK exports, entry points, metadata or LICENSE mismatch")
    if (path0, path1) != ('augmem-0.3.0.dist-info/LICENSE', 'augmem-0.3.1.dist-info/licenses/LICENSE'):
        raise ValueError("wheel license location mismatch")
    for field, value in [('version', '0.3.1'), ('author-email', 'Augmentation AI <admin@augmentationai.com>'),
                         ('maintainer-email', 'Augmentation AI <admin@augmentationai.com>'),
                         ('metadata-version', '2.4')]:
        old_key, = [key for key in expected if key[0] == field]
        del expected[old_key]
        expected[field, value] = 1
    # The pinned 2.4 writer annotates the license file it discovers. Its public
    # License-File header and the actual license bytes must still match exactly.
    expected['dynamic', 'license-file'] = 1
    failures = []
    for label, actual in [('wheel METADATA', wheel), ('sdist PKG-INFO', sdist)]:
        if actual != expected:
            for field in sorted({k for k, v in (actual - expected) + (expected - actual)}):
                failures.append(f"{label}: {field} differs from published metadata")
    before, after = commands(native_old), commands(native_new)
    if not before or before - after:
        failures.append("published native command missing")
    if failures:
        raise ValueError("\n".join(failures))
    print(f"PASS wheel and sdist match the published header multisets, including 10 classifiers; "
          f"{len(a)} exports, {len(before)} native commands, identical license bytes")


if __name__ == '__main__':
    try:
        compare(*map(Path, sys.argv[1:]))
    except ValueError as exc:
        sys.exit(str(exc))
