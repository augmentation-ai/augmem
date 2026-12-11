"""Check the published contact, links and keywords in both built SDK packages."""
from email.parser import BytesParser
from pathlib import Path
import sys
import tarfile
import zipfile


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


def check(dist):
    wheel, = dist.glob("*.whl")
    sdist, = dist.glob("*.tar.gz")
    with zipfile.ZipFile(wheel) as archive:
        wheel_files = {name: archive.read(name) for name in archive.namelist()}
    with tarfile.open(sdist) as archive:
        sdist_files = {entry.name: archive.extractfile(entry).read()
                       for entry in archive if entry.isfile()}

    errors = []
    package_license = (Path(__file__).resolve().parents[1] / "LICENSE").read_bytes()
    retired_contact = b"augmentationaiadmin" + b"@" + b"gmail.com"
    for package, files in [(wheel, wheel_files), (sdist, sdist_files)]:
        licenses = [content for name, content in files.items() if name.endswith("/LICENSE")]
        if licenses != [package_license]:
            errors.append(f"{package.name}: LICENSE missing or differs from project license")
        for name, content in files.items():
            if retired_contact in name.lower().encode() or retired_contact in content.lower():
                errors.append(f"{package.name}: obsolete contact in {name}")
    if any(name.endswith(".dist-info/entry_points.txt") for name in wheel_files):
        errors.append(f"{wheel.name}: unexpected entry points for the published SDK")
    wheel_name, = [name for name in wheel_files if name.endswith(".dist-info/METADATA")]
    sdist_name, = [name for name in sdist_files if name.count("/") == 1 and name.endswith("/PKG-INFO")]
    wheel_metadata, sdist_metadata = wheel_files[wheel_name], sdist_files[sdist_name]
    for package, data in [(wheel, wheel_metadata), (sdist, sdist_metadata)]:
        metadata = BytesParser().parsebytes(data, headersonly=True)
        for key, expected in [("Author-email", [CONTACT]), ("Maintainer-email", [CONTACT]),
                              ("Project-URL", URLS), ("Keywords", [KEYWORDS]),
                              ("Summary", [SUMMARY]), ("Classifier", CLASSIFIERS)]:
            actual = metadata.get_all(key, [])
            if key == "Keywords":
                actual = [",".join(part.strip() for part in value.split(",")) for value in actual]
            if sorted(actual) != sorted(expected):
                errors.append(f"{package.name}: {key} mismatch")
    if errors:
        raise SystemExit("\n".join(errors))
    print("Release metadata verified in wheel METADATA and sdist PKG-INFO")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
