"""Build the SDK release pair once, using the release commit timestamp."""

import gzip
import os
from pathlib import Path
import subprocess
import sys
import tarfile


def main():
    os.umask(0o022)
    source, output = map(Path, sys.argv[1:])
    # Both the reviewer and the release runner build from the checked-out release commit.
    epoch = int(
        subprocess.check_output(
            ["git", "-C", str(source), "show", "-s", "--format=%ct", "HEAD"], text=True
        ).strip()
    )
    os.environ["SOURCE_DATE_EPOCH"] = str(epoch)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise SystemExit("use an empty release directory")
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
        check=True,
    )

    # Setuptools records staging-file mtimes and gzip's creation time in its sdist.
    # Preserve the packaged files and their modes, using release metadata for the tar.
    (source_archive,) = output.glob("*.tar.gz")
    normalized = source_archive.with_suffix(".normalized")
    with tarfile.open(source_archive) as original, normalized.open("wb") as raw:
        with gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=epoch) as zipped:
            with tarfile.open(fileobj=zipped, mode="w|") as archive:
                for member in sorted(original, key=lambda entry: entry.name):
                    member.mtime = epoch
                    member.uid = member.gid = 0
                    member.uname = member.gname = ""
                    member.pax_headers.pop("mtime", None)
                    archive.addfile(
                        member,
                        original.extractfile(member) if member.isfile() else None,
                    )
    normalized.replace(source_archive)


if __name__ == "__main__":
    main()
