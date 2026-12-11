#!/usr/bin/env bash
# Run in the release files directory. The trusted hashes come from the reviewer.
set -euo pipefail
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$WHEEL_SHA256" =~ ^[0-9a-f]{64}$ && "$SDIST_SHA256" =~ ^[0-9a-f]{64}$ ]]
shopt -s nullglob
python_files=(*.whl augmem-[0-9]*.tar.gz)
[[ ${#python_files[@]} == 2 ]]
wheel="augmem-${TAG#v}-py3-none-any.whl"
sdist="augmem-${TAG#v}.tar.gz"
printf '%s  %s\n' "$WHEEL_SHA256" "$wheel" | sha256sum -c -
printf '%s  %s\n' "$SDIST_SHA256" "$sdist" | sha256sum -c -
printf '%s  %s\n' "$WHEEL_SHA256" "$wheel" > "$wheel.sha256"
printf '%s  %s\n' "$SDIST_SHA256" "$sdist" > "$sdist.sha256"
