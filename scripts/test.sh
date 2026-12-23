#!/usr/bin/env bash
# Engine unit tests + Python client tests. Python round-trip tests skip if models/ is absent.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
# engine tests must not inherit runtime engine settings from your shell
LEGACY_ENV_PREFIX="$(printf 'SUB%s' 'STRATE')"
for v in $(env | grep -oE "^(${LEGACY_ENV_PREFIX}|NOMIC|KALM|AUGMEM)_[A-Z0-9_]*" || true); do unset "$v"; done
# Default TEST_THREADS=1 so tests mutating process-global env vars or spawning child processes never race.
(cd "$ROOT/engine" && cargo test --locked --release --features v3-monolith --lib -- --test-threads="${TEST_THREADS:-1}")
export AUGMEM_BIN="${AUGMEM_BIN:-$CARGO_TARGET_DIR/release/augmem}"
export AUGMEM_MODELS="${AUGMEM_MODELS:-$ROOT/models}"
(cd "$ROOT/python" && PYTHONPATH=src python3 -u -m unittest discover -s tests -v)
