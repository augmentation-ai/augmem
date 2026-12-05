#!/usr/bin/env bash
# Engine unit tests + Python client tests. Python round-trip tests skip if models/ is absent.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
# engine tests must not inherit runtime engine settings from your shell
for v in $(env | grep -oE '^(SUBSTRATE|NOMIC|KALM|AUGMEM)_[A-Z0-9_]*' || true); do unset "$v"; done
(cd "$ROOT/engine" && cargo test --locked --release --features v3-monolith --lib -- --test-threads="${TEST_THREADS:-4}")
export AUGMEM_BIN="${AUGMEM_BIN:-$CARGO_TARGET_DIR/release/augmem}"
export AUGMEM_MODELS="${AUGMEM_MODELS:-$ROOT/models}"
(cd "$ROOT/python" && PYTHONPATH=src python3 -m unittest discover -s tests -v)
