#!/usr/bin/env bash
# Formatting and clippy. These are the same checks CI runs.
# Build and tests stay in scripts/build.sh and scripts/test.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

if [ "$#" -gt 1 ]; then
  echo "usage: scripts/check.sh [all|fmt|clippy]" >&2
  exit 2
fi
mode="${1:-all}"

fmt_one() {
  local dir="$1"
  echo "== cargo fmt --check ($dir)"
  (cd "$ROOT/$dir" && cargo fmt --all -- --check)
}

fmt_all() {
  fmt_one engine
  fmt_one augvault
  fmt_one encoder/rust
  fmt_one models-rs-kalm-ssd
  fmt_one vendor/models-rs
  fmt_one vendor/rerank-rs
}

clippy_engine() {
  echo "== cargo clippy -D warnings (engine, features v3-monolith)"
  (
    cd "$ROOT/engine"
    cargo clippy --locked --features v3-monolith --all-targets -- -D warnings
  )
}

clippy_augvault() {
  echo "== cargo clippy -D warnings (augvault)"
  (
    cd "$ROOT/augvault"
    cargo clippy --locked --all-targets -- -D warnings
  )
}

clippy_all() {
  clippy_engine
  clippy_augvault
}

case "$mode" in
  fmt) fmt_all ;;
  clippy) clippy_all ;;
  all)
    fmt_all
    clippy_all
    ;;
  *)
    echo "usage: scripts/check.sh [all|fmt|clippy]" >&2
    exit 2
    ;;
esac
