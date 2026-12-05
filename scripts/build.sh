#!/usr/bin/env bash
# Build the augmem engine (release, nomic + KaLM in-process). Output: target/release/augmem
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
cd "$ROOT/engine"
cargo build --locked --release --features v3-monolith --bin augmem
echo "built: $CARGO_TARGET_DIR/release/augmem"
