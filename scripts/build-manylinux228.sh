#!/usr/bin/env bash
# Build an augmem engine binary with glibc <= 2.28 (or verify an existing binary)
# and assemble a PEP-427 manylinux_2_28 platform wheel containing augmem/bin/augmem.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/build-manylinux228.sh [--arch x86_64|aarch64] [--max-glibc 2.28] [--out-dir dist] [--binary PATH] [--dry-run]

Builds inside quay.io/pypa/manylinux_2_28_<arch> with --target-dir /src/target and --features v3-monolith,
verifies ELF machine + scripts/check-glibc-floor.py --max <MAX_GLIBC>, and creates the platform wheel via
scripts/build-platform-wheel.py.
EOF
}

ARCH="$(uname -m)"
MAX_GLIBC="2.28"
OUT_DIR=""
BINARY=""
DRY_RUN=0
CARGO_FEATURES="${CARGO_FEATURES-v3-monolith}"
MANYLINUX_IMAGE_DIGEST="${MANYLINUX_IMAGE_DIGEST:-}"
ZERO_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:?--arch requires a value}"
      shift 2
      ;;
    --max-glibc)
      MAX_GLIBC="${2:?--max-glibc requires a value}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a value}"
      shift 2
      ;;
    --binary)
      BINARY="${2:?--binary requires a value}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$ARCH" in
  x86_64|amd64)
    ARCH="x86_64"
    RUST_TARGET="x86_64-unknown-linux-gnu"
    WANT_MACHINE="Advanced Micro Devices X86-64"
    ;;
  aarch64|arm64)
    ARCH="aarch64"
    RUST_TARGET="aarch64-unknown-linux-gnu"
    WANT_MACHINE="AArch64"
    ;;
  *)
    echo "unsupported Linux wheel arch: $ARCH (expected x86_64 or aarch64)" >&2
    exit 2
    ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/dist}"
PLAT_TAG="manylinux_2_28_${ARCH}"
IMAGE="quay.io/pypa/manylinux_2_28_${ARCH}"

if [[ ! "$CARGO_FEATURES" =~ ^[A-Za-z0-9_,-]+$ ]] || [[ "$CARGO_FEATURES" == -* ]]; then
  echo "invalid CARGO_FEATURES (expected ^[A-Za-z0-9_,-]+$ without leading dash): $CARGO_FEATURES" >&2
  exit 2
fi

if [[ -n "$MANYLINUX_IMAGE_DIGEST" ]]; then
  if [[ ! "$MANYLINUX_IMAGE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || [[ "$MANYLINUX_IMAGE_DIGEST" == "$ZERO_DIGEST" ]]; then
    echo "invalid MANYLINUX_IMAGE_DIGEST (expected non-zero sha256:<64-hex>): $MANYLINUX_IMAGE_DIGEST" >&2
    exit 2
  fi
  PINNED_IMAGE="${IMAGE}@${MANYLINUX_IMAGE_DIGEST}"
else
  PINNED_IMAGE="${IMAGE}@sha256:REPLACE_WITH_VERIFIED_MANYLINUX_DIGEST"
fi

# Never allow claiming manylinux_2_28_* with a max-glibc newer than 2.28.
python3 - "$MAX_GLIBC" "$PLAT_TAG" <<'PY'
import re, sys
raw, tag = sys.argv[1], sys.argv[2]
if not re.fullmatch(r"\d+(?:\.\d+)+", raw):
    raise SystemExit(f"invalid --max-glibc {raw!r}")
ver = tuple(int(p) for p in raw.split("."))
if ver > (2, 28):
    raise SystemExit(f"refusing --max-glibc {raw} > 2.28 under tag {tag}")
PY

check_binary_elf_and_glibc() {
  local bin="$1"
  if [[ ! -f "$bin" || -L "$bin" ]]; then
    echo "binary must be a regular non-symlink file: $bin" >&2
    return 1
  fi
  local hdr machine
  hdr="$(readelf --wide -h -- "$bin" 2>&1)" || {
    echo "not a valid ELF binary ($bin): $hdr" >&2
    return 1
  }
  machine="$(printf '%s\n' "$hdr" | sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p' | head -n1)"
  if [[ "$machine" != "$WANT_MACHINE" ]]; then
    echo "ELF machine mismatch for $PLAT_TAG: got '$machine', expected '$WANT_MACHINE'" >&2
    return 1
  fi
  python3 "$REPO_ROOT/scripts/check-glibc-floor.py" --max "$MAX_GLIBC" "$bin"
}

if [[ -n "$BINARY" ]]; then
  check_binary_elf_and_glibc "$BINARY"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
DRY-RUN:
  image: $PINNED_IMAGE
  digest_pin: ${MANYLINUX_IMAGE_DIGEST:-UNSET_REQUIRED_FOR_CONTAINER_BUILD}
  rust_target: $RUST_TARGET
  cargo_features: $CARGO_FEATURES
  target_dir: $REPO_ROOT/target
  max_glibc: $MAX_GLIBC
  plat_tag: $PLAT_TAG
  outdir: $OUT_DIR
EOF
  exit 0
fi

if [[ -n "$BINARY" ]]; then
  python3 "$REPO_ROOT/scripts/build-platform-wheel.py" \
    --source "$REPO_ROOT/python" \
    --binary "$BINARY" \
    --plat-tag "$PLAT_TAG" \
    --max-glibc "$MAX_GLIBC" \
    --outdir "$OUT_DIR"
  exit 0
fi

RUNTIME=""
if command -v docker >/dev/null 2>&1; then
  RUNTIME="docker"
elif command -v podman >/dev/null 2>&1; then
  RUNTIME="podman"
else
  echo "neither docker nor podman found; pass --binary PATH or --dry-run" >&2
  exit 1
fi

if [[ -z "$MANYLINUX_IMAGE_DIGEST" ]]; then
  echo "refusing unpinned container build: set MANYLINUX_IMAGE_DIGEST=sha256:<64-hex> for $IMAGE" >&2
  exit 2
fi

# shellcheck disable=SC2016 # Intentionally expanded inside the container bash -c with positional args.
"$RUNTIME" run --rm \
  -v "$REPO_ROOT:/src:rw" \
  -w /src \
  "$PINNED_IMAGE" \
  bash -c 'set -euo pipefail; PATH="${CARGO_HOME:-${HOME:-/tmp}/.cargo}/bin:${HOME:-/tmp}/.cargo/bin:$PATH"; exec cargo build --manifest-path /src/engine/Cargo.toml --target-dir /src/target --release --target "$1" --features "$2" --bin augmem --locked' \
  _ "$RUST_TARGET" "$CARGO_FEATURES"

BUILT_BIN="$REPO_ROOT/target/$RUST_TARGET/release/augmem"
check_binary_elf_and_glibc "$BUILT_BIN"
python3 "$REPO_ROOT/scripts/build-platform-wheel.py" \
  --source "$REPO_ROOT/python" \
  --binary "$BUILT_BIN" \
  --plat-tag "$PLAT_TAG" \
  --max-glibc "$MAX_GLIBC" \
  --outdir "$OUT_DIR"
