#!/usr/bin/env bash
# Download third-party model weights from their official Hugging Face repos into ./models
# and verify SHA-256. Weights are NOT part of this repository; each keeps its own licence
# (see MODELS.md). Pass --with-reranker to also fetch the optional KaLM reranker.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${AUGMEM_MODELS:-$ROOT/models}"
HF="${AUGMEM_HF_BASE:-https://huggingface.co}"
HF="${HF%/}"

usage() {
  echo "usage: scripts/fetch-models.sh [--with-reranker]" >&2
}

validate_hf_base() {
  local base="$1"
  if [[ ! "$base" =~ ^https://[^[:space:]]+$ ]]; then
    echo "Error: AUGMEM_HF_BASE must be an https:// URL without whitespace: $base" >&2
    return 2
  fi
  return 0
}

sha256_verify() { # expected_sha256 file_path
  local expected="$1" file="$2" actual="" exp_lc="" act_lc=""
  if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    return 1
  fi
  if [ -L "$file" ] || [ ! -f "$file" ]; then
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum -- "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 -- "$file" | awk '{print $1}')"
  elif command -v python3 >/dev/null 2>&1; then
    actual="$(python3 -B - "$file" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
        h.update(chunk)
print(h.hexdigest())
PY
)"
  else
    echo "Error: need sha256sum, shasum, or python3 to verify SHA-256 checksums" >&2
    return 1
  fi
  exp_lc="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
  act_lc="$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')"
  [ -n "$act_lc" ] && [ "$act_lc" = "$exp_lc" ]
}

# One budget covers the whole invocation, including all retries and files.
fetch_started=$SECONDS
model_dir() {
  local path="$1" parent
  if [[ -L "$path" || ( -e "$path" && ! -d "$path" ) ]]; then
    echo "Error: model path component is not a real directory: $path" >&2
    return 1
  fi
  parent=$(dirname -- "$path")
  if [[ "$parent" != "$path" ]]; then model_dir "$parent" || return 1; fi
  if [[ ! -d "$path" ]]; then mkdir -- "$path" || [[ -d "$path" && ! -L "$path" ]] || return 1; fi
}

fetch() ( # repo revision file dest sha256
  local repo="$1" rev="$2" file="$3" out="$4" sha="$5"
  local dir leaf tmp budget remaining attempt downloaded=0
  budget=${AUGMEM_FETCH_TIMEOUT:-900}
  [[ "$budget" =~ ^[1-9][0-9]{0,8}$ ]] || { echo "Invalid AUGMEM_FETCH_TIMEOUT (seconds)" >&2; return 2; }
  validate_hf_base "$HF" || return
  [[ "$out" == /* ]] || out="$PWD/$out"
  dir=$(dirname -- "$out")
  leaf="./$(basename -- "$out")"
  model_dir "$dir" || return 1
  cd -P -- "$dir" || return 1
  if [[ -L "$leaf" || ( -e "$leaf" && ! -f "$leaf" ) ]]; then
    echo "Error: model target must be a regular file: $out" >&2; return 1
  fi
  if sha256_verify "$sha" "$leaf"; then echo "ok   $out"; return 0; fi
  tmp=$(mktemp ./.fetch.XXXXXXXX) || return 1
  trap 'rm -f -- "$tmp"' EXIT
  echo "get  $repo/$file@$rev"
  for ((attempt=1; attempt<=4; attempt++)); do
    remaining=$((budget - SECONDS + fetch_started))
    (( remaining > 0 )) || { echo "Model download timed out" >&2; return 1; }
    if curl -fL --proto =https --proto-redir =https --max-redirs 10 --connect-timeout 30 \
        --max-time "$remaining" -o "$tmp" "$HF/$repo/resolve/$rev/$file"; then
      downloaded=1
      break
    fi
  done
  if (( downloaded != 1 )) || ! sha256_verify "$sha" "$tmp"; then
    echo "Model transfer or digest failed: $file" >&2
    return 1
  fi
  chmod 0644 "$tmp" || return 1
  [[ ! -L "$leaf" && ( ! -e "$leaf" || -f "$leaf" ) ]] || return 1
  # GNU mv -T refuses a directory target. On BSD use rename(2) via Python
  # so a directory can never receive the temporary file as a child.
  if mv --version >/dev/null 2>&1; then
    mv -fT -- "$tmp" "$leaf" || return 1
  else
    python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$tmp" "$leaf" || return 1
  fi
  if ! model_dir "$dir" || [[ ! "$dir" -ef . ]] || ! sha256_verify "$sha" "$out"; then
    echo "Published model failed verification" >&2
    return 1
  fi
)

if [ "${AUGMEM_FETCH_MODELS_LIB_ONLY:-0}" != "1" ]; then
  with_reranker=0
  if [ "$#" -gt 1 ]; then
    usage
    exit 2
  fi
  if [ "$#" -eq 1 ]; then
    case "$1" in
      --with-reranker) with_reranker=1 ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "Error: unknown argument: $1" >&2
        usage
        exit 2
        ;;
    esac
  fi

  validate_hf_base "$HF"

  # nomic-embed-text-v1.5 (Apache-2.0) - required dense encoder
  N=nomic-ai/nomic-embed-text-v1.5
  NR=e9b6763023c676ca8431644204f50c2b100d9aab
  fetch "$N" "$NR" model.safetensors "$DEST/nomic-embed-text-v1.5/model.safetensors" 9e7d262b1fe5ea350782829496efa831901b77486bbde1cea54a4c822d010d5c
  fetch "$N" "$NR" tokenizer.json "$DEST/nomic-embed-text-v1.5/tokenizer.json" d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66

  if [ "$with_reranker" -eq 1 ]; then
    # KaLM-Reranker-V1-Nano: card says Apache-2.0, but it is fine-tuned from google/t5gemma-2-270m-270m,
    # which is under the Gemma Terms of Use. Read MODELS.md before using it commercially.
    K=KaLM-Embedding/KaLM-Reranker-V1-Nano
    KR=69f2cafc1675b076f9c9e478317b3dff02569565
    fetch "$K" "$KR" model.safetensors "$DEST/kalm-reranker-v1-nano/model.safetensors" 98078ef7b21ec1ee82afa1b5cbdb3923d9548d5f3bed78d290b605c65cc3f49d
    fetch "$K" "$KR" tokenizer.json "$DEST/kalm-reranker-v1-nano/tokenizer.json" f5b325224482ec441ec5fbe2a5ac08c3758e0f9605f6e54368e31f736fcfb01d
    fetch "$K" "$KR" config.json "$DEST/kalm-reranker-v1-nano/config.json" 75926d34f90b64a3119e62535211bcd2305e8ea0ae4339773cb20dc84c8991d4
    fetch "$K" "$KR" tokenizer_config.json "$DEST/kalm-reranker-v1-nano/tokenizer_config.json" 91605e4321058aa54733deaab787f60ea6a71a64906bd871fe6973216e6001f3
  fi
  echo "models in $DEST"
fi
