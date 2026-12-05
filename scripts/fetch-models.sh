#!/usr/bin/env bash
# Download third-party model weights from their official Hugging Face repos into ./models
# and verify SHA-256. Weights are NOT part of this repository; each keeps its own licence
# (see MODELS.md). Pass --with-reranker to also fetch the optional KaLM reranker.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${AUGMEM_MODELS:-$ROOT/models}"
HF="https://huggingface.co"

fetch() { # repo revision file dest sha256
  local repo=$1 rev=$2 file=$3 out=$4 sha=$5
  mkdir -p "$(dirname "$out")"
  if [ -f "$out" ] && echo "$sha  $out" | sha256sum -c --quiet - 2>/dev/null; then echo "ok   $out"; return; fi
  echo "get  $repo/$file@$rev"
  curl -fL --retry 3 -o "$out.part" "$HF/$repo/resolve/$rev/$file"
  echo "$sha  $out.part" | sha256sum -c --quiet - || { echo "SHA-256 mismatch for $file" >&2; rm -f "$out.part"; exit 1; }
  mv "$out.part" "$out"
}

# nomic-embed-text-v1.5 (Apache-2.0) - required dense encoder
N=nomic-ai/nomic-embed-text-v1.5; NR=e9b6763023c676ca8431644204f50c2b100d9aab
fetch $N $NR model.safetensors "$DEST/nomic-embed-text-v1.5/model.safetensors" 9e7d262b1fe5ea350782829496efa831901b77486bbde1cea54a4c822d010d5c
fetch $N $NR tokenizer.json   "$DEST/nomic-embed-text-v1.5/tokenizer.json"   d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66

if [ "${1:-}" = "--with-reranker" ]; then
  # KaLM-Reranker-V1-Nano: card says Apache-2.0, but it is fine-tuned from google/t5gemma-2-270m-270m,
  # which is under the Gemma Terms of Use. Read MODELS.md before using it commercially.
  K=KaLM-Embedding/KaLM-Reranker-V1-Nano; KR=69f2cafc1675b076f9c9e478317b3dff02569565
  fetch $K $KR model.safetensors "$DEST/kalm-reranker-v1-nano/model.safetensors" 98078ef7b21ec1ee82afa1b5cbdb3923d9548d5f3bed78d290b605c65cc3f49d
  fetch $K $KR tokenizer.json   "$DEST/kalm-reranker-v1-nano/tokenizer.json"   f5b325224482ec441ec5fbe2a5ac08c3758e0f9605f6e54368e31f736fcfb01d
  fetch $K $KR config.json           "$DEST/kalm-reranker-v1-nano/config.json"           75926d34f90b64a3119e62535211bcd2305e8ea0ae4339773cb20dc84c8991d4
  fetch $K $KR tokenizer_config.json "$DEST/kalm-reranker-v1-nano/tokenizer_config.json" 91605e4321058aa54733deaab787f60ea6a71a64906bd871fe6973216e6001f3
fi
echo "models in $DEST"
