# Third-party models and data

Project-authored augmem code is AGPL-3.0-or-later, with a separate commercial agreement available for the portions 2821478 ALBERTA INC. is authorized to license (see [LICENSING.md](LICENSING.md)). **Base embedding and reranker weights are downloaded separately; our custom rank-16 Nomic LoRA adapter (`adapters/augmem-t11-adapter.safetensors`, 2.3 MiB, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) is bundled directly in this repository starting in v0.5.0.**
`scripts/fetch-models.sh` (Linux/macOS, portable `sha256sum`/`shasum`/`python3` verification) and `scripts/fetch-models.ps1` (Windows PowerShell, `Get-FileHash -Algorithm SHA256`) download the base models from the official upstream repos at a pinned revision and verify SHA-256. Each upstream model stays under its own licence.

| Model | Role | Upstream | Licence | Status for augmem |
|---|---|---|---|---|
| nomic-embed-text-v1.5 | dense encoder (required) | [nomic-ai/nomic-embed-text-v1.5](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5) @ `e9b67630` | Apache-2.0 | OK to use commercially; downloaded, not bundled |
| KaLM-Reranker-V1-Nano | cross-encoder reranker (optional, `--with-reranker` / `-WithReranker`) | [KaLM-Embedding/KaLM-Reranker-V1-Nano](https://huggingface.co/KaLM-Embedding/KaLM-Reranker-V1-Nano) @ `69f2cafc` | Card says Apache-2.0, **but it is fine-tuned from `google/t5gemma-2-270m-270m`, which is under the Gemma Terms of Use** | Downloaded, not bundled. Get your own legal read before commercial use; the Gemma terms may flow down to derivatives |
| `adapters/augmem-t11-adapter.safetensors` (`AUGMEM_NOMIC_ADAPTER`) | bundled rank-16 Nomic LoRA retrieval adapter (`2.3 MiB`, 24 `F32` tensors, zero embedded metadata/text strings, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) | Augmentation AI (bundled in-repo & release archive) | AGPL-3.0-or-later (commercial license available) | **Bundled and auto-discovered in v0.5.0.** Exact production LoRA weights used in our hosted deployment; the original training corpus is not published in this repository and no independent benchmark-exclusion audit is claimed for the adapter weights. Disable anytime with `AUGMEM_NO_ADAPTER=1` to run base `nomic-embed-text-v1.5` alone, or override with `AUGMEM_NOMIC_ADAPTER=/path/to/adapter.safetensors` |

## Zero-Config Model & Adapter Discovery & Environment Variables

When `AUGMEM_ENCODER` is unset and `nomic-embed-text-v1.5` (`model.safetensors` + `tokenizer.json`) is present in any of:

1. `$AUGMEM_MODELS/nomic-embed-text-v1.5`
2. `<augmem-binary-dir>/models/nomic-embed-text-v1.5`
3. `./models/nomic-embed-text-v1.5`
4. `~/.augmem/models/nomic-embed-text-v1.5`

`augmem` automatically enables the in-process `nomic-embed-text-v1.5` dense encoder with hybrid BM25+dense search — zero environment variables required. When `adapters/augmem-t11-adapter.safetensors` is present beside the binary, in `./adapters/`, in `$AUGMEM_MODELS/adapters/`, or in `~/.augmem/adapters/`, `augmem` loads it automatically (unless `AUGMEM_NO_ADAPTER=1` is set). Pass `--profile production` (or `AUGMEM_PROFILE=production`) to activate the full production multi-lane retrieval defaults (`BM25 k1=0.8/b=0.5`, temporal lanes, S2 guard, window filter, V3 evidence gate & receipts, and KaLM rerank when reranker weights are installed). Optional overrides use clean `AUGMEM_*` names (`AUGMEM_MODELS`, `AUGMEM_ENCODER`, `AUGMEM_MODEL_PATH`, `AUGMEM_TOKENIZER_PATH`, `AUGMEM_NOMIC_ADAPTER`, `AUGMEM_NO_ADAPTER`, `AUGMEM_PROFILE`, `AUGMEM_DIM`, `AUGMEM_TEXT_RECIPE`, `AUGMEM_NOMIC_TRANSPORT`).

**Upgrading an existing `v0.4.x` store:** Because `v0.5.0` auto-discovers the bundled LoRA adapter, it mints a distinct encoder era from a `v0.4.x` store encoded without the adapter. Existing stores either run `augmem encode --store ~/.augmem/memory.store --force` once to re-encode into the new adapter era, or set `AUGMEM_NO_ADAPTER=1` to keep the previous `v0.4.x` era without re-encoding. MCP `memory_save` checks existing vector eras before stamping vectors and refuses mixed-era writes (keeping the save lexical-only with an actionable upgrade notice) so an upgrade never silently corrupts a store.

If no local `nomic-embed-text-v1.5` weights are present and `AUGMEM_ENCODER` is explicitly set to `granite`, the engine targets `granite-embedding-97m-multilingual-r2` (model card checked 2026-12-05, revision `d0638e6c`, Apache-2.0, 180K-token tokenizer derived from GPT-OSS, Apache-2.0; note that the larger 311M model uses a Gemma 3 tokenizer under the Gemma Terms of Use). Granite is not downloaded by `scripts/fetch-models.sh`.

Other model "seats" in `vendor/models-rs` (GLiNER, Qwen, MiniCPM, mxbai, DeBERTa, ...) are optional code paths that the default engine does not use. Their upstream licences are listed in `vendor/models-rs/licences/`. None of their weights are included.

## Benchmark data

The LongMemEval code ([xiaowu0162/LongMemEval](https://github.com/xiaowu0162/LongMemEval)) is MIT-licensed; the separately downloaded dataset is under its upstream data terms. This repository does not include the dataset or any generated answers, retrieval dumps or judge outputs. Download it from upstream.
