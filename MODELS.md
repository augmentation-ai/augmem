# Third-party models and data

Project-authored augmem code is AGPL-3.0-or-later, with a separate commercial agreement available for the portions 2821478 ALBERTA INC. is authorized to license (see [LICENSING.md](LICENSING.md)). **No model weights are included in this repository.**
`scripts/fetch-models.sh` (Linux/macOS, portable `sha256sum`/`shasum`/`python3` verification) and `scripts/fetch-models.ps1` (Windows PowerShell, `Get-FileHash -Algorithm SHA256`) download them from the official upstream repos at a pinned revision and verify SHA-256. Each model stays under its own licence.

| Model | Role | Upstream | Licence | Status for augmem |
|---|---|---|---|---|
| nomic-embed-text-v1.5 | dense encoder (required) | [nomic-ai/nomic-embed-text-v1.5](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5) @ `e9b67630` | Apache-2.0 | OK to use commercially; downloaded, not bundled |
| KaLM-Reranker-V1-Nano | cross-encoder reranker (optional, `--with-reranker` / `-WithReranker`) | [KaLM-Embedding/KaLM-Reranker-V1-Nano](https://huggingface.co/KaLM-Embedding/KaLM-Reranker-V1-Nano) @ `69f2cafc` | Card says Apache-2.0, **but it is fine-tuned from `google/t5gemma-2-270m-270m`, which is under the Gemma Terms of Use** | Downloaded, not bundled. Get your own legal read before commercial use; the Gemma terms may flow down to derivatives |
| optional encoder adapter (`AUGMEM_NOMIC_ADAPTER`) | optional small adapter applied on top of nomic when `AUGMEM_NOMIC_ADAPTER` points to one | not published | proprietary to Augmentation AI | **Not released.** augmem runs without it (`AUGMEM_NOMIC_ADAPTER` unset, the default) |

## Zero-Config Model Discovery & Environment Variables

When `AUGMEM_ENCODER` is unset and `nomic-embed-text-v1.5` (`model.safetensors` + `tokenizer.json`) is present in any of:

1. `$AUGMEM_MODELS/nomic-embed-text-v1.5`
2. `<augmem-binary-dir>/models/nomic-embed-text-v1.5`
3. `./models/nomic-embed-text-v1.5`
4. `~/.augmem/models/nomic-embed-text-v1.5`

`augmem` automatically enables the in-process `nomic-embed-text-v1.5` dense encoder with hybrid BM25+dense search — zero environment variables required. Optional overrides use clean `AUGMEM_*` names (`AUGMEM_MODELS`, `AUGMEM_ENCODER`, `AUGMEM_MODEL_PATH`, `AUGMEM_TOKENIZER_PATH`, `AUGMEM_DIM`, `AUGMEM_TEXT_RECIPE`, `AUGMEM_NOMIC_TRANSPORT`).

If no local `nomic-embed-text-v1.5` weights are present and `AUGMEM_ENCODER` is explicitly set to `granite`, the engine targets `granite-embedding-97m-multilingual-r2` (model card checked 2026-12-05, revision `d0638e6c`, Apache-2.0, 180K-token tokenizer derived from GPT-OSS, Apache-2.0; note that the larger 311M model uses a Gemma 3 tokenizer under the Gemma Terms of Use). Granite is not downloaded by `scripts/fetch-models.sh`.

Other model "seats" in `vendor/models-rs` (GLiNER, Qwen, MiniCPM, mxbai, DeBERTa, ...) are optional code paths that the default engine does not use. Their upstream licences are listed in `vendor/models-rs/licences/`. None of their weights are included.

## Benchmark data

The LongMemEval code ([xiaowu0162/LongMemEval](https://github.com/xiaowu0162/LongMemEval)) is MIT-licensed; the separately downloaded dataset is under its upstream data terms. This repository does not include the dataset or any generated answers, retrieval dumps or judge outputs. Download it from upstream.
