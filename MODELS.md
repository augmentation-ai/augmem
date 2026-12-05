# Third-party models and data

Project-authored augmem code is AGPL-3.0-or-later, with a separate commercial agreement available for the portions 2821478 ALBERTA INC. is authorized to license (see [LICENSING.md](LICENSING.md)). **No model weights are included in this repository.**
`scripts/fetch-models.sh` downloads them from the official upstream repos at a
pinned revision and checks SHA-256. Each model stays under its own licence.

| Model | Role | Upstream | Licence | Status for augmem |
|---|---|---|---|---|
| nomic-embed-text-v1.5 | dense encoder (required) | [nomic-ai/nomic-embed-text-v1.5](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5) @ `e9b67630` | Apache-2.0 | OK to use commercially; downloaded, not bundled |
| KaLM-Reranker-V1-Nano | cross-encoder reranker (optional, `--with-reranker`) | [KaLM-Embedding/KaLM-Reranker-V1-Nano](https://huggingface.co/KaLM-Embedding/KaLM-Reranker-V1-Nano) @ `69f2cafc` | Card says Apache-2.0, **but it is fine-tuned from `google/t5gemma-2-270m-270m`, which is under the Gemma Terms of Use** | Downloaded, not bundled. Get your own legal read before commercial use; the Gemma terms may flow down to derivatives |
| optional encoder adapter (`NOMIC_ADAPTER`) | optional small adapter applied on top of nomic when `NOMIC_ADAPTER` points to one | not published | proprietary to Augmentation AI | **Not released.** augmem runs without it (`NOMIC_ADAPTER` unset, the default) |

The engine's own default encoder selection (when `SUBSTRATE_ENCODER` is unset) is
`granite-embedding-97m-multilingual-r2`. Its model card (checked 2026-12-05, revision d0638e6c) declares
Apache-2.0 and a 180K-token tokenizer derived from the GPT-OSS tokenizer (Apache-2.0). The larger 311M model in
the same family uses a 262K-token tokenizer derived from Gemma 3, which is under the Gemma Terms of Use, so
check the card of the exact checkpoint you load. Granite is not downloaded by `scripts/fetch-models.sh`, and
the Python client selects `nomic` instead.

Other model "seats" in `vendor/models-rs` (GLiNER, Qwen, MiniCPM, mxbai,
DeBERTa, ...) are optional code paths that the default engine does not use.
Their upstream licences are listed in `vendor/models-rs/licences/`. None of
their weights are included.

## Benchmark data

The LongMemEval code ([xiaowu0162/LongMemEval](https://github.com/xiaowu0162/LongMemEval))
is MIT-licensed; the separately downloaded dataset is under its upstream data terms. This repository does not include the dataset or any
generated answers, retrieval dumps or judge outputs. Download it from upstream.
