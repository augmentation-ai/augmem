# Third-party notices

augmem's own code is AGPL-3.0-or-later (see [LICENSING.md](LICENSING.md)). This file records
third-party work that augmem builds on, and the notices those licences ask us to keep.
Model weights are not part of this repository; their licences are in [MODELS.md](MODELS.md) and
`vendor/models-rs/licences/`. Rust crate dependencies are resolved from crates.io (see each
`Cargo.lock`); each crate carries its own licence, all of them permissive (MIT, Apache-2.0, BSD,
Zlib, Unicode, Unlicense and similar) or dual-licensed with a permissive option.

## Rust re-implementations of third-party model architectures

The files below implement, in Rust on the candle framework, the inference path of third-party
models, following the upstream model architecture and reference implementation. They describe
themselves as ports, so we treat them as derivative works and credit the upstream projects here.
The code was translated from Python/PyTorch to Rust; it is not a copy of the upstream source
files, and the changes are the translation itself, the candle tensor code, and engine integration.

Provenance caveat: this repository does not record which upstream commit each port was written
against. The revisions below are the ones whose licence files and file listings were inspected
on 2026-12-05; they are not a claim that these exact commits were translated.

| Port | Upstream code | Inspected upstream revision | Licence | Copyright line in upstream licence file | Upstream NOTICE file |
|---|---|---|---|---|---|
| `vendor/models-rs/src/gliner.rs` (GLiNER small v2.1, gliner 0.2.29) | https://github.com/urchade/GLiNER (Zaratiana et al.); model card `urchade/gliner_small-v2.1` rev `4e091416` | tag `v0.2.29` = `3e1723b4` (default branch head `beb41b38`) | Apache-2.0 | none (LICENSE is the unfilled Apache template) | none in repository root |
| `vendor/models-rs/src/localagent.rs` (localagent-tiny-30m-byte) | https://github.com/sangbumchoi/localagent (linked from the model card; the repository now redirects to OpenLocalAgent), model card `danelcsb/localagent-tiny-30m-byte` rev `d15db7c4` | `21f2d67f79214fc9d90b082805876ffe13f8272c` (head, 2026-09-28) | MIT | `Copyright (c) 2026 OpenLocalAgent contributors` | none |
| `vendor/models-rs/src/jev.rs` (open-jev-deberta-v3-large, `DecisionEncoder` span pooling) | https://github.com/kotoba-lang/typed-decisions (linked from the model card; it now redirects to a renamed repository), model card `com-kotobalabs/open-jev-deberta-v3-large` rev `188ee67a` | `60143eb553f44982bdf0165ed23b7be018d8492b` (head, 2026-11-25) | Apache-2.0 | `Copyright 2026 kotoba-lang contributors` (the upstream LICENSE file is a two-line pointer to the Apache-2.0 text, kept in `vendor/models-rs/licences/open-jev-upstream-LICENSE.txt`) | none |

Changes made: all three are translations from Python/PyTorch to Rust/candle for inference only
(GLiNER: batch of 1), integrated into the augmem engine.

### Apache License 2.0 (GLiNER, open-jev)

Copyright 2026 kotoba-lang contributors (open-jev, as stated in its upstream licence file). GLiNER's upstream licence file carries no
copyright line; the work is by its authors (Zaratiana et al.).

These works are licensed under the Apache License, Version 2.0; you may not use them except in
compliance with it. The full text is at `vendor/models-rs/licences/Apache-2.0.txt` and at
http://www.apache.org/licenses/LICENSE-2.0. They are distributed on an "AS IS" basis, without
warranties or conditions of any kind.

### MIT License (localagent)

    MIT License

    Copyright (c) 2026 OpenLocalAgent contributors

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

(Copied from the upstream LICENSE file at the revision above; also at
`vendor/models-rs/licences/localagent-upstream-MIT-LICENSE.txt`.)

## Benchmark code

`bench/longmemeval_retrieval.py` reads the LongMemEval dataset format
([xiaowu0162/LongMemEval](https://github.com/xiaowu0162/LongMemEval), MIT). The dataset itself
is not included.
