# Contributing

Thanks for helping. A few rules keep the project healthy:

1. **Build and test before a PR.** `scripts/build.sh && scripts/test.sh`.
2. **Never commit data.** No real memories, chat logs, user stores, eval
   answer files or model weights. Tests use small synthetic fixtures.
3. **Never commit secrets.** CI runs `gitleaks`; a finding fails the build.
4. **Benchmark claims need receipts.** If a PR changes retrieval quality,
   include the exact command, dataset split, judge model and the per-category
   numbers. No unreproducible numbers in docs.
5. **Keep dependencies lean.** New crates need a one-line reason in
   `Cargo.toml`, and must be compatible with AGPL-3.0 (MIT, Apache-2.0, and BSD are fine).

## Contributor Licence Agreement (CLA), version 1.0 (2026-12-05)

Before we merge a contribution, you or its copyright owner must accept our Contributor Licence Agreement through the contribution workflow (the CLA checkbox in the pull request template, recorded against your GitHub account, the CLA version and the commits in the pull request). You retain copyright in your contribution. By accepting the agreement, you grant 2821478 ALBERTA INC., operating as Augmentation AI, a perpetual, worldwide, non-exclusive, irrevocable, royalty-free licence to reproduce, modify, prepare derivative works of, publicly display and perform, distribute, sublicense and otherwise make your contribution available, in source or object form, as part of augmem or a derivative of augmem, under AGPL-3.0-or-later and under separate commercial licence terms, including proprietary terms. This grant covers only rights you own or are authorized to grant. You confirm that you have authority to grant these rights and will identify any third-party material and its applicable terms. If an employer or another party owns relevant rights, obtain its written authorization or have it sign the agreement before submission. The agreement does not change third-party licence terms or revoke rights already granted under the AGPL.

A Developer Certificate of Origin sign-off (`git commit -s`) is welcome as a record of where a contribution came from, but it does not replace the CLA.
