# Contributing

Thanks for helping. This project is released under the
[Code of Conduct](CODE_OF_CONDUCT.md). A few rules keep it healthy:

1. **Check, build, and test before a PR.** `scripts/check.sh && scripts/build.sh && scripts/test.sh`.
   `scripts/check.sh` runs `cargo fmt --check` on every crate and
   `cargo clippy -- -D warnings` on the engine (feature `v3-monolith`). CI runs
   the same checks, plus a secret scan and a `Signed-off-by` check.
2. **Never commit data.** No real memories, chat logs, user stores, eval
   answer files or model weights. Tests use small synthetic fixtures.
3. **Never commit secrets.** CI runs `gitleaks`; a finding fails the build.
4. **Benchmark claims need receipts.** If a PR changes retrieval quality,
   include the exact command, dataset split, judge model and the per-category
   numbers. No unreproducible numbers in docs.
5. **Keep dependencies lean.** New crates need a one-line reason in
   `Cargo.toml`, and must be compatible with AGPL-3.0 (MIT, Apache-2.0, and BSD are fine).

## Sign-off (Developer Certificate of Origin)

Every commit in a pull request must carry a `Signed-off-by` line, added with
`git commit -s`:

```
Signed-off-by: Your Name <you@example.com>
```

By signing off you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/):

> (a) The contribution was created in whole or in part by me and I have the
> right to submit it under the open source license indicated in the file; or
>
> (b) The contribution is based upon previous work that, to the best of my
> knowledge, is covered under an appropriate open source license and I have the
> right under that license to submit that work with modifications, whether
> created in whole or in part by me, under the same open source license (unless
> I am permitted to submit under a different license), as indicated in the file;
> or
>
> (c) The contribution was provided directly to me by some other person who
> certified (a), (b) or (c) and I have not modified it.
>
> (d) I understand and agree that this project and the contribution are public
> and that a record of the contribution (including all personal information I
> submit with it, including my sign-off) is maintained indefinitely and may be
> redistributed consistent with this project or the open source license(s)
> involved.

Contributions are accepted under the project licence, AGPL-3.0-or-later (see
`LICENSE`). If your employer or another party owns rights in the contribution,
make sure it has authorized you to submit it. There is no separate contributor
licence agreement.
