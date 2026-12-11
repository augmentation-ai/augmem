# augmem 0.3.2

A security and Linux fix release. Upgrade if you run `augmem start` or use the Python client's local server, or if you use Debian 12 or Ubuntu 22.04.

## Security

- The local HTTP server refuses requests a web page could have made. It answers only `Host` values for its own loopback address, refuses any `Origin` that is not its own, requires `Content-Type: application/json` on writes, refuses duplicate or folded headers and whitespace before a header colon, and sends no `Access-Control-*` headers. Before this, a web page open in your browser could write a note with a plain `text/plain` POST to `/save`, and a DNS-rebinding name could read nodes and context. If you run a reverse proxy in front of a loopback server, it must pass the original `Host`.
- `augmem init` writes hooks that always exit 0, print nothing and quote the binary path. The 0.3.1 hooks called commands that do not exist and exited with status 2, which Claude Code treats as a blocking error. Running `augmem init` again removes the 0.3.1 hook entries and keeps your own hooks.

The server still has no token by default; use `--auth-token-file` if other programs on your machine should not reach it (see `SECURITY.md`).

## Linux

- The Linux x86_64 binary is built on Ubuntu 22.04 and tested on Debian 12 on every release, so it no longer prints `weak version GLIBC_2.39 not found` there.

## Installer

- `install.sh` stops with a clear message, and installs nothing, when a release has no native engine for your platform (Linux ARM64 has no archive in this release).
- Upgrades are built and checked in a private folder and swapped in atomically (two renames where the filesystem has no exchange); a failed swap is undone and the previous install is kept.
- The Python files are unpacked and checked without `pip`.

Verify downloads with `SHA256SUMS` from the release page.
