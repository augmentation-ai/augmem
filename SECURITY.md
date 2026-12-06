# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them only
through this project's public channels: GitHub's "Report a vulnerability"
(private security advisory) on this repository, or hello@augmentationai.com.
Do not contact individual maintainers.
We aim to acknowledge reports within 3 business days.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Design notes relevant to security

- The engine binds **127.0.0.1 only**. It has no remote listener, no
  telemetry, no update check and makes no outbound network connections
  during normal operation (the `mods` developer subcommand connects to the
  `http://` URL you give it and does not restrict that URL to loopback).
  Model weights are fetched only by `scripts/fetch-models.sh`, which you run
  yourself, from the official Hugging Face repositories, with SHA-256 checks.
- The Python client refuses to connect to a non-loopback engine, does not follow HTTP redirects, and ignores
  proxy environment variables.
- Stores are plain local files. Protect them like any other database that
  holds personal data; augmem does not encrypt them at rest.
- The `vault-export` path redacts common credential shapes (cloud keys,
  tokens, private-key blocks). Test fixtures for that redactor are synthetic
  strings, not real credentials.
- The loopback HTTP interface has **no authentication**, and does not validate
  the `Host` or `Origin` headers. Any process running as any local user, and
  in principle a web page in a browser on the same machine (DNS rebinding),
  can reach it. Do not run it on a shared or multi-user host, and do not
  expose the port through a proxy or tunnel without adding authentication in
  front of it.
