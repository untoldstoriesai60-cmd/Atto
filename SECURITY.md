# Security policy

Atto is security tooling, so bugs in it can matter twice: a bypass lets an attack through to an agent, and a flaw in the server or fetcher can expose the machine running it.

## Reporting

Please report vulnerabilities privately through GitHub's **Report a vulnerability** button (Security → Advisories) on this repository. Do not open public issues for:

* bypasses of the server's private-address (SSRF) protection, or ways to make `atto serve` / `atto mcp` read local files or internal services;
* crashes or hangs triggered by crafted pages (ReDoS, memory exhaustion);
* ways to make a malicious page produce a `clean` verdict *with high confidence* by exploiting a bug rather than a known limit.

Detection gaps already listed under "Limits" in `docs/DETECTORS.md`, and new evasion phrasings, are welcome as regular issues or pull requests.

## Supported versions

The latest released minor version receives fixes.

## Hardening notes for operators

* `atto serve` binds to `127.0.0.1` by default. If you expose it, set `--api-key` and put it behind TLS.
* The fetcher refuses private, loopback, link-local and CGNAT addresses unless `--allow-private` is set. DNS is resolved before each hop, including redirects; a DNS-rebinding race remains possible, so run exposed instances in a network without access to sensitive internal services.
* Responses are capped at 5 MB and 15 s per fetch by default.
