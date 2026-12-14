# Changelog

## Unreleased

Open-core platform.

* Monorepo: `packages/atto-verify` (Apache-2.0), `packages/atto-py` (Apache-2.0), `apps/server` (AGPL-3.0).
* `atto-server`: Verdict API with action-aware decisions (allow / warn / confirm / block) signed with an Ed25519 instance key; verdict cache and graph on SQLite; API keys, plans, quotas and rate limits; background crawler with robots.txt, per-host delay, re-checks and discovery; optional Playwright collector for text hidden by JavaScript.
* Products: Inject Feed (lookup + incremental hashed list), Docs (unregistered and third-party packages, unregistered domains, planted instructions in vendor docs), Contact (brand channel verification, scam-line sightings), Merchant (offer parity, cart vs request, payee, fraud reports), Ledger (hash-chained signed receipts, reports, retention), Index (benchmark editions, public scores).
* Engine: shared JSON pattern file with a `commerce` category, WebMCP tool-description scanning, offer and cart checks, `wrapUntrusted`, receipt signing and verification (`atto receipt verify`), MCP tools `atto_check_contact` and `atto_check_merchant`, remote decisions and opt-in anonymous signals in the MCP server.
* Python SDK: client for every endpoint and offline text checks with the same patterns.
* Docker image and compose file.

## 0.1.0 — 2026-12-14

First open-source release.

* Verdict schema v1 with six checks: safety, parity, hidden_instructions, provenance, packages, sponsored.
* Detectors: lookalike/homoglyph domains and URL tricks; dangerous commands; hidden text (14 CSS/markup techniques, comments, attributes, Unicode tag smuggling, variation selectors, bidi); instruction patterns in 13 languages; agent-vs-browser parity with noise estimation; RDAP provenance and subdomain-takeover fingerprints; npm/PyPI typosquats, hallucinated names, install scripts and OSV advisories; hidden and agent-only promotion.
* Interfaces: CLI (`atto`), library, local HTTP API (`atto serve`), MCP server (`atto mcp` / `atto-mcp`), HTTP client.
* Safe Browsing-style hashed local lists.
* Public index harness (`atto bench`) and methodology draft.
