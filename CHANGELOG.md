# Changelog

## 0.1.0 — 2026-12-14

First open-source release.

* Verdict schema v1 with six checks: safety, parity, hidden_instructions, provenance, packages, sponsored.
* Detectors: lookalike/homoglyph domains and URL tricks; dangerous commands; hidden text (14 CSS/markup techniques, comments, attributes, Unicode tag smuggling, variation selectors, bidi); instruction patterns in 13 languages; agent-vs-browser parity with noise estimation; RDAP provenance and subdomain-takeover fingerprints; npm/PyPI typosquats, hallucinated names, install scripts and OSV advisories; hidden and agent-only promotion.
* Interfaces: CLI (`atto`), library, local HTTP API (`atto serve`), MCP server (`atto mcp` / `atto-mcp`), HTTP client.
* Safe Browsing-style hashed local lists.
* Public index harness (`atto bench`) and methodology draft.
