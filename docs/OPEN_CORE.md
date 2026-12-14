# Open core: what is open and what Atto Cloud adds

Atto follows the model of projects like Firecrawl: **the product is open source and anyone can run it; the hosted service sells what is expensive or impossible to run alone**. Nothing in this repository is a demo or a cut-down edition.

## Everything here is open

| You can run yourself | Where |
|---|---|
| All detectors (hidden text, injection patterns in 10+ languages, lookalike domains, packages, parity, provenance, sponsored content, WebMCP, commerce) | `packages/atto-verify` |
| CLI, MCP server, JS and Python SDKs | `packages/atto-verify`, `packages/atto-py` |
| The Verdict API with decisions and signed answers | `apps/server` |
| The base (targets, observations, domains, relations) and its cache | `apps/server` |
| The crawler, including the real-browser collector | `apps/server` |
| Inject Feed, Docs, Contact, Merchant, Ledger, Index | `apps/server` |
| API keys, plans, quotas: what you need to offer Atto to your own users | `apps/server` |
| The Index methodology and benchmark harness | `docs/METHODOLOGY.md`, `atto bench` |

## Licenses

- **Apache-2.0**: `atto-verify` (engine, CLI, MCP, JS SDK), `atto-py`, the docs and the pattern files. Embed them in any product, open or closed.
- **AGPL-3.0**: `atto-server`. Use it, change it, run it for yourself or inside your company with no obligation. If you offer a modified version to others over a network, you must publish your changes under the same license.

The split keeps adoption friction at zero where it matters (the code that runs inside agents) and keeps improvements to the platform in the open.

## What Atto Cloud adds

Atto Cloud runs this same `atto-server`. You pay for what one instance cannot have by itself, and for not operating it:

| | Self-hosted | Atto Cloud |
|---|---|---|
| Detectors and products | all | all |
| **Base** | what your instance has checked | built from the whole web over time, as agents and as browsers. History is what catches a domain that lapsed and was re-registered, or a page that started hiding instructions last week |
| **Inject Feed** | pages your instance found | the global feed, reviewed by people, with the incremental list for security products |
| **Vantage points** | your server's IP | many networks and regions, identities of the major agents; cloaking that targets data-center IPs or regions shows up |
| **Browser fleet** | one optional Playwright | rendering at scale |
| **Contact** | brands registered on your instance; codes via your webhook | the shared brand registry agents everywhere consult; SMS and email delivery |
| **Ledger receipts** | signed by your key | signed by Atto, an independent party, so auditors and counterparties accept them without trusting you |
| **Operations** | yours | SLA, latency targets, support, false-positive review within published deadlines |

## Contributing back

Signals are how a self-hosted instance and the cloud help each other, and they are opt-in: with `ATTO_SHARE_SIGNALS=1` the MCP server sends a SHA-256 of the URL and the ids of the findings, never the page or the user. Patterns, hiding techniques, brand and package lists improve every deployment and live in this repository: see [CONTRIBUTING.md](../CONTRIBUTING.md).
