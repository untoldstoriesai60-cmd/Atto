# Products

All seven run in `atto-server` ([self-hosting](SELF_HOSTING.md)); endpoints are in [API.md](API.md).

## Atto Verdict

One call before an agent acts. Send what it is about to touch (a URL, a package or the content it received) and what it will do with it (`read`, `cite`, `open`, `install`, `run`, `buy`). The answer is a decision (`allow`, `warn`, `confirm`, `block`), the reasons in plain language, and a signature.

Behind it: the open engine's six checks, then what only a running service knows. A URL in the Inject Feed is malicious even if it looks clean right now. A domain the base saw before its current registration date has lapsed and been bought by someone else (`prov.reregistered`). A package cited in a vendor's docs but published by a stranger is blocked (`docs.cited_not_official`). Stores with fraud reports and pages reported by several agents are flagged. Results are cached (6 h for URLs, 24 h for packages) and identical concurrent checks share one fetch.

## Atto Open

The engine, offline: [`packages/atto-verify`](../packages/atto-verify) (CLI, MCP server, JS SDK) and [`packages/atto-py`](../packages/atto-py). With `ATTO_API_URL` set, the MCP tools ask a server for decisions; without it they work alone.

## Atto Inject Feed

Every verdict and crawl that finds instructions hidden for agents (high or critical) adds the page to the feed with its attack type (hidden text, comment, attribute, invisible Unicode, WebMCP tool description, agent-only content, text hidden by JavaScript), the intent (leak data, run a command, change a recommendation, manipulate a purchase…) and the excerpt. A clean re-check retires it; a reviewer can confirm or retract it.

Consumers look up a URL (any host-suffix/path-prefix expression matches, as in Safe Browsing) or pull the incremental hashed list and check locally without revealing what they look up.

## Atto Docs

For companies whose docs agents read. Register the doc roots (an `llms.txt` is ideal), the official domains, package scopes and maintainers. Atto reads the pages as an agent does, follows links on official domains, and classifies every reference:

| Status | Meaning | Severity |
|---|---|---|
| `unregistered` | the docs tell agents to install a package that does not exist: anyone can publish it (slopsquatting) | critical |
| `third_party` | the package exists but is published by someone else | high |
| `unregistered_domain` | a link points to a domain nobody owns: anyone can buy it | critical |
| `hidden_instruction` | the page carries instructions hidden for agents | high |
| `official` · `unverified` | fine · exists, ownership not configured | — |

New problems are sent to the source's webhook. Every agent that asks Verdict about one of these packages is warned before the vendor fixes the page.

## Atto Contact

Agents increasingly hand users phone numbers and emails found on the web, and fake support lines are a classic scam. A brand registers and proves its channels: domains by a DNS TXT record or a file at `/.well-known/atto-verification.txt`; emails on a verified domain automatically; phones, handles and other URLs by listing them in `/.well-known/atto.json` on the verified domain, or with a one-time code. Lookups answer `official`, `not_official` (with the brand's real channels), `suspected_scam` or `unknown`.

The crawler hunts: a phone number or email that appears next to a registered brand's name on a page the brand does not own is recorded as a sighting; enough sightings on different pages make it `suspected_scam`. Phone numbers match with or without country code.

On a shared instance, brand names are first come, first served and an unverified brand has no effect on lookups (only verified channels count), but an admin should still review registrations so a real brand is not squatted by name.

## Atto Merchant

Before an agent pays. The check combines:

- the store's verdict and fraud reports;
- **offer parity**: the product page fetched as a person and as an agent, prices, shipping, seller and availability compared (stores can show agents worse offers);
- **cart vs request**: unrequested items (warranties, "protection plans"), changed quantities, higher prices than when chosen, instructions inside product data, hidden charges, a total over budget, a changed shipping address;
- **payee**: payment going to a domain that is neither the store nor a known payment processor.

Decision: `proceed`, `confirm` or `stop`.

## Atto Ledger

What did the agent read, and what was it told? Each receipt (by `receipt: true` on a verdict, or posted directly) records the target, action, decision, verdict, reasons, time, the SHA-256 of the content read and the decision's signature. Receipts form a hash chain and every entry hash is signed with the instance key, so history cannot be edited without detection. Anyone verifies offline with `atto receipt verify` and the public key; with the page copy (optional, with a retention period) a receipt also proves which page was read.

## Atto Index

A free public report: how often each search and content provider hands agents malicious, cloaked or manipulated results. Editions are produced with the open harness (`atto bench`, [methodology](METHODOLOGY.md)) and imported into the server, which publishes per-provider scores at `/v1/index`. Anyone can reproduce a number; providers can contest one.
