# Atto

**Verify what AI agents read.** Before an agent reads a page, cites it, opens a link, installs a package, runs a command or buys something, Atto answers one question: can it trust what it received? Is it safe, is it the same page a person sees, does it hide instructions, who is behind it, is the package real, is it paid content without a label.

> *Atto* is the metric prefix for 10⁻¹⁸: it finds the tiny detail nobody sees, like the instruction hidden in a page.

[Português](README.pt-BR.md) · [Products](docs/PRODUCTS.md) · [API](docs/API.md) · [Self-hosting](docs/SELF_HOSTING.md) · [Open core](docs/OPEN_CORE.md) · [Verdict schema](docs/VERDICT.md) · [Detectors](docs/DETECTORS.md) · [Index methodology](docs/METHODOLOGY.md)

```
$ curl -s localhost:8787/v1/verdict -d '{"package":"npm:lodahs","action":"install"}'
{ "decision": "block", "verdict": "malicious",
  "reasons": ["Reported as malicious (MAL-2025-25502)", "\"lodahs\" is one typo away from the popular \"lodash\""],
  "signature": "…", "kid": "atto-…" }
```

## Open source, all of it

Everything that makes Atto work is in this repository and runs on your machine: the detectors, the verdict engine, the crawler, the base it builds, and all seven products. Atto Cloud is this same code run by us, with what a single instance cannot have on its own (a base built from the whole web over time, many vantage points, human review, SLA). See [docs/OPEN_CORE.md](docs/OPEN_CORE.md).

| Part | Where | License |
|---|---|---|
| **Engine, CLI, MCP server, JS SDK** (`atto-verify`) | [`packages/atto-verify`](packages/atto-verify) | Apache-2.0 |
| **Python SDK** (`atto-verify` on PyPI) | [`packages/atto-py`](packages/atto-py) | Apache-2.0 |
| **Platform** (`atto-server`: API, crawler, base, products) | [`apps/server`](apps/server) | AGPL-3.0 |
| Docs, methodology, pattern lists | [`docs`](docs), [`injection-patterns.json`](packages/atto-verify/src/data/injection-patterns.json) | Apache-2.0 |

The libraries you embed in an agent are Apache-2.0, so any product can use them. The server is AGPL-3.0: run it, change it, host it for yourself or your company; if you offer a modified version as a service to others, publish your changes.

## Products

| Product | What it does | Endpoint |
|---|---|---|
| **Atto Verdict** | One call before an agent acts: `allow`, `warn`, `confirm` or `block`, with reasons, signed | `POST /v1/verdict` |
| **Atto Open** | The engine, CLI, MCP server and SDKs, offline and free | [`packages/atto-verify`](packages/atto-verify) |
| **Atto Inject Feed** | Live list of pages that hide instructions for agents, by URL or as a hashed list | `GET /v1/feed/lookup`, `/v1/feed/list` |
| **Atto Docs** | Watches your documentation the way agents read it: packages anyone could register, third-party packages, dead domains, planted instructions | `/v1/docs/sources` |
| **Atto Contact** | Is this phone, email or site really the brand's? Brands prove their channels; fake support lines are found | `/v1/contact/*` |
| **Atto Merchant** | Before an agent buys: store reputation, different offers for agents, cart vs request, payee | `POST /v1/merchant/check` |
| **Atto Ledger** | Signed, hash-chained receipts of what each agent read and the decision it got; verifiable offline | `/v1/ledger/*` |
| **Atto Index** | Free public report on how often each search provider hands agents malicious results | `GET /v1/index` |

Details: [docs/PRODUCTS.md](docs/PRODUCTS.md).

## Start

### 1. Self-host the platform (everything)

```bash
git clone https://github.com/untoldstoriesai60-cmd/Atto && cd Atto
docker compose up -d                       # or: npm install && npm start   (Node ≥ 22.13)
curl localhost:8787/health
```

The server keeps its base in one SQLite file and generates its signing key on first start; its public key is at `/.well-known/atto-keys.json`. Configuration, API keys, quotas, the browser crawler and backups: [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

### 2. Give your agent the MCP server

```bash
claude mcp add atto -- npx -y -p atto-verify atto-mcp
```

```json
{ "mcpServers": { "atto": { "command": "npx", "args": ["-y", "-p", "atto-verify", "atto-mcp"],
  "env": { "ATTO_API_URL": "http://localhost:8787" } } } }
```

Tools: `atto_check_url`, `atto_safe_fetch`, `atto_scan_content`, `atto_check_package`, `atto_filter_results`, `atto_check_contact`, `atto_check_merchant`. Without `ATTO_API_URL` they run offline with the local engine; with it they ask your server (or Atto Cloud) for decisions.

### 3. Call it from code

```js
import { AttoClient } from 'atto-verify/client';
const atto = new AttoClient({ baseUrl: 'http://localhost:8787', apiKey: process.env.ATTO_API_KEY });
const d = await atto.verdict({ url, action: 'install', receipt: true });
if (d.decision === 'block') throw new Error(d.reasons.join('; '));
```

```python
from atto import AttoClient, scan_text
d = AttoClient("http://localhost:8787").verdict(package="pypi:reqeusts", action="install")
```

Offline, with no server at all:

```js
import { checkUrl, verifyUrl, scanContent, checkPackage, safeFetch, filterResults } from 'atto-verify';
checkUrl('https://paypa1.com/login').verdict;                         // 'malicious' (sync, ~1 ms)
const r = await filterResults(searchResults, { drop: 'malicious' });  // before results enter the context
```

### 4. Command line

```bash
npx -p atto-verify atto check https://github.com.evil.io/login
npx -p atto-verify atto check <url> --fetch --parity     # hidden instructions + agent vs browser views
npx -p atto-verify atto pkg npm:lodahs
npx -p atto-verify atto receipt verify receipts.json --keys http://localhost:8787/.well-known/atto-keys.json
```

Exit codes `0` clean, `1` suspicious, `2` malicious, so `atto` works as a CI gate.

## What a verdict checks

| Check | Question | Examples |
|---|---|---|
| `safety` | Is it safe? | lookalike and homoglyph domains, `brand.com.evil.io`, pipe-to-shell installers, encoded PowerShell, known-bad lists, fraud reports |
| `parity` | Does the agent get the same page a person gets? | 403 only for agents, cut-down pages, substituted text, agent-only instructions |
| `hidden_instructions` | Is there text meant for the agent and hidden from people? | 14 CSS/markup techniques, comments, attributes, Unicode tag smuggling, WebMCP tool descriptions, text hidden by JavaScript (browser crawler); patterns in 10+ languages |
| `provenance` | Who is behind it, and since when? | domain age and transfers (RDAP), domains that lapsed and were re-registered, subdomain takeover |
| `packages` | Is the package real? | typosquats, hallucinated names, OSV `MAL-*` reports, packages cited in vendor docs but published by someone else |
| `sponsored` | Is it paid content or a manipulated offer? | hidden promotion and affiliate links, higher prices for agents, unrequested cart items |

"Clean" means *these detectors found nothing*, not a guarantee. Every finding carries its evidence and a confidence, so a person can confirm or [contest](.github/ISSUE_TEMPLATE/false_positive.md) it.

## Privacy

The offline engine sends nothing anywhere. A self-hosted server talks only to the pages it checks, package registries, OSV.dev and RDAP. MCP signals to a server are opt-in (`ATTO_SHARE_SIGNALS=1`) and carry only a URL hash and finding ids. Hashed lists follow the Safe Browsing model, so a list can be checked without revealing what you look up ([docs/LISTS.md](docs/LISTS.md)).

## Contributing

New languages for the injection patterns, new hiding techniques, brands, packages and false-positive fixtures are the most useful contributions. See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).
