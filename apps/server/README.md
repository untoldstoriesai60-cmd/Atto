# atto-server

The full Atto platform in one process: the Verdict API with decisions, the verdict
cache and graph, the background crawler, and the products (Inject Feed, Docs,
Contact, Merchant, Ledger, Index). AGPL-3.0. Atto Cloud runs this same code.

```bash
docker compose up -d                 # from the repository root
# or
npm install && npm start             # Node ≥ 22.13, from the repository root
```

```bash
atto-server start                    # API on $PORT (8787) + crawler
atto-server keys create --name acme --plan pro
atto-server crawl https://example.com/docs/install
atto-server index import 2026-12 bench.jsonl
```

- Configuration and operations: [docs/SELF_HOSTING.md](../../docs/SELF_HOSTING.md)
- Endpoints: [docs/API.md](../../docs/API.md)
- How each product works: [docs/PRODUCTS.md](../../docs/PRODUCTS.md)

## Layout

| File | What |
|---|---|
| `src/app.js` | HTTP routes, auth and metering |
| `src/verdict.js` | Verdict service: cache, enrichment, action policy, signed decisions |
| `src/graph.js` | The base: targets, observations, domains, edges |
| `src/crawler.js` | Queue, robots.txt, per-host delay, re-checks, discovery |
| `src/collectors/browser.js` | Optional Playwright collector for text hidden by JavaScript |
| `src/products/*.js` | Feed, Docs, Contact, Merchant, Ledger, Index |
| `src/db.js` | SQLite schema and migrations (`node:sqlite`, no dependencies) |
| `src/auth.js` | API keys, plans, quotas, rate limits |
| `src/signing.js` | Ed25519 instance key, published at `/.well-known/atto-keys.json` |

Tests: `npm test` (starts local sites and servers; no network needed except the optional browser test).
