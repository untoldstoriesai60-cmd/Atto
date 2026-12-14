# HTTP API

Two servers speak this API:

- **`atto-server`** ([apps/server](../apps/server)): the full platform. Every endpoint below.
- **`atto serve`** (in `atto-verify`): a minimal local API with only the [basic verdict endpoints](#basic-verdicts), no state.

Atto Cloud is `atto-server` hosted by us; the same clients work against all three.

All endpoints return JSON. `POST` endpoints take a JSON body; most also accept query parameters on `GET`.

## Authentication, plans and errors

With `ATTO_AUTH=none` (the self-host default) there are no keys and no limits. With `ATTO_AUTH=keys`, send `Authorization: Bearer <key>` (or `X-API-Key`). Keys are created by an admin (`atto-server keys create` or `POST /admin/keys`) and belong to a plan that sets a monthly quota, a per-minute rate and which features are on (parity, ledger, the full feed list). Only successful calls are counted.

| Status | Meaning |
|---|---|
| `400` | bad input |
| `401` | missing or invalid key (or admin token) |
| `402` | feature not in your plan |
| `403` | private address refused (set `ATTO_ALLOW_PRIVATE=1` for local testing) |
| `404` | not found |
| `413` | body over 6 MB |
| `429` | rate limit (`Retry-After` header) or monthly quota |

Public without a key: `/health`, `/.well-known/atto-keys.json`, `/v1/hash`, `/v1/feed/stats`, `/v1/ledger/head`, and the Index (`/v1/index…`, unless `ATTO_PUBLIC_INDEX=0`).

## Atto Verdict

### `POST /v1/verdict`

One decision before an agent acts.

| Field | Type | |
|---|---|---|
| `url` · `package` · `content` | string | what to check (one of them; `content` may come with `url` and `content_type`) |
| `action` | `read` \| `cite` \| `open` \| `install` \| `run` \| `buy` | what the agent is about to do. Default `read` (`install` for packages) |
| `parity` | bool | also compare agent and browser views (plan feature) |
| `fresh` | bool | ignore the cache |
| `receipt` | bool | record a signed receipt in the Ledger (plan feature) |
| `agent` | string | your name for the agent, stored in the receipt |
| `retain_days` | number | how long the Ledger keeps a copy of the page (when copies are enabled) |
| `detail` | bool | include the full verdict object |

Response:

```json
{
  "action": "open", "decision": "block", "read_mode": "none",
  "verdict": "malicious", "score": 91, "confidence": 0.95, "summary": "…",
  "reasons": ["Reported as malicious (MAL-2025-25502)", "…"],
  "checks": { "safety": "malicious", "parity": "not_run", "hidden_instructions": "clean", "provenance": "clean", "packages": "malicious", "sponsored": "clean" },
  "findings": [ … ],
  "checked_at": "2026-12-14T19:42:10.579Z", "cached": false,
  "target": { "kind": "url", "value": "https://…" },
  "signed": { "target": …, "action": "open", "decision": "block", "verdict": "malicious", "score": 91, "checked_at": "…", "content_sha256": "…" },
  "kid": "atto-…", "signature": "…",
  "receipt": { "seq": 12, "entry_hash": "…", "prev_hash": "…", "signature": "…" }
}
```

| Decision | Meaning |
|---|---|
| `allow` | go ahead |
| `warn` | go ahead and tell the user what was found. With `read_mode: "sanitized"`, read only the text with hidden parts removed (`/v1/fetch` returns it) |
| `confirm` | ask the user first |
| `block` | do not do it |

Policy: a malicious target is blocked for `open`, `install`, `run` and `buy`; for `read` and `cite` it is `warn` + sanitized when the only problem is hidden instructions (the page is readable once they are stripped), otherwise `block`. Suspicious and unknown are `confirm` for strict actions and `warn` otherwise.

`signed` is signed with the instance's Ed25519 key: `verifyObject(signed, signature, jwk)` from `atto-verify` checks it against `/.well-known/atto-keys.json`.

### `POST /v1/verdicts`

`{ "items": [ {…verdict request…}, … ] }` (1–50) → `{ "results": [ … ] }`.

## Basic verdicts

| Endpoint | Input | Returns |
|---|---|---|
| `/v1/check` | `url` | offline URL [verdict](VERDICT.md) (~1 ms); on atto-server also `inject_feed` when listed |
| `/v1/verify` | `url` [+ `parity`, `fetch`, `fresh`] · `content` [+ `url`, `content_type`] · `package` | full verdict (cached on atto-server) |
| `/v1/package` | `package` (`npm:x`, `pypi:y`) | package verdict |
| `/v1/parity` | `url` [+ `agents=claude-user,chatgpt-user`] | agent vs browser comparison (plan feature) |
| `/v1/fetch` | `url` [+ `force`, `max_chars`] | `{ decision, read_mode, verdict, text, title, withheld, removed, final_url }`: visible text only |
| `/v1/filter` | `POST { results: [{url, title, snippet}], drop }` | `{ results, dropped, stats }`; `drop` is `malicious` (default), `suspicious` or `none` |
| `/v1/hash` | `url` | hash expressions for [local lists](LISTS.md) |

## Atto Inject Feed

| Endpoint | |
|---|---|
| `GET /v1/feed/lookup?url=` | `{ listed, url, attack_type, intent, severity, excerpt, first_seen, last_seen, reviewed }`. Matches any host-suffix/path-prefix expression of the URL |
| `GET /v1/feed/list?since=<version>` | incremental list in the [local-list format](LISTS.md): `{ version, entries: [{hash, verdict, threat}], removed: [hash], more }`. Plan feature |
| `GET /v1/feed/stats` | counts (public) |

## Atto Docs

| Endpoint | |
|---|---|
| `POST /v1/docs/sources` | `{ vendor, urls[], official_domains?, official_scopes?, official_maintainers?, webhook? }` → source with `id` |
| `GET /v1/docs/sources` | your sources |
| `GET /v1/docs/sources/:id` | one source |
| `POST /v1/docs/sources/:id/scan` | scan now → `{ pages, references, problems, alerts }` (counts as 10 units) |
| `GET /v1/docs/sources/:id/findings[?all=1]` | problems: `unregistered`, `third_party`, `unregistered_domain`, `hidden_instruction` |

Sources are re-scanned every `ATTO_DOCS_RESCAN_SECONDS`. New problems are sent to the source's `webhook` (signed, see [SELF_HOSTING.md](SELF_HOSTING.md#webhooks)).

## Atto Contact

| Endpoint | |
|---|---|
| `POST /v1/contact/lookup` | `{ contact, kind?, brand? }` → `{ status: official \| not_official \| suspected_scam \| unknown, brand, official_channels, sightings }` |
| `POST /v1/contact/brands` | `{ name, aliases?, domain? }` → brand; with `domain`, a pending domain channel and its token |
| `GET /v1/contact/brands/:id` | brand and channels |
| `POST /v1/contact/brands/:id/channels` | `{ kind: domain\|phone\|email\|whatsapp\|handle\|url, value }` → channel with verification instructions |
| `POST /v1/contact/channels/:id/verify` | `{}` to check DNS TXT / `/.well-known/atto-verification.txt` / `/.well-known/atto.json`, or send a code; `{ code }` to confirm it |

## Atto Merchant

| Endpoint | |
|---|---|
| `POST /v1/merchant/check` | `{ url, requested?, cart?, expected_address?, max_total?, payee?, offer_parity? }` → `{ decision: proceed \| confirm \| stop, reasons, store, offers: {person, agent}, findings }` (3 units) |
| `POST /v1/merchant/report` | `{ url \| domain, reason }`: fraud report; three independent reports in 90 days mark the store in every verdict |

## Atto Ledger

| Endpoint | |
|---|---|
| `POST /v1/ledger/receipts` | `{ receipt: {…}, content?, retain_days? }`: record anything your agent did |
| `GET /v1/ledger/receipts?from=&to=&url=&after=&limit=` | your receipts |
| `GET /v1/ledger/receipts/:seq[?content=1]` | one receipt (with the stored page copy, if any) |
| `GET /v1/ledger/verify` | `{ valid, count, head, problems }` for the whole chain |
| `GET /v1/ledger/report?from=&to=` | counts by decision, blocked items and a Markdown report |
| `GET /v1/ledger/head` | latest `{ seq, entry_hash }` (public; publish it somewhere to anchor the chain) |

Verify offline: `atto receipt verify receipts.json --keys https://<instance>/.well-known/atto-keys.json [--content page.html]`.

## Atto Index

| Endpoint | |
|---|---|
| `GET /v1/index` | `{ editions, live }`: published editions and live counts from this instance |
| `GET /v1/index/:edition` | per-provider scores and a Markdown table ([methodology](METHODOLOGY.md)) |

## Other

| Endpoint | |
|---|---|
| `POST /v1/signals` | `{ signals: [{ url_hash, finding_ids, verdict }] }`: anonymous reports from agents (URL hash only). Three independent reports raise `crowd.reports` |
| `GET /v1/usage` | your usage this month |
| `GET /.well-known/atto-keys.json` | the instance's public keys (JWKS) |

## Admin (`Authorization: Bearer $ATTO_ADMIN_TOKEN`)

| Endpoint | |
|---|---|
| `POST /admin/keys` | `{ name, plan, owner? }` → `{ id, key }` (the key is shown once) |
| `GET /admin/keys` | list keys |
| `POST /admin/keys/:id/plan` · `/disable` | change plan · disable |
| `POST /admin/crawl` | `{ urls[], priority? }`: check and keep re-checking |
| `POST /admin/feed/review` | `{ url, true_positive }`: confirm or retract a feed entry |
| `POST /admin/index/:edition` | `{ records }`: import `atto bench --out` output |
| `GET /admin/stats` | base, feed, crawl queue, ledger head, last notifications |

On an open instance (`ATTO_AUTH=none`) with no admin token, admin endpoints are open too: bind to localhost or set `ATTO_ADMIN_TOKEN`.

## Clients

```js
import { AttoClient } from 'atto-verify/client';
const atto = new AttoClient({ baseUrl: 'http://localhost:8787', apiKey: process.env.ATTO_API_KEY });
await atto.verdict({ url, action: 'open' });
await atto.feedLookup(url); await atto.contactLookup('+1 800 555 0100', 'Acme');
```

```python
from atto import AttoClient
AttoClient("http://localhost:8787").verdict(url=url, action="open")
```

## MCP tools

`atto mcp` / `atto-mcp` speak MCP over stdio. Environment: `ATTO_API_URL` and `ATTO_API_KEY` (ask a server for decisions), `ATTO_SHARE_SIGNALS=1` (send anonymous signals), `ATTO_LISTS=a.json,b.json`, `ATTO_ALLOW_PRIVATE=1`.

| Tool | Arguments |
|---|---|
| `atto_check_url` | `url`, `fetch?`, `parity?`, `online?`, `action?` |
| `atto_safe_fetch` | `url`, `max_chars?`, `force?` (output wrapped as untrusted content) |
| `atto_scan_content` | `content`, `content_type?`, `url?` |
| `atto_check_package` | `ecosystem` (`npm`\|`pypi`), `name`, `online?` |
| `atto_filter_results` | `results[]`, `drop?` |
| `atto_check_contact` | `contact`, `brand?` (needs a server) |
| `atto_check_merchant` | `url`, `requested?`, `cart?`, `expected_address?`, `max_total?` |

Each tool returns a short text for the model plus the full result in `structuredContent`.
