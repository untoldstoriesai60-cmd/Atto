# Self-hosting Atto

`atto-server` is the whole platform in one process: the API, the background crawler and every product. It keeps everything in one SQLite file (Node's built-in `node:sqlite`, no other dependencies) and signs decisions and receipts with a key it generates on first start.

## Run it

**Docker** (recommended):

```bash
git clone https://github.com/untoldstoriesai60-cmd/Atto && cd Atto
docker compose up -d
curl localhost:8787/health
```

Data and the signing key live in the `atto-data` volume (`/data` in the container). The compose file publishes the port on `127.0.0.1` only, because the default instance is open (no API keys).

**Node** (≥ 22.13):

```bash
npm install
npm start                          # = atto-server start, data in apps/server/atto-data
```

**With a real browser in the crawler** (catches text hidden by JavaScript or external CSS):

```bash
docker compose --profile browser up -d atto-browser      # stop the plain "atto" service first
# or, with Node: npm install playwright && npx playwright install chromium && ATTO_BROWSER=1 npm start
```

## Open instance or shared instance

| | `ATTO_AUTH=none` (default) | `ATTO_AUTH=keys` |
|---|---|---|
| Who calls it | your own agents | your users or customers |
| Keys | none | `Authorization: Bearer atto_…` per caller |
| Limits | none, every feature on | per plan: monthly quota, rate per minute, features |
| Listens on | `127.0.0.1` unless `ATTO_HOST` is set | `0.0.0.0` |
| Admin endpoints | open unless `ATTO_ADMIN_TOKEN` is set | need `ATTO_ADMIN_TOKEN` |

Shared instance:

```bash
export ATTO_AUTH=keys ATTO_ADMIN_TOKEN=$(openssl rand -hex 24)
atto-server start
atto-server keys create --name acme --plan pro          # prints the key once; only its hash is stored
```

Plans are JSON in `ATTO_PLANS` (default below). `0` means unlimited.

```json
{
  "free":       { "quota_month": 100000,  "rate_per_min": 120,  "parity": false, "ledger": false, "feed_list": false },
  "pro":        { "quota_month": 5000000, "rate_per_min": 3000, "parity": true,  "ledger": true,  "feed_list": true },
  "enterprise": { "quota_month": 0,       "rate_per_min": 0,    "parity": true,  "ledger": true,  "feed_list": true }
}
```

Put TLS in front of it (Caddy, nginx, a cloud load balancer).

## Configuration

| Variable | Default | |
|---|---|---|
| `PORT` | `8787` | |
| `ATTO_HOST` | `127.0.0.1` (open) / `0.0.0.0` (keys) | |
| `ATTO_DATA_DIR` | `./atto-data` | database and key |
| `ATTO_DB` | `$ATTO_DATA_DIR/atto.db` | |
| `ATTO_SIGNING_KEY` | `$ATTO_DATA_DIR/signing-key.pem` | Ed25519 private key (created if missing, mode 600) |
| `ATTO_AUTH` | `none` | `none` or `keys` |
| `ATTO_ADMIN_TOKEN` | — | bearer token for `/admin/*` |
| `ATTO_PLANS` | see above | JSON |
| `ATTO_ONLINE` | `1` | registry, OSV and RDAP lookups |
| `ATTO_PARITY_DEFAULT` | `1` | compare agent and browser views when the plan allows |
| `ATTO_AGENTS` | `atto,chatgpt-user,claude-user,perplexity-user` | identities used for parity |
| `ATTO_TTL_URL` · `_PACKAGE` · `_DOMAIN` | `21600` · `86400` · `604800` | cache lifetime in seconds |
| `ATTO_ALLOW_PRIVATE` | `0` | allow checking private and loopback addresses (testing only) |
| `ATTO_WORKER` | `1` | run the crawler inside the API process |
| `ATTO_CRAWL_CONCURRENCY` | `4` | pages at a time |
| `ATTO_CRAWL_DISCOVER` | `0` | links to queue from each crawled page (0 = only what you queue) |
| `ATTO_RECRAWL_SECONDS` | `86400` | re-check interval |
| `ATTO_PER_HOST_DELAY_MS` | `2000` | politeness delay per host |
| `ATTO_RESPECT_ROBOTS` | `1` | the crawler obeys robots.txt (token `AttoBot`) |
| `ATTO_BROWSER` | `0` | render pages with Playwright in the crawler |
| `ATTO_DOCS_MAX_PAGES` | `30` | pages per Docs scan |
| `ATTO_DOCS_RESCAN_SECONDS` | `86400` | |
| `ATTO_CONTACT_SCAM_THRESHOLD` | `3` | sightings before a contact is `suspected_scam` |
| `ATTO_NOTIFIER` | `console` | `console` or `webhook` |
| `ATTO_NOTIFIER_WEBHOOK` | — | URL for alerts and verification codes |
| `ATTO_LEDGER_RETENTION_DAYS` | `365` | how long page copies are kept |
| `ATTO_LEDGER_STORE_CONTENT` | `0` | keep a copy of each page with its receipt |
| `ATTO_PUBLIC_INDEX` | `1` | serve `/v1/index` without a key |
| `ATTO_LOG` | `info` | `silent`, `info`, `debug` |

## The crawler

Every verdict goes into the base. The crawler keeps it fresh: queued URLs are checked in the background and re-checked every `ATTO_RECRAWL_SECONDS`, which is how pages that start hiding instructions, and domains that lapse and are re-registered, are caught.

```bash
atto-server crawl https://docs.example.com/install https://blog.example.com/post
atto-server crawl --file urls.txt
curl -X POST localhost:8787/admin/crawl -d '{"urls":["https://…"]}'
```

Batch crawling obeys robots.txt and waits between requests to the same host. Checks an agent asks for (`/v1/verdict`) are user-initiated and fetch the page once.

## Webhooks

With `ATTO_NOTIFIER=webhook` (or a `webhook` on a Docs source), the server POSTs JSON: `{ type, text, …, at }`. Types: `docs.alert` (new problems in a vendor's docs) and `contact.code` (a verification code to deliver by SMS or email: connect the webhook to your SMS/email provider). Each request carries `x-atto-kid` and `x-atto-signature`: the signature over the JSON body (canonical form) with the instance key, checkable with `verifyObject(body, signature, jwk)` from `atto-verify`.

## Keys and backups

- Back up `ATTO_DATA_DIR` (the database and `signing-key.pem`). SQLite runs in WAL mode; copy with `sqlite3 atto.db ".backup backup.db"` or stop the server first.
- **Rotating the signing key**: move the old public JWK into `signing-key.pem.retired.json` (an array of JWKs), delete `signing-key.pem`, restart. Old receipts keep verifying because retired keys are still published at `/.well-known/atto-keys.json`.
- **Anchoring the Ledger**: publish `GET /v1/ledger/head` somewhere you do not control alone (a public repository, a transparency log) on a schedule; anyone can then prove the chain was not rewritten after that point.

## Scaling

One process with SQLite handles a lot: verdicts are cached, reads are concurrent, writes are short. When you outgrow it, run the crawler separately (`ATTO_WORKER=0` on API processes, `atto-server worker` elsewhere) on the same database volume, or move the base to Postgres: `src/graph.js` and the product classes are the only places with SQL.
