// Configuration from environment variables. Every option has a self-host default;
// docs/SELF_HOSTING.md lists them all.

import { join } from 'node:path';

const num = (v, d) => (v === undefined || v === '' ? d : Number(v));
const bool = (v, d = false) => (v === undefined || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase()));
const list = (v) => (v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : []);

/** Plans. Self-hosted instances run with auth "none" (everything enabled, no quotas). */
export const DEFAULT_PLANS = {
  free: { quota_month: 100_000, parity: false, ledger: false, rate_per_min: 120, feed_list: false },
  pro: { quota_month: 5_000_000, parity: true, ledger: true, rate_per_min: 3000, feed_list: true },
  enterprise: { quota_month: 0, parity: true, ledger: true, rate_per_min: 0, feed_list: true }, // 0 = unlimited
};

export function loadConfig(env = process.env, overrides = {}) {
  const dataDir = env.ATTO_DATA_DIR ?? join(process.cwd(), 'atto-data');
  const auth = overrides.auth ?? env.ATTO_AUTH ?? 'none';
  const cfg = {
    port: num(env.PORT ?? env.ATTO_PORT, 8787),
    // An open instance (no API keys) listens on localhost only unless ATTO_HOST says otherwise.
    host: env.ATTO_HOST ?? (auth === 'none' ? '127.0.0.1' : '0.0.0.0'),
    dataDir,
    dbPath: env.ATTO_DB ?? join(dataDir, 'atto.db'),
    signingKeyPath: env.ATTO_SIGNING_KEY ?? join(dataDir, 'signing-key.pem'),
    // "none": open instance (self-host default). "keys": API keys, plans and quotas (hosted).
    auth,
    adminToken: env.ATTO_ADMIN_TOKEN ?? null,
    plans: env.ATTO_PLANS ? JSON.parse(env.ATTO_PLANS) : DEFAULT_PLANS,
    // Verdict cache freshness by target kind, in seconds.
    ttl: { url: num(env.ATTO_TTL_URL, 6 * 3600), package: num(env.ATTO_TTL_PACKAGE, 24 * 3600), domain: num(env.ATTO_TTL_DOMAIN, 7 * 86400) },
    parityDefault: bool(env.ATTO_PARITY_DEFAULT, true),
    online: bool(env.ATTO_ONLINE, true),
    allowPrivate: bool(env.ATTO_ALLOW_PRIVATE, false),
    agents: list(env.ATTO_AGENTS).length ? list(env.ATTO_AGENTS) : ['atto', 'chatgpt-user', 'claude-user', 'perplexity-user'],
    // Crawler
    worker: bool(env.ATTO_WORKER, true),
    crawlConcurrency: num(env.ATTO_CRAWL_CONCURRENCY, 4),
    crawlDiscover: num(env.ATTO_CRAWL_DISCOVER, 0), // links to enqueue per crawled page (0 = only what is asked)
    recrawlSeconds: num(env.ATTO_RECRAWL_SECONDS, 24 * 3600),
    perHostDelayMs: num(env.ATTO_PER_HOST_DELAY_MS, 2000),
    browser: bool(env.ATTO_BROWSER, false), // render with Playwright if installed
    respectRobots: bool(env.ATTO_RESPECT_ROBOTS, true),
    // Products
    docsMaxPages: num(env.ATTO_DOCS_MAX_PAGES, 30),
    docsRescanSeconds: num(env.ATTO_DOCS_RESCAN_SECONDS, 24 * 3600),
    contactScamThreshold: num(env.ATTO_CONTACT_SCAM_THRESHOLD, 3),
    contactRecheckSeconds: num(env.ATTO_CONTACT_RECHECK_SECONDS, 7 * 86400),
    notifier: env.ATTO_NOTIFIER ?? 'console', // console | webhook
    notifierWebhook: env.ATTO_NOTIFIER_WEBHOOK ?? null,
    ledgerDefaultRetentionDays: num(env.ATTO_LEDGER_RETENTION_DAYS, 365),
    ledgerStoreContent: bool(env.ATTO_LEDGER_STORE_CONTENT, false),
    publicIndex: bool(env.ATTO_PUBLIC_INDEX, true),
    log: env.ATTO_LOG ?? 'info',
    ...overrides,
  };
  return cfg;
}
