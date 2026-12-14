// The collector: a queue of URLs checked in the background, so the base keeps
// growing and verdicts are fresh before an agent asks. Respects robots.txt for
// batch work, waits between requests to the same host, re-checks pages on a
// schedule (that is how pages that change, or lapse and get re-registered, are
// caught), feeds the Inject Feed and lets Contact hunt for fake support numbers.

import { robotsAllows } from 'atto-verify/robots';
import { assertPublic } from 'atto-verify';
import { parseUrl, readContentSafe } from './util.js';
import { withFindings } from './verdict.js';
import { nowIso } from './db.js';

const SYSTEM = { id: 'crawler', plan: 'system', limits: { quota_month: 0, parity: true, ledger: false, rate_per_min: 0, feed_list: true }, self: true };

export class Crawler {
  constructor({ db, cfg, verdicts, feed, contact, docs, ledger, collector, fetchImpl, log = () => {} }) {
    Object.assign(this, { db, cfg, verdicts, feed, contact, docs, ledger, collector, fetchImpl, log });
    this.lastHit = new Map(); // host → ms
    this.running = 0;
    this.timer = null;
    this.lastMaintenance = 0;
  }

  enqueue(urls, { priority = 0, reason = 'manual', delaySeconds = 0 } = {}) {
    const at = new Date(Date.now() + delaySeconds * 1000).toISOString();
    const stmt = this.db.prepare(`insert into crawl_queue(url, priority, reason, not_before) values (?, ?, ?, ?)
      on conflict(url) do update set priority = max(priority, excluded.priority), not_before = min(not_before, excluded.not_before), status = 'queued'`);
    let n = 0;
    for (const u of [].concat(urls)) {
      const p = parseUrl(u);
      if (!p || !/^https?:$/.test(p.protocol)) continue;
      stmt.run(p.href, priority, reason, at);
      n++;
    }
    return n;
  }

  stats() {
    const rows = this.db.prepare('select status, count(*) as n from crawl_queue group by status').all();
    return { ...Object.fromEntries(rows.map((r) => [r.status, r.n])), running: this.running };
  }

  /** Claim due URLs whose host has rested long enough. */
  #claim(max) {
    const rows = this.db.prepare("select * from crawl_queue where status = 'queued' and not_before <= ? order by priority desc, not_before limit ?").all(nowIso(), max * 8);
    const out = [];
    const hosts = new Set();
    for (const r of rows) {
      const host = parseUrl(r.url)?.hostname;
      if (!host || hosts.has(host)) continue;
      if (Date.now() - (this.lastHit.get(host) ?? 0) < this.cfg.perHostDelayMs) continue;
      hosts.add(host);
      this.lastHit.set(host, Date.now());
      this.db.prepare("update crawl_queue set status = 'running' where id = ?").run(r.id);
      out.push(r);
      if (out.length >= max) break;
    }
    return out;
  }

  async process(item) {
    if (!this.cfg.allowPrivate) await assertPublic(parseUrl(item.url).hostname); // before robots.txt is fetched
    if (this.cfg.respectRobots && !(await robotsAllows(item.url, 'AttoBot', { fetchImpl: this.fetchImpl }).catch(() => true))) {
      this.db.prepare("update crawl_queue set status = 'skipped', last_error = 'robots.txt' where id = ?").run(item.id);
      return { url: item.url, skipped: 'robots.txt' };
    }
    const { verdict, page } = await this.verdicts.urlVerdict(item.url, SYSTEM, { fresh: true, parity: this.cfg.parityDefault });
    let v = verdict;
    if (this.collector) {
      try {
        const r = await this.collector.collect(item.url);
        if (r.findings.length) {
          v = withFindings(v, r.findings);
          this.verdicts.graph.record('url', item.url, v, { identity: 'browser-rendered' });
          this.feed?.ingest(item.url, v, 'crawler-rendered');
        }
        if (this.contact) this.contact.observePage(item.url, r.visibleText);
      } catch (e) {
        this.log(`browser collector: ${e.message}`);
      }
    } else if (this.contact && page?.body) {
      this.contact.observePage(item.url, readContentSafe(page));
    }
    if (this.cfg.crawlDiscover > 0 && page?.body && /html/i.test(page.contentType ?? '')) {
      const links = [...page.body.matchAll(/href\s*=\s*["']([^"'#]+)["']/gi)].map((m) => { try { return new URL(m[1], page.finalUrl).href; } catch { return null; } })
        .filter((u) => u && /^https?:/.test(u)).slice(0, this.cfg.crawlDiscover);
      this.enqueue(links, { priority: -1, reason: 'discovered' });
    }
    // Re-check later: pages change, domains lapse.
    const next = new Date(Date.now() + this.cfg.recrawlSeconds * 1000).toISOString();
    this.db.prepare("update crawl_queue set status = 'queued', attempts = 0, last_error = null, not_before = ? where id = ?").run(next, item.id);
    return { url: item.url, verdict: v.verdict, score: v.score };
  }

  async tick() {
    const free = this.cfg.crawlConcurrency - this.running;
    const batch = free > 0 ? this.#claim(free) : [];
    const jobs = batch.map(async (item) => {
      this.running++;
      try {
        return await this.process(item);
      } catch (e) {
        const attempts = item.attempts + 1;
        const backoff = Math.min(86400, 60 * 2 ** attempts);
        this.db.prepare("update crawl_queue set status = ?, attempts = ?, last_error = ?, not_before = ? where id = ?")
          .run(attempts >= 5 ? 'failed' : 'queued', attempts, String(e.message).slice(0, 300), new Date(Date.now() + backoff * 1000).toISOString(), item.id);
        return { url: item.url, error: e.message };
      } finally {
        this.running--;
      }
    });
    await this.maintenance();
    return Promise.all(jobs);
  }

  /** Hourly: scan due Docs sources, drop expired Ledger page copies. */
  async maintenance(force = false) {
    if (!force && Date.now() - this.lastMaintenance < 3600_000) return;
    this.lastMaintenance = Date.now();
    try {
      for (const id of this.docs?.due() ?? []) await this.docs.scan(id).catch((e) => this.log(`docs scan ${id}: ${e.message}`));
      this.ledger?.purgeExpired();
    } catch (e) {
      this.log(`maintenance: ${e.message}`);
    }
  }

  /** Run until every due item is done (CLI `atto-server crawl`). */
  async drain({ maxRounds = 10000 } = {}) {
    const results = [];
    for (let i = 0; i < maxRounds; i++) {
      const due = this.db.prepare("select count(*) as n from crawl_queue where status = 'queued' and not_before <= ?").get(nowIso()).n;
      if (!due && !this.running) break;
      const r = await this.tick();
      results.push(...r);
      if (!r.length) await new Promise((res) => setTimeout(res, Math.min(this.cfg.perHostDelayMs, 500)));
    }
    return results;
  }

  start(intervalMs = 1000) {
    if (this.timer) return;
    this.db.prepare("update crawl_queue set status = 'queued' where status = 'running'").run(); // after a restart
    this.timer = setInterval(() => { this.tick().catch((e) => this.log(`crawler: ${e.message}`)); }, intervalMs);
    this.timer.unref?.();
  }

  stop() {
    clearInterval(this.timer);
    this.timer = null;
  }
}
