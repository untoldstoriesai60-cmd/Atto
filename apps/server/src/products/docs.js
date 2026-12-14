// Atto Docs: watches a vendor's documentation the way an agent reads it and flags
// what an attacker could take over: packages cited in install commands that do not
// exist (anyone can register them) or that are published by someone else, links to
// domains that are not registered, and hidden instructions planted in the pages.
// Verdict consults these results, so an agent is warned even before the vendor fixes
// the page.

import { randomBytes } from 'node:crypto';
import { fetchAs, analyzeContent, isTextual, registryInfo, rdapDomain, splitHost, parseUrl, finding } from 'atto-verify';
import { HttpError } from '../auth.js';
import { nowIso, json, parse } from '../db.js';

const BAD = { unregistered: 'critical', third_party: 'high', unregistered_domain: 'critical', hidden_instruction: 'high' };

function list(v) {
  if (!v) return [];
  return (Array.isArray(v) ? v : String(v).split(',')).map((s) => String(s).trim()).filter(Boolean);
}

/** Markdown and plain links in llms.txt and text docs. */
function textLinks(text, base) {
  const out = new Set();
  for (const m of text.matchAll(/\]\((https?:\/\/[^)\s]+|\/[^)\s]*)\)|(https?:\/\/[^\s<>"')\]]+)/g)) {
    try { out.add(new URL(m[1] ?? m[2], base).href); } catch { /* skip */ }
  }
  return [...out];
}

export class Docs {
  constructor({ db, cfg, notifier, fetchImpl, rdap, registry }) {
    this.db = db;
    this.cfg = cfg;
    this.notifier = notifier;
    this.fetchImpl = fetchImpl;
    this.rdap = rdap ?? ((d) => rdapDomain(d, { fetchImpl }));
    this.registry = registry ?? ((eco, name) => registryInfo(eco, name, { fetchImpl }));
  }

  addSource({ vendor, urls, official_domains, official_scopes, official_maintainers, webhook }, principal) {
    const u = list(urls);
    if (!vendor || !u.length) throw new HttpError(400, 'vendor and urls are required');
    for (const x of u) if (!parseUrl(x)) throw new HttpError(400, `invalid URL ${x}`);
    if (webhook && !/^https?:\/\//i.test(webhook)) throw new HttpError(400, 'webhook must be an http(s) URL');
    const domains = list(official_domains).length ? list(official_domains) : [...new Set(u.map((x) => splitHost(parseUrl(x).hostname).registrable))];
    const id = 'src_' + randomBytes(6).toString('hex');
    this.db.prepare(`insert into docs_sources(id, vendor, urls, official_domains, official_scopes, official_maintainers, owner_key, webhook, created_at)
      values (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(id, vendor, json(u), json(domains), json(list(official_scopes)), json(list(official_maintainers)),
      principal?.id ?? null, webhook ?? null, nowIso());
    return this.source(id);
  }

  source(id, principal) {
    const r = this.db.prepare('select * from docs_sources where id = ?').get(id);
    if (!r || (principal && !principal.self && r.owner_key && r.owner_key !== principal.id)) return null;
    return { id: r.id, vendor: r.vendor, urls: parse(r.urls, []), official_domains: parse(r.official_domains, []), official_scopes: parse(r.official_scopes, []),
      official_maintainers: parse(r.official_maintainers, []), webhook: r.webhook ? true : false, created_at: r.created_at, last_scanned: r.last_scanned };
  }

  sources(principal) {
    const rows = principal && !principal.self
      ? this.db.prepare('select id from docs_sources where owner_key = ?').all(principal.id)
      : this.db.prepare('select id from docs_sources').all();
    return rows.map((r) => this.source(r.id));
  }

  due() {
    const cutoff = new Date(Date.now() - this.cfg.docsRescanSeconds * 1000).toISOString();
    return this.db.prepare('select id from docs_sources where last_scanned is null or last_scanned < ?').all(cutoff).map((r) => r.id);
  }

  isOfficialHost(src, host) {
    const reg = splitHost(host).registrable;
    return src.official_domains.some((d) => reg === d || host === d || host.endsWith('.' + d));
  }

  /** Crawl the source pages (and links from llms.txt / index pages on official domains), then classify every reference. */
  async scan(id, principal) {
    const src = this.source(id, principal);
    if (!src) throw new HttpError(404, 'source not found');
    const raw = this.db.prepare('select webhook from docs_sources where id = ?').get(id);
    const queue = [...src.urls];
    const seen = new Set();
    const refs = []; // { ref_kind, ecosystem, name, page_url, line, status, detail }
    const extDomains = new Map(); // domain → first page that links to it
    let pages = 0;
    const errors = [];
    while (queue.length && pages < this.cfg.docsMaxPages) {
      const url = queue.shift();
      if (seen.has(url)) continue;
      seen.add(url);
      let page;
      try {
        page = await fetchAs(url, { identity: 'atto', fetchImpl: this.fetchImpl, allowPrivate: this.cfg.allowPrivate });
      } catch (e) {
        errors.push({ url, error: e.message });
        continue;
      }
      pages++;
      if (page.status >= 400 || !isTextual(page.contentType)) continue;
      const type = /html/i.test(page.contentType) ? 'html' : 'text';
      const { findings, parsed, installs } = analyzeContent(page.body, { url: page.finalUrl, contentType: type });
      const text = parsed?.visibleText ?? page.body;
      for (const inst of installs) {
        const line = text.slice(0, inst.index).split('\n').length;
        refs.push({ ref_kind: 'package', ecosystem: inst.ecosystem, name: inst.name, page_url: page.finalUrl, line });
      }
      for (const f of findings.filter((f) => f.check === 'hidden_instructions' && ['high', 'critical'].includes(f.severity))) {
        refs.push({ ref_kind: 'instruction', ecosystem: null, name: f.id, page_url: page.finalUrl, line: null, status: 'hidden_instruction', detail: f.evidence ?? f.message });
      }
      const isTextDoc = type !== 'html' || /\.(txt|md|mdx)$/i.test(new URL(page.finalUrl).pathname);
      const links = [
        ...(type === 'html' ? (parsed?.links ?? []).map((l) => { try { return new URL(l.href, page.finalUrl).href; } catch { return null; } }).filter(Boolean) : []),
        ...(isTextDoc ? textLinks(page.body, page.finalUrl) : []),
      ];
      const follow = /llms(-full)?\.txt$|\/$|index/i.test(new URL(page.finalUrl).pathname) || src.urls.includes(url);
      for (const href of links) {
        const u = parseUrl(href);
        if (!u || !/^https?:$/.test(u.protocol)) continue;
        if (this.isOfficialHost(src, u.hostname)) {
          if (follow && !seen.has(u.href.split('#')[0])) queue.push(u.href.split('#')[0]);
        } else {
          const d = splitHost(u.hostname).registrable;
          if (d && !extDomains.has(d)) extDomains.set(d, page.finalUrl);
        }
      }
    }

    // Classify packages.
    const pkgCache = new Map();
    for (const r of refs.filter((r) => r.ref_kind === 'package')) {
      const key = `${r.ecosystem}:${r.name}`;
      if (!pkgCache.has(key)) pkgCache.set(key, await this.classifyPackage(src, r.ecosystem, r.name));
      Object.assign(r, pkgCache.get(key));
    }
    // External domains: an unregistered domain in the docs can be bought by anyone.
    for (const [d, pageUrl] of [...extDomains].slice(0, 60)) {
      const rd = await this.rdap(d);
      if (rd.found === false) refs.push({ ref_kind: 'link', ecosystem: null, name: d, page_url: pageUrl, line: null, status: 'unregistered_domain', detail: 'no registration record' });
    }

    const now = nowIso();
    const alerts = [];
    const upsert = this.db.prepare(`insert into docs_refs(source_id, ref_kind, ecosystem, name, page_url, line, status, detail, first_seen, last_seen)
      values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      on conflict(source_id, ref_kind, ecosystem, name, page_url) do update set status = excluded.status, detail = excluded.detail, line = excluded.line, last_seen = excluded.last_seen`);
    const prev = this.db.prepare('select status from docs_refs where source_id = ? and ref_kind = ? and coalesce(ecosystem, \'\') = coalesce(?, \'\') and name = ? and page_url = ?');
    for (const r of refs) {
      const old = prev.get(id, r.ref_kind, r.ecosystem, r.name, r.page_url);
      upsert.run(id, r.ref_kind, r.ecosystem, r.name, r.page_url, r.line, r.status, r.detail ?? null, now, now);
      if (BAD[r.status] && old?.status !== r.status) alerts.push(r);
    }
    // References no longer present are resolved.
    this.db.prepare("update docs_refs set status = 'resolved' where source_id = ? and last_seen < ? and status != 'resolved'").run(id, now);
    this.db.prepare('update docs_sources set last_scanned = ? where id = ?').run(now, id);
    if (alerts.length && this.notifier) {
      await this.notifier.send({
        type: 'docs.alert', source: id, vendor: src.vendor,
        text: `${alerts.length} new problem(s) in ${src.vendor} docs: ` + alerts.map((a) => `${a.status} ${a.ecosystem ? a.ecosystem + ':' : ''}${a.name} on ${a.page_url}`).join('; '),
        alerts,
      }, { webhook: raw?.webhook ?? undefined });
    }
    return { source: id, pages, references: refs.length, problems: refs.filter((r) => BAD[r.status]).length, alerts, errors };
  }

  async classifyPackage(src, ecosystem, name) {
    const info = await this.registry(ecosystem, name);
    if (info.exists === false) return { status: 'unregistered', detail: `${ecosystem}:${name} does not exist: anyone can publish it` };
    if (info.exists === null) return { status: 'unchecked', detail: info.error ?? 'registry unavailable' };
    const scope = name.startsWith('@') ? name.split('/')[0] : null;
    if (scope && src.official_scopes.includes(scope)) return { status: 'official', detail: `scope ${scope}` };
    if (src.official_maintainers.length) {
      const own = (info.maintainers ?? []).some((m) => src.official_maintainers.includes(m));
      if (own) return { status: 'official', detail: 'published by an official maintainer' };
      if (src.official_scopes.length || src.official_maintainers.length) {
        return { status: 'third_party', detail: `published by ${(info.maintainers ?? []).join(', ') || 'unknown'}, not by the vendor` };
      }
    }
    return { status: 'unverified', detail: 'exists; vendor ownership not configured' };
  }

  findings(id, principal, { all = false } = {}) {
    if (!this.source(id, principal)) throw new HttpError(404, 'source not found');
    const rows = this.db.prepare(`select ref_kind, ecosystem, name, page_url, line, status, detail, first_seen, last_seen from docs_refs where source_id = ?
      ${all ? '' : "and status in ('unregistered','third_party','unregistered_domain','hidden_instruction')"} order by status, name`).all(id);
    return rows.map((r) => ({ ...r, severity: BAD[r.status] ?? 'info' }));
  }

  /** Used by Verdict: is this package cited by some vendor's docs while not belonging to it? */
  packageFindings(ecosystem, name) {
    const rows = this.db.prepare(`select r.status, r.page_url, s.vendor from docs_refs r join docs_sources s on s.id = r.source_id
      where r.ref_kind = 'package' and r.ecosystem = ? and lower(r.name) = lower(?) and r.status in ('unregistered', 'third_party', 'official')`).all(ecosystem, name);
    const out = [];
    const bad = rows.find((r) => r.status === 'third_party' || r.status === 'unregistered');
    if (bad) {
      out.push(finding('packages', 'docs.cited_not_official', 'critical',
        `${bad.vendor}'s documentation tells agents to install ${name}, but it is not published by ${bad.vendor}`, { evidence: bad.page_url, confidence: 0.85, data: { vendor: bad.vendor, page: bad.page_url } }));
    } else if (rows.length) {
      out.push(finding('packages', 'docs.cited_official', 'info', `Cited in ${rows[0].vendor}'s documentation and published by them`, { evidence: rows[0].page_url, confidence: 0.9 }));
    }
    return out;
  }
}
