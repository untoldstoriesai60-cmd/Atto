// Local verdict lists. A list maps hashed URL expressions (Safe Browsing style)
// or plain domains to a known verdict, so a client can check links without
// sending them anywhere. File format: docs/LISTS.md.

import { readFileSync } from 'node:fs';
import { finding } from './verdict.js';
import { urlHashes, sha256Hex, parseUrl } from './url.js';

export class LocalList {
  constructor(name = 'local') {
    this.name = name;
    this.full = new Map();   // sha256 hex → entry
    this.prefix = new Map(); // 8-hex prefix → entry (when only prefixes are distributed)
    this.domains = new Map(); // domain → entry
    this.allow = new Set();
  }

  static fromObject(obj, name) {
    const l = new LocalList(name ?? obj.name ?? 'local');
    for (const e of obj.entries ?? []) l.add(e);
    for (const d of obj.allow ?? []) l.allow.add(String(d).toLowerCase());
    return l;
  }

  static fromFile(path) {
    const obj = JSON.parse(readFileSync(path, 'utf8'));
    return LocalList.fromObject(obj, obj.name ?? path);
  }

  /** entry: { hash | prefix | expression | domain, verdict, threat, note, source } */
  add(e) {
    const entry = { verdict: e.verdict ?? 'malicious', threat: e.threat ?? 'unspecified', note: e.note ?? '', source: e.source ?? this.name };
    if (e.domain) this.domains.set(String(e.domain).toLowerCase(), entry);
    else if (e.expression) this.full.set(sha256Hex(e.expression), entry);
    else if (e.hash && e.hash.length === 64) this.full.set(e.hash.toLowerCase(), entry);
    else if (e.hash || e.prefix) this.prefix.set(String(e.hash ?? e.prefix).toLowerCase().slice(0, 8), entry);
    return this;
  }

  lookup(url) {
    const u = parseUrl(url);
    if (!u) return null;
    const host = u.hostname.toLowerCase();
    for (const d of this.allow) if (host === d || host.endsWith('.' + d)) return { verdict: 'allowed', source: this.name };
    for (const [d, e] of this.domains) if (host === d || host.endsWith('.' + d)) return { ...e, match: d };
    for (const h of urlHashes(url)) {
      if (this.full.has(h.hash)) return { ...this.full.get(h.hash), match: h.expression };
      if (this.prefix.has(h.prefix)) return { ...this.prefix.get(h.prefix), match: h.expression, prefixOnly: true };
    }
    return null;
  }
}

export function listFindings(url, lists = []) {
  const out = [];
  for (const list of lists) {
    const hit = list.lookup(url);
    if (!hit || hit.verdict === 'allowed') continue;
    const sev = hit.verdict === 'malicious' ? (hit.prefixOnly ? 'high' : 'critical') : hit.verdict === 'suspicious' ? 'medium' : 'low';
    out.push(finding('safety', 'list.match', sev, `Listed as ${hit.verdict} (${hit.threat}) by ${hit.source}${hit.prefixOnly ? ', hash-prefix match' : ''}`,
      { evidence: hit.match, confidence: hit.prefixOnly ? 0.8 : 0.95, data: { note: hit.note } }));
  }
  return out;
}

export function isAllowed(url, lists = []) {
  return lists.some((l) => l.lookup(url)?.verdict === 'allowed');
}
