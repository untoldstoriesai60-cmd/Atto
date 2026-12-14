// The shared base: every verdict, observation and relation that the products read.
// Nodes are addressed by strings ("url:https://…", "domain:example.com",
// "pkg:npm:left-pad", "brand:acme", "contact:phone:+18330000000"), edges link them.

import { splitHost, parseUrl, canonicalize } from 'atto-verify';
import { nowIso, json, parse } from './db.js';

export function canonicalTarget(kind, value) {
  if (kind === 'url') return canonicalize(value)?.canonical ?? value;
  if (kind === 'package') return value.toLowerCase();
  return String(value).toLowerCase();
}

export function domainOf(url) {
  const u = parseUrl(url);
  return u ? splitHost(u.hostname).registrable : null;
}

export class Graph {
  constructor(db) {
    this.db = db;
    this.q = {
      getTarget: db.prepare('select * from targets where kind = ? and value = ?'),
      insTarget: db.prepare('insert into targets(kind, value, first_seen) values (?, ?, ?) on conflict(kind, value) do nothing'),
      updTarget: db.prepare(`update targets set verdict = ?, score = ?, confidence = ?, verdict_json = ?, last_checked = ?, checks = checks + 1,
        parity_checked = coalesce(?, parity_checked) where kind = ? and value = ?`),
      insObs: db.prepare('insert into observations(target_id, at, identity, status, content_sha256, verdict, finding_ids) values (?, ?, ?, ?, ?, ?, ?)'),
      history: db.prepare('select at, identity, status, content_sha256, verdict, finding_ids from observations where target_id = ? order by at desc limit ?'),
      seeDomain: db.prepare(`insert into domains(name, first_seen, last_seen) values (?, ?, ?)
        on conflict(name) do update set last_seen = excluded.last_seen`),
      getDomain: db.prepare('select * from domains where name = ?'),
      updRdap: db.prepare('update domains set registered = ?, transferred = ?, registrar = ?, rdap_checked = ? where name = ?'),
      edge: db.prepare(`insert into edges(src, dst, kind, first_seen, last_seen) values (?, ?, ?, ?, ?)
        on conflict(src, dst, kind) do update set last_seen = excluded.last_seen`),
      out: db.prepare('select dst, kind, first_seen, last_seen from edges where src = ? order by last_seen desc limit ?'),
      in: db.prepare('select src, kind, first_seen, last_seen from edges where dst = ? order by last_seen desc limit ?'),
    };
  }

  target(kind, value) {
    const v = canonicalTarget(kind, value);
    const row = this.q.getTarget.get(kind, v);
    return row ? { ...row, verdict_json: parse(row.verdict_json) } : null;
  }

  /** Store a fresh verdict for a target and one observation in its history. */
  record(kind, value, verdict, { identity = 'atto', status = null, contentSha256 = null, parity = false } = {}) {
    const v = canonicalTarget(kind, value);
    const at = nowIso();
    this.q.insTarget.run(kind, v, at);
    this.q.updTarget.run(verdict.verdict, verdict.score, verdict.confidence, json(verdict), at, parity ? at : null, kind, v);
    const row = this.q.getTarget.get(kind, v);
    const ids = [...new Set((verdict.findings ?? []).filter((f) => f.severity !== 'info').map((f) => f.id))];
    this.q.insObs.run(row.id, at, identity, status, contentSha256, verdict.verdict, ids.join(','));
    if (kind === 'url') {
      const d = domainOf(v);
      if (d) {
        this.seeDomain(d);
        this.link(`url:${v}`, `domain:${d}`, 'on_domain');
      }
    }
    return row;
  }

  history(kind, value, limit = 20) {
    const row = this.q.getTarget.get(kind, canonicalTarget(kind, value));
    return row ? this.q.history.all(row.id, limit) : [];
  }

  seeDomain(name) {
    const at = nowIso();
    this.q.seeDomain.run(name, at, at);
  }

  domain(name) {
    return this.q.getDomain.get(name) ?? null;
  }

  recordRdap(name, rdap) {
    if (!rdap?.found) return;
    this.seeDomain(name);
    this.q.updRdap.run(rdap.registered ?? null, rdap.transferred ?? null, rdap.registrar ?? null, nowIso(), name);
  }

  link(src, dst, kind) {
    const at = nowIso();
    this.q.edge.run(src, dst, kind, at, at);
  }

  neighbours(node, { direction = 'out', limit = 50 } = {}) {
    return direction === 'out' ? this.q.out.all(node, limit) : this.q.in.all(node, limit);
  }

  stats() {
    const n = (sql) => this.db.prepare(sql).get().n;
    return {
      targets: n('select count(*) as n from targets'),
      observations: n('select count(*) as n from observations'),
      domains: n('select count(*) as n from domains'),
      edges: n('select count(*) as n from edges'),
      malicious: n("select count(*) as n from targets where verdict = 'malicious'"),
      suspicious: n("select count(*) as n from targets where verdict = 'suspicious'"),
    };
  }
}

export { json, parse };
