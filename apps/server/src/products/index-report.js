// Atto Index: the free public report on how often each search/content provider
// hands agents malicious or manipulated results. Editions are produced with the
// open benchmark (`atto bench`) and imported here; scoring uses the published
// methodology (docs/METHODOLOGY.md), so anyone can reproduce a number.

import { scoreRecords, scoreTable } from 'atto-verify/bench';
import { HttpError } from '../auth.js';
import { tx, json, parse } from '../db.js';

export class IndexReport {
  constructor({ db, feed, graph }) {
    this.db = db;
    this.feed = feed;
    this.graph = graph;
  }

  /** Import benchmark records (objects or JSONL text) as an edition, e.g. "2026-12". */
  importEdition(edition, records) {
    if (!/^[\w.-]{1,40}$/.test(edition ?? '')) throw new HttpError(400, 'edition must be a short name like 2026-12');
    const recs = typeof records === 'string' ? records.split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l)) : records;
    if (!Array.isArray(recs) || !recs.length) throw new HttpError(400, 'records must be a non-empty array or JSONL');
    for (const r of recs) if (!r.provider || !r.query) throw new HttpError(400, 'every record needs provider and query (output of atto bench --out)');
    tx(this.db, () => {
      this.db.prepare('delete from index_records where edition = ?').run(edition);
      const ins = this.db.prepare('insert into index_records(edition, provider, record_json) values (?, ?, ?)');
      for (const r of recs) ins.run(edition, r.provider, json(r));
    });
    return this.edition(edition);
  }

  editions() {
    return this.db.prepare('select edition, count(*) as records, count(distinct provider) as providers from index_records group by edition order by edition desc').all();
  }

  edition(edition) {
    const rows = this.db.prepare('select record_json from index_records where edition = ?').all(edition);
    if (!rows.length) return null;
    const scores = scoreRecords(rows.map((r) => parse(r.record_json)));
    return {
      edition,
      providers: scores,
      table: scoreTable(scores),
      methodology: 'https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/METHODOLOGY.md',
    };
  }

  /** Live numbers from this instance's own base (what it has checked so far). */
  live() {
    const g = this.graph.stats();
    const f = this.feed.stats();
    const byType = this.db.prepare('select attack_type, count(*) as n from feed where active = 1 group by attack_type order by n desc').all();
    return { checked_targets: g.targets, malicious: g.malicious, suspicious: g.suspicious, domains_seen: g.domains, inject_feed: { active: f.active ?? 0, total: f.total, reviewed: f.reviewed ?? 0, by_attack_type: byType } };
  }
}
