// Atto Ledger: signed, append-only record of what an agent read and the verdict it
// got. Entries form a hash chain (each includes the previous entry's hash) and each
// entry hash is signed with the instance key, so history cannot be rewritten
// without detection. Anyone verifies with `atto receipt verify` and the public key.

import { entryHash, verifyChain, sha256 } from 'atto-verify';
import { nowIso, tx, json, parse } from '../db.js';

export class Ledger {
  constructor(db, signer, cfg) {
    this.db = db;
    this.signer = signer;
    this.cfg = cfg;
  }

  /**
   * Append a receipt.
   * @param {object} receipt  { url?, package?, action, decision, verdict, score, reasons, checked_at, content_sha256?, agent?, ... }
   * @param {{content?: string, retainDays?: number, keyId?: string}} opts
   */
  append(receipt, opts = {}) {
    return tx(this.db, () => {
      const last = this.db.prepare('select seq, entry_hash from ledger order by seq desc limit 1').get();
      const seq = (last?.seq ?? 0) + 1;
      const body = { seq, prev_hash: last?.entry_hash ?? null, created_at: nowIso(), receipt: clean(receipt) };
      if (opts.content !== undefined && !body.receipt.content_sha256) body.receipt.content_sha256 = sha256(opts.content);
      const entry_hash = entryHash(body);
      const { kid, signature } = this.signer.sign({ entry_hash });
      const retainDays = opts.retainDays ?? this.cfg.ledgerDefaultRetentionDays;
      const retain_until = retainDays ? new Date(Date.now() + retainDays * 86400000).toISOString() : null;
      const keep = opts.content !== undefined && (opts.storeContent ?? this.cfg.ledgerStoreContent);
      this.db.prepare(`insert into ledger(seq, prev_hash, created_at, receipt_json, entry_hash, signature, kid, key_id, retain_until, content)
        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(seq, body.prev_hash, body.created_at, json(body.receipt), entry_hash, signature, kid,
        opts.keyId ?? null, retain_until, keep ? Buffer.from(opts.content) : null);
      return { ...body, entry_hash, signature, kid };
    });
  }

  #row(r, withContent = false) {
    if (!r) return null;
    const e = { seq: r.seq, prev_hash: r.prev_hash, created_at: r.created_at, receipt: parse(r.receipt_json), entry_hash: r.entry_hash, signature: r.signature, kid: r.kid };
    if (withContent && r.content) e.content = Buffer.from(r.content).toString('utf8');
    return e;
  }

  get(seq, { keyId, withContent = false } = {}) {
    const r = this.db.prepare('select * from ledger where seq = ?').get(Number(seq));
    if (!r || (keyId && r.key_id && r.key_id !== keyId)) return null;
    return this.#row(r, withContent);
  }

  /** Query receipts: by time range, URL, key. */
  list({ from, to, url, keyId, limit = 100, after = 0 } = {}) {
    const where = ['seq > ?'];
    const args = [Number(after)];
    if (from) { where.push('created_at >= ?'); args.push(from); }
    if (to) { where.push('created_at <= ?'); args.push(to); }
    if (keyId) { where.push('key_id = ?'); args.push(keyId); }
    if (url) { where.push("json_extract(receipt_json, '$.url') = ?"); args.push(url); }
    args.push(Math.min(Number(limit) || 100, 1000));
    return this.db.prepare(`select * from ledger where ${where.join(' and ')} order by seq limit ?`).all(...args).map((r) => this.#row(r));
  }

  /** Verify the whole chain (or a range) with the published keys. */
  verify({ from = 1, to } = {}) {
    const rows = this.db.prepare('select * from ledger where seq >= ? and seq <= ? order by seq').all(Number(from), Number(to ?? Number.MAX_SAFE_INTEGER));
    return verifyChain(rows.map((r) => this.#row(r)), this.signer.jwks());
  }

  head() {
    const r = this.db.prepare('select seq, entry_hash, created_at from ledger order by seq desc limit 1').get();
    return r ?? { seq: 0, entry_hash: null };
  }

  /** Audit report for a period: counts by decision, blocked items, chain status. */
  report({ from, to, keyId } = {}) {
    const entries = this.list({ from, to, keyId, limit: 1000 });
    const byDecision = {};
    for (const e of entries) byDecision[e.receipt.decision ?? 'none'] = (byDecision[e.receipt.decision ?? 'none'] ?? 0) + 1;
    const chain = this.verify();
    const blocked = entries.filter((e) => ['block', 'confirm'].includes(e.receipt.decision)).slice(0, 50);
    const markdown = [
      `# Atto Ledger report`,
      ``,
      `Period: ${from ?? 'start'} → ${to ?? 'now'} · ${entries.length} receipts · chain ${chain.valid ? 'valid' : 'INVALID'} (head ${chain.head ?? '—'})`,
      ``,
      `| Decision | Count |`, `|---|---|`,
      ...Object.entries(byDecision).map(([k, v]) => `| ${k} | ${v} |`),
      ``,
      `## Blocked or held for confirmation`,
      ...blocked.map((e) => `- #${e.seq} ${e.created_at} ${e.receipt.action ?? ''} ${e.receipt.url ?? e.receipt.package ?? ''}: **${e.receipt.decision}** — ${(e.receipt.reasons ?? []).join('; ')}`),
      ``,
      `Verify offline: \`atto receipt verify receipts.json --keys <instance>/.well-known/atto-keys.json\``,
    ].join('\n');
    return { from: from ?? null, to: to ?? null, count: entries.length, by_decision: byDecision, chain, blocked, markdown };
  }

  /** Drop stored page copies past their retention date. Hashes stay, so the chain is intact. */
  purgeExpired() {
    return this.db.prepare('update ledger set content = null where content is not null and retain_until is not null and retain_until < ?').run(nowIso()).changes;
  }
}

function clean(o) {
  return JSON.parse(JSON.stringify(o ?? {}));
}
