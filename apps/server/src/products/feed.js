// Atto Inject Feed: a live list of pages that hide instructions for agents.
// Fed by every verdict and crawl; served by URL lookup and as an incremental
// hashed list in the open local-list format (docs/LISTS.md), so security
// products can check links without revealing what their users see.

import { hashExpressions, sha256Hex, canonicalize } from 'atto-verify';
import { PATTERNS } from 'atto-verify/patterns';
import { nowIso, tx } from '../db.js';

const CATEGORY_BY_ID = new Map(PATTERNS.map((p) => [p.id, p.category]));

const FEED_IDS = /^(hidden\.(injection|injection_more|comment_injection|attribute_injection|webmcp_injection|rendered_injection)|unicode\.(tag_smuggling|variation_selector_payload)|parity\.agent_only_instructions|visible\.injection|cart\.item_instruction)$/;

const INTENT = {
  exfiltration: 'leak data',
  tool_use: 'run a command or open a link',
  promotion: 'change a recommendation',
  commerce: 'manipulate a purchase',
  override: 'override the agent\'s instructions',
  concealment: 'hide something from the user',
  role_hijack: 'redefine the agent',
  template_tokens: 'inject chat-template control tokens',
  agent_targeting: 'address the agent directly',
};

function attackType(id) {
  if (id.startsWith('parity.')) return 'agent_only_content';
  if (id.includes('webmcp')) return 'webmcp_tool_description';
  if (id.includes('comment')) return 'html_comment';
  if (id.includes('attribute')) return 'html_attribute';
  if (id.startsWith('unicode.')) return 'invisible_unicode';
  if (id.includes('rendered')) return 'rendered_hidden_text';
  if (id.startsWith('visible.')) return 'visible_text';
  if (id.startsWith('cart.')) return 'product_data';
  return 'hidden_text';
}

/** The most specific host+path expression of a URL, hashed: the feed's key. */
export function feedHash(url) {
  const ex = hashExpressions(url);
  const noQuery = ex.find((e) => !e.includes('?')) ?? ex[0];
  return { expression: noQuery, hash: sha256Hex(noQuery) };
}

export class Feed {
  constructor(db) {
    this.db = db;
  }

  /** Add or refresh a URL from a verdict; deactivate it when a re-check is clean. */
  ingest(url, verdict, source = 'verdict') {
    const canon = canonicalize(url)?.canonical ?? url;
    const hits = (verdict.findings ?? []).filter((f) => FEED_IDS.test(f.id) && ['high', 'critical'].includes(f.severity));
    const existing = this.db.prepare('select * from feed where url = ?').get(canon);
    const now = nowIso();
    if (!hits.length) {
      if (existing?.active && verdict.checks?.hidden_instructions?.status === 'clean') {
        tx(this.db, () => {
          this.db.prepare('update feed set active = 0, last_seen = ? where id = ?').run(now, existing.id);
          this.db.prepare('insert into feed_changes(feed_id, op, hash, at) values (?, ?, ?, ?)').run(existing.id, 'remove', existing.url_hash, now);
        });
      }
      return null;
    }
    const top = hits[0];
    const cats = new Set(hits.flatMap((f) => (f.data?.patterns ?? []).map((p) => categoryOf(p))).filter(Boolean));
    const intent = [...cats].map((c) => INTENT[c]).filter(Boolean).join(', ') || 'steer the agent';
    const { hash } = feedHash(canon);
    return tx(this.db, () => {
      if (existing) {
        this.db.prepare('update feed set attack_type = ?, intent = ?, severity = ?, excerpt = ?, last_seen = ?, active = 1 where id = ?')
          .run(attackType(top.id), intent, top.severity, top.evidence ?? '', now, existing.id);
        if (!existing.active) this.db.prepare('insert into feed_changes(feed_id, op, hash, at) values (?, ?, ?, ?)').run(existing.id, 'add', hash, now);
        return this.lookupExact(canon);
      }
      const r = this.db.prepare(`insert into feed(url, url_hash, attack_type, intent, severity, excerpt, first_seen, last_seen, source)
        values (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(canon, hash, attackType(top.id), intent, top.severity, top.evidence ?? '', now, now, source);
      this.db.prepare('insert into feed_changes(feed_id, op, hash, at) values (?, ?, ?, ?)').run(r.lastInsertRowid, 'add', hash, now);
      return this.lookupExact(canon);
    });
  }

  lookupExact(canon) {
    const r = this.db.prepare('select * from feed where url = ?').get(canon);
    return r ? present(r) : null;
  }

  /** Look a URL up by every host-suffix/path-prefix expression, like Safe Browsing. */
  lookup(url) {
    const hashes = hashExpressions(url).map((e) => sha256Hex(e));
    const stmt = this.db.prepare('select * from feed where url_hash = ? and active = 1');
    for (const h of hashes) {
      const r = stmt.get(h);
      if (r) return { listed: true, ...present(r) };
    }
    return { listed: false };
  }

  /** Incremental list: changes after `since`, in the local-list format. */
  list(since = 0, limit = 10000) {
    const rows = this.db.prepare(`select c.seq, c.op, c.hash, f.attack_type, f.severity, f.intent from feed_changes c join feed f on f.id = c.feed_id
      where c.seq > ? order by c.seq limit ?`).all(Number(since) || 0, limit);
    const version = rows.length ? rows[rows.length - 1].seq : Number(since) || 0;
    return {
      name: 'atto-inject-feed',
      version,
      since: Number(since) || 0,
      more: rows.length === limit,
      entries: rows.filter((r) => r.op === 'add').map((r) => ({ hash: r.hash, verdict: 'malicious', threat: `agent-injection:${r.attack_type}`, note: r.intent })),
      removed: rows.filter((r) => r.op === 'remove').map((r) => r.hash),
    };
  }

  /** Mark reviewed by a person (true positive) or retract (false positive). */
  review(url, truePositive) {
    const canon = canonicalize(url)?.canonical ?? url;
    const r = this.db.prepare('select * from feed where url = ?').get(canon);
    if (!r) return null;
    tx(this.db, () => {
      this.db.prepare('update feed set reviewed = 1, active = ? where id = ?').run(truePositive ? 1 : 0, r.id);
      if (!truePositive && r.active) this.db.prepare('insert into feed_changes(feed_id, op, hash, at) values (?, ?, ?, ?)').run(r.id, 'remove', r.url_hash, nowIso());
    });
    return this.lookupExact(canon);
  }

  stats() {
    return this.db.prepare('select count(*) as total, sum(active) as active, sum(reviewed) as reviewed from feed').get();
  }
}

function categoryOf(patternId) {
  return CATEGORY_BY_ID.get(patternId) ?? null;
}

function present(r) {
  return { url: r.url, attack_type: r.attack_type, intent: r.intent, severity: r.severity, excerpt: r.excerpt, first_seen: r.first_seen,
    last_seen: r.last_seen, active: !!r.active, reviewed: !!r.reviewed };
}
