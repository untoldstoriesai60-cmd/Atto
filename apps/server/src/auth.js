// API keys, plans, quotas and usage metering. With ATTO_AUTH=none (self-host
// default) every request runs as the "self" principal with no limits.

import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { nowIso } from './db.js';

export class HttpError extends Error {
  constructor(status, message, extra = {}) {
    super(message);
    this.status = status;
    Object.assign(this, extra);
  }
}

const hash = (k) => createHash('sha256').update(k).digest('hex');
const month = () => new Date().toISOString().slice(0, 7);

export class Auth {
  constructor(db, cfg) {
    this.db = db;
    this.cfg = cfg;
    this.windows = new Map(); // key_id → { minute, count } for per-minute rate limits
  }

  createKey({ name = '', plan = 'free', owner = null } = {}) {
    if (!this.cfg.plans[plan]) throw new HttpError(400, `unknown plan ${plan}`);
    const secret = 'atto_' + randomBytes(24).toString('base64url');
    const id = 'key_' + randomBytes(6).toString('hex');
    this.db.prepare('insert into api_keys(id, key_hash, name, plan, owner, created_at) values (?, ?, ?, ?, ?, ?)')
      .run(id, hash(secret), name, plan, owner, nowIso());
    return { id, key: secret, name, plan };
  }

  setPlan(id, plan) {
    if (!this.cfg.plans[plan]) throw new HttpError(400, `unknown plan ${plan}`);
    return this.db.prepare('update api_keys set plan = ? where id = ?').run(plan, id).changes > 0;
  }

  disable(id) {
    return this.db.prepare('update api_keys set disabled = 1 where id = ?').run(id).changes > 0;
  }

  listKeys() {
    return this.db.prepare('select id, name, plan, owner, created_at, disabled from api_keys order by created_at').all();
  }

  /** Resolve the caller. Returns { id, plan, limits, self } or throws 401. */
  authenticate(headers) {
    if (this.cfg.auth === 'none') return { id: 'self', plan: 'self', limits: { quota_month: 0, parity: true, ledger: true, rate_per_min: 0, feed_list: true }, self: true };
    const raw = (headers.authorization ?? '').replace(/^Bearer\s+/i, '') || headers['x-api-key'] || '';
    if (!raw) throw new HttpError(401, 'API key required (Authorization: Bearer <key>)');
    const row = this.db.prepare('select id, plan, disabled from api_keys where key_hash = ?').get(hash(raw));
    if (!row || row.disabled) throw new HttpError(401, 'invalid or disabled API key');
    return { id: row.id, plan: row.plan, limits: this.cfg.plans[row.plan] ?? this.cfg.plans.free, self: false };
  }

  isAdmin(headers) {
    const t = this.cfg.adminToken;
    if (!t) return this.cfg.auth === 'none' && !this.cfg.requireAdminToken;
    const got = (headers.authorization ?? '').replace(/^Bearer\s+/i, '') || headers['x-admin-token'] || '';
    const a = Buffer.from(String(got));
    const b = Buffer.from(t);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  /** Refuse the call if the caller is over its per-minute rate or monthly quota. */
  check(principal, units = 1) {
    if (principal.self) return;
    const { quota_month: quota, rate_per_min: rate } = principal.limits;
    if (rate) {
      const minute = Math.floor(Date.now() / 60000);
      const w = this.windows.get(principal.id);
      if (!w || w.minute !== minute) this.windows.set(principal.id, { minute, count: units });
      else if ((w.count += units) > rate) throw new HttpError(429, `rate limit of ${rate}/min exceeded`, { retryAfter: 60 - (Math.floor(Date.now() / 1000) % 60) });
    }
    if (quota) {
      const used = this.db.prepare('select coalesce(sum(count), 0) as n from usage where key_id = ? and month = ?').get(principal.id, month()).n;
      if (used + units > quota) throw new HttpError(429, `monthly quota of ${quota} exceeded for plan ${principal.plan}`);
    }
  }

  /** Record usage of a call that succeeded. */
  count(principal, kind = 'verdict', units = 1) {
    if (principal.self || units <= 0) return;
    this.db.prepare(`insert into usage(key_id, month, kind, count) values (?, ?, ?, ?)
      on conflict(key_id, month, kind) do update set count = count + excluded.count`).run(principal.id, month(), kind, units);
  }

  /** check + count (for extra units inside a call, e.g. a batch). */
  meter(principal, kind = 'verdict', units = 1) {
    this.check(principal, units);
    this.count(principal, kind, units);
  }

  usage(principal) {
    const m = month();
    const rows = this.db.prepare('select kind, count from usage where key_id = ? and month = ?').all(principal.id, m);
    const total = rows.reduce((a, r) => a + r.count, 0);
    return { key: principal.id, plan: principal.plan, month: m, total, quota_month: principal.limits.quota_month || null, by_kind: Object.fromEntries(rows.map((r) => [r.kind, r.count])) };
  }
}
