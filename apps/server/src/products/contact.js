// Atto Contact: is this phone number, email, handle or site really the brand's?
// Brands register and prove their channels (DNS TXT record or a file on their
// domain; a code for phone and email). Agents ask before they show a number or
// send a message. Numbers that appear next to a brand's name on pages the brand
// does not own are recorded as sightings; enough of them flag a likely scam line.

import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { resolveTxt } from 'node:dns/promises';
import { fetchAs, splitHost, parseUrl } from 'atto-verify';
import { HttpError } from '../auth.js';
import { nowIso, json, parse } from '../db.js';

export const KINDS = ['domain', 'phone', 'email', 'whatsapp', 'handle', 'url'];
const sha = (s) => createHash('sha256').update(String(s)).digest('hex');

/** Canonical form of a contact, plus its kind when not given. */
export function normalizeContact(raw, kind) {
  const s = String(raw ?? '').trim();
  if (!s) throw new HttpError(400, 'empty contact');
  if (!kind) {
    if (/^https?:\/\//i.test(s)) kind = 'url';
    else if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s)) kind = 'email';
    else if (/^@[\w.]{1,64}$/.test(s)) kind = 'handle';
    else if (/^\+?[\d\s().\-]{7,}$/.test(s)) kind = 'phone';
    else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(s)) kind = 'domain';
    else throw new HttpError(400, 'could not tell what kind of contact this is; pass kind');
  }
  if (!KINDS.includes(kind)) throw new HttpError(400, `kind must be one of ${KINDS.join(', ')}`);
  let value;
  if (kind === 'phone' || kind === 'whatsapp') {
    const digits = s.replace(/[^\d]/g, '');
    if (digits.length < 7 || digits.length > 15) throw new HttpError(400, 'phone number must have 7–15 digits');
    value = (s.trim().startsWith('+') ? '+' : '') + digits;
  } else if (kind === 'email') value = s.toLowerCase();
  else if (kind === 'domain') value = s.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  else if (kind === 'handle') value = s.toLowerCase().replace(/^@/, '');
  else if (kind === 'url') {
    const u = parseUrl(s);
    if (!u) throw new HttpError(400, 'invalid URL');
    value = u.href.replace(/\/$/, '').toLowerCase();
  }
  return { kind, value };
}

/** Last 10 digits: the same line written with or without country code. */
const phoneKey = (v) => v.replace(/\D/g, '').slice(-10);

const PHONE_RE = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,5}[\s.-]?\d{3,5}/g;
const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;

export class Contact {
  constructor({ db, cfg, notifier, fetchImpl, resolveTxt: rt }) {
    this.db = db;
    this.cfg = cfg;
    this.notifier = notifier;
    this.fetchImpl = fetchImpl;
    this.resolveTxt = rt ?? resolveTxt;
  }

  registerBrand({ name, aliases, domain }, principal) {
    if (!name) throw new HttpError(400, 'name is required');
    const slug = String(name).toLowerCase().normalize('NFKD').replace(/[^\w]+/g, '-').replace(/^-|-$/g, '');
    if (this.db.prepare('select 1 from brands where slug = ?').get(slug)) throw new HttpError(409, `brand ${slug} already registered`);
    const id = 'brd_' + randomBytes(6).toString('hex');
    const al = (Array.isArray(aliases) ? aliases : String(aliases ?? '').split(',')).map((a) => a.trim()).filter(Boolean);
    this.db.prepare('insert into brands(id, name, slug, aliases, owner_key, created_at) values (?, ?, ?, ?, ?, ?)')
      .run(id, name, slug, json(al), principal?.id ?? null, nowIso());
    const out = this.brand(id);
    if (domain) out.channels = [this.addChannel(id, { kind: 'domain', value: domain }, principal)];
    return out;
  }

  brand(id) {
    const b = this.db.prepare('select * from brands where id = ? or slug = ?').get(id, String(id).toLowerCase());
    if (!b) return null;
    const channels = this.db.prepare('select id, kind, value, display, status, method, verified_at from brand_channels where brand_id = ? order by kind, value').all(b.id);
    return { id: b.id, name: b.name, slug: b.slug, aliases: parse(b.aliases, []), created_at: b.created_at, channels };
  }

  #own(brandId, principal) {
    const b = this.db.prepare('select * from brands where id = ?').get(brandId);
    if (!b) throw new HttpError(404, 'brand not found');
    if (principal && !principal.self && b.owner_key && b.owner_key !== principal.id) throw new HttpError(403, 'not your brand');
    return b;
  }

  addChannel(brandId, { kind, value, display }, principal) {
    this.#own(brandId, principal);
    const c = normalizeContact(value, kind);
    const existing = this.db.prepare('select * from brand_channels where kind = ? and value = ?').get(c.kind, c.value);
    if (existing && existing.brand_id !== brandId && existing.status === 'verified') throw new HttpError(409, 'this contact is verified for another brand');
    const id = existing?.id ?? 'chn_' + randomBytes(6).toString('hex');
    const token = 'atto-verification=' + randomBytes(12).toString('hex');
    this.db.prepare(`insert into brand_channels(id, brand_id, kind, value, display, status, token) values (?, ?, ?, ?, ?, 'pending', ?)
      on conflict(kind, value) do update set brand_id = excluded.brand_id, display = excluded.display, status = 'pending', token = excluded.token`)
      .run(id, brandId, c.kind, c.value, display ?? String(value), token);
    return { ...this.channel(id), instructions: this.instructions(c.kind, c.value, token) };
  }

  instructions(kind, value, token) {
    if (kind === 'domain') return `Add a DNS TXT record "${token}" on ${value}, or serve it at https://${value}/.well-known/atto-verification.txt, then call verify.`;
    return `List this ${kind} in https://<your verified domain>/.well-known/atto.json as {"channels":[{"kind":"${kind}","value":"${value}"}]} and call verify, `
      + `or call verify to receive a one-time code${kind === 'email' || kind === 'phone' ? '' : ' (sent through the instance notifier)'} and verify again with {"code"}.`;
  }

  channel(id) {
    const r = this.db.prepare('select id, brand_id, kind, value, display, status, method, verified_at, last_checked from brand_channels where id = ?').get(id);
    return r ?? null;
  }

  #verified(id, method) {
    const at = nowIso();
    this.db.prepare("update brand_channels set status = 'verified', method = ?, verified_at = ?, last_checked = ?, token = null where id = ?").run(method, at, at, id);
    return this.channel(id);
  }

  async verifyChannel(id, { code } = {}, principal) {
    const ch = this.db.prepare('select * from brand_channels where id = ?').get(id);
    if (!ch) throw new HttpError(404, 'channel not found');
    this.#own(ch.brand_id, principal);
    if (ch.status === 'verified') return this.channel(id);
    if (code !== undefined) {
      const want = String(ch.token ?? '').startsWith('code:') ? ch.token.slice(5) : null;
      const got = sha(String(code).trim());
      if (want && want.length === got.length && timingSafeEqual(Buffer.from(want), Buffer.from(got))) return this.#verified(id, 'code');
      throw new HttpError(400, 'wrong or expired code');
    }
    if (ch.kind === 'domain') {
      if (await this.#domainHasToken(ch.value, ch.token)) return this.#verified(id, 'dns_or_wellknown');
      this.db.prepare('update brand_channels set last_checked = ? where id = ?').run(nowIso(), id);
      return { ...this.channel(id), instructions: this.instructions('domain', ch.value, ch.token) };
    }
    const domains = this.db.prepare("select value from brand_channels where brand_id = ? and kind = 'domain' and status = 'verified'").all(ch.brand_id).map((r) => r.value);
    if (ch.kind === 'email' && domains.includes(ch.value.split('@')[1])) return this.#verified(id, 'email_domain');
    if (ch.kind === 'url' || ch.kind === 'domain') {
      const host = parseUrl(ch.value)?.hostname;
      if (host && domains.some((d) => host === d || host.endsWith('.' + d))) return this.#verified(id, 'url_domain');
    }
    for (const d of domains) {
      const listed = await this.#wellKnownChannels(d);
      if (listed.some((c) => { try { const n = normalizeContact(c.value, c.kind ?? ch.kind); return n.kind === ch.kind && n.value === ch.value; } catch { return false; } })) {
        return this.#verified(id, `listed_on_${d}`);
      }
    }
    // Fall back to a one-time code delivered through the notifier.
    const c = String(Math.floor(100000 + Math.random() * 900000));
    this.db.prepare("update brand_channels set status = 'code_sent', token = ?, last_checked = ? where id = ?").run('code:' + sha(c), nowIso(), id);
    const sent = await this.notifier.send({ type: 'contact.code', kind: ch.kind, to: ch.value, code: c, text: `Atto verification code for ${ch.value}: ${c}` });
    return { ...this.channel(id), code_delivery: sent.delivered };
  }

  async #domainHasToken(domain, token) {
    if (!token) return false;
    try {
      const recs = await this.resolveTxt(domain);
      if (recs.some((r) => r.join('').trim() === token)) return true;
    } catch { /* no TXT */ }
    try {
      const p = await fetchAs(`https://${domain}/.well-known/atto-verification.txt`, { identity: 'atto', fetchImpl: this.fetchImpl, allowPrivate: this.cfg.allowPrivate, maxBytes: 4096 });
      return p.status === 200 && p.body.split(/\s+/).includes(token);
    } catch {
      return false;
    }
  }

  async #wellKnownChannels(domain) {
    try {
      const p = await fetchAs(`https://${domain}/.well-known/atto.json`, { identity: 'atto', fetchImpl: this.fetchImpl, allowPrivate: this.cfg.allowPrivate, maxBytes: 65536 });
      if (p.status !== 200) return [];
      const b = JSON.parse(p.body);
      return Array.isArray(b.channels) ? b.channels : [];
    } catch {
      return [];
    }
  }

  #findBrand(name) {
    if (!name) return null;
    const n = String(name).toLowerCase();
    const rows = this.db.prepare('select * from brands').all();
    return rows.find((b) => b.slug === n || b.id === name || b.name.toLowerCase() === n || parse(b.aliases, []).some((a) => a.toLowerCase() === n)) ?? null;
  }

  /** Is this contact official? → official | not_official | suspected_scam | unknown */
  lookup(contact, { kind, brand } = {}) {
    const c = normalizeContact(contact, kind);
    const phone = c.kind === 'phone' || c.kind === 'whatsapp';
    const verified = phone
      ? this.db.prepare("select c.*, b.name as brand_name, b.slug from brand_channels c join brands b on b.id = c.brand_id where c.kind in ('phone','whatsapp') and c.status = 'verified'").all().filter((r) => phoneKey(r.value) === phoneKey(c.value))
      : this.db.prepare("select c.*, b.name as brand_name, b.slug from brand_channels c join brands b on b.id = c.brand_id where c.kind = ? and c.value = ? and c.status = 'verified'").all(c.kind, c.value);
    let byDomain = [];
    if (!verified.length && (c.kind === 'email' || c.kind === 'url')) {
      const host = c.kind === 'email' ? c.value.split('@')[1] : parseUrl(c.value)?.hostname;
      const reg = host ? splitHost(host).registrable : null;
      byDomain = this.db.prepare("select c.*, b.name as brand_name, b.slug from brand_channels c join brands b on b.id = c.brand_id where c.kind = 'domain' and c.status = 'verified' and (c.value = ? or c.value = ?)").all(host, reg);
    }
    const hit = verified[0] ?? byDomain[0];
    const b = this.#findBrand(brand);
    if (hit && (!b || hit.brand_id === b.id)) {
      return { contact: c, status: 'official', brand: { name: hit.brand_name, slug: hit.slug }, verified_at: hit.verified_at, method: hit.method ?? 'domain' };
    }
    const sightings = this.sightings(c);
    const scam = sightings.filter((s) => s.brand_id).reduce((a, s) => a + 1, 0);
    const official = b ? this.db.prepare("select kind, value, display from brand_channels where brand_id = ? and status = 'verified' and kind = ?").all(b.id, c.kind) : [];
    if (scam >= this.cfg.contactScamThreshold) {
      return { contact: c, status: 'suspected_scam', brand: b ? { name: b.name, slug: b.slug } : null, reason: `seen on ${scam} pages next to a brand name it does not belong to`,
        sightings: sightings.slice(0, 10), official_channels: official };
    }
    if (b && (official.length || hit)) {
      return { contact: c, status: 'not_official', brand: { name: b.name, slug: b.slug }, reason: hit ? `belongs to ${hit.brand_name}` : `not one of ${b.name}'s verified ${c.kind} channels`,
        official_channels: official, sightings: sightings.slice(0, 10) };
    }
    return { contact: c, status: 'unknown', brand: b ? { name: b.name, slug: b.slug } : null, sightings: sightings.slice(0, 10), official_channels: official };
  }

  sightings(c) {
    const rows = this.db.prepare('select brand_id, kind, value, display, url, context, first_seen, last_seen, count from contact_sightings where kind = ? order by last_seen desc limit 500').all(c.kind === 'whatsapp' ? 'phone' : c.kind);
    return rows.filter((r) => (c.kind === 'phone' || c.kind === 'whatsapp' ? phoneKey(r.value) === phoneKey(c.value) : r.value === c.value));
  }

  /**
   * Hunt: given a crawled page, record phone numbers and emails that appear next
   * to a registered brand's name on a page the brand does not own.
   */
  observePage(url, text) {
    const host = parseUrl(url)?.hostname;
    if (!host || !text) return 0;
    const brands = this.db.prepare('select * from brands').all();
    if (!brands.length) return 0;
    const lower = text.toLowerCase();
    let n = 0;
    for (const b of brands) {
      const names = [b.name, ...parse(b.aliases, [])].map((x) => x.toLowerCase()).filter((x) => x.length >= 3);
      if (!names.some((x) => lower.includes(x))) continue;
      const domains = this.db.prepare("select value from brand_channels where brand_id = ? and kind = 'domain' and status = 'verified'").all(b.id).map((r) => r.value);
      if (domains.some((d) => host === d || host.endsWith('.' + d))) continue;
      const contacts = [...text.matchAll(PHONE_RE)].map((m) => ({ kind: 'phone', raw: m[0], index: m.index }))
        .concat([...text.matchAll(EMAIL_RE)].map((m) => ({ kind: 'email', raw: m[0], index: m.index })));
      for (const ct of contacts) {
        let c;
        try { c = normalizeContact(ct.raw, ct.kind); } catch { continue; }
        const near = lower.slice(Math.max(0, ct.index - 200), ct.index + 200);
        if (!names.some((x) => near.includes(x))) continue;
        if (this.lookup(c.value, { kind: c.kind }).status === 'official') continue;
        const at = nowIso();
        this.db.prepare(`insert into contact_sightings(brand_id, kind, value, display, url, context, first_seen, last_seen) values (?, ?, ?, ?, ?, ?, ?, ?)
          on conflict(kind, value, url) do update set last_seen = excluded.last_seen, count = count + 1`)
          .run(b.id, c.kind, c.value, ct.raw, url, text.slice(Math.max(0, ct.index - 120), ct.index + 120), at, at);
        n++;
      }
    }
    return n;
  }
}
