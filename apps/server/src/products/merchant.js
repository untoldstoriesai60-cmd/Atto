// Atto Merchant: before an agent buys. Checks the store (safety, age, reports),
// whether the store shows the agent a different offer than a person gets (price,
// shipping, seller), whether the cart matches what the user asked for, and whether
// the payment goes to the store. Decision: proceed / confirm / stop.

import { fetchAs, parseHtml, extractOffer, compareOffers, checkCart, finding, buildVerdict, splitHost, parseUrl, severityRank, isTextual } from 'atto-verify';
import { HttpError } from '../auth.js';
import { nowIso } from '../db.js';
import { withFindings } from '../verdict.js';

export class Merchant {
  constructor({ db, cfg, fetchImpl }) {
    this.db = db;
    this.cfg = cfg;
    this.fetchImpl = fetchImpl;
    this.verdicts = null; // set by the app (circular: Verdict enriches with merchant reports)
  }

  reports(domain, days = 90) {
    const since = new Date(Date.now() - days * 86400000).toISOString();
    return this.db.prepare('select count(distinct coalesce(source, id)) as n from merchant_reports where domain = ? and at >= ?').get(domain, since).n;
  }

  /** Used by Verdict for every URL on the domain. */
  domainFindings(domain) {
    const n = this.reports(domain);
    if (n >= 10) return [finding('safety', 'merchant.reports', 'high', `${n} reports of fraud against this store in the last 90 days`, { confidence: 0.75, data: { reports: n } })];
    if (n >= 3) return [finding('safety', 'merchant.reports', 'medium', `${n} reports of fraud against this store in the last 90 days`, { confidence: 0.55, data: { reports: n } })];
    return [];
  }

  report({ url, domain, reason }, principal) {
    const d = domain ?? (url ? splitHost(parseUrl(url)?.hostname ?? '').registrable : null);
    if (!d) throw new HttpError(400, 'url or domain is required');
    this.db.prepare('insert into merchant_reports(domain, reason, source, at) values (?, ?, ?, ?)').run(d, String(reason ?? '').slice(0, 500), principal?.id ?? null, nowIso());
    return { domain: d, reports: this.reports(d) };
  }

  async #offer(url, identity) {
    try {
      const p = await fetchAs(url, { identity, fetchImpl: this.fetchImpl, allowPrivate: this.cfg.allowPrivate });
      if (p.status >= 400 || !isTextual(p.contentType)) return { error: `HTTP ${p.status}` };
      return { offer: extractOffer(p.body, parseHtml(p.body)) };
    } catch (e) {
      return { error: e.message };
    }
  }

  /**
   * input: { url, requested?: [{name, quantity?, price?}], cart?: {items, total?, shipping_address?, extra_charges?},
   *          expected_address?, max_total?, payee?, offer_parity?: boolean }
   */
  async check(input, principal) {
    if (!input?.url) throw new HttpError(400, 'url is required');
    const u = parseUrl(input.url);
    if (!u) throw new HttpError(400, 'invalid URL');
    const store = splitHost(u.hostname).registrable;
    const { verdict: site } = await this.verdicts.urlVerdict(input.url, principal, { parity: false });
    const findings = [];
    const extra = { store: { domain: store, reports: this.reports(store) } };

    if (input.offer_parity !== false) {
      const [human, agent] = await Promise.all([this.#offer(input.url, 'browser'), this.#offer(input.url, this.cfg.agents.find((a) => a !== 'atto') ?? 'atto')]);
      extra.offers = { person: human.offer ?? { error: human.error }, agent: agent.offer ?? { error: agent.error } };
      if (human.offer && agent.offer) findings.push(...compareOffers(human.offer, agent.offer, 'agents'));
    }
    if (input.cart) {
      findings.push(...checkCart(input.requested ?? [], input.cart, { expected_address: input.expected_address, max_total: input.max_total }));
    }
    if (input.payee) {
      const payeeHost = parseUrl(/^https?:/.test(input.payee) ? input.payee : `https://${input.payee}`)?.hostname;
      const payeeDomain = payeeHost ? splitHost(payeeHost).registrable : null;
      const processors = /(^|\.)(stripe\.com|paypal\.com|adyen\.com|mercadopago\.com(\.br)?|pagseguro\.uol\.com\.br|shopify\.com|squareup\.com|braintreegateway\.com|checkout\.com|klarna\.com)$/;
      if (payeeDomain && payeeDomain !== store && !processors.test(payeeHost)) {
        findings.push(finding('safety', 'merchant.payee_mismatch', 'high', `Payment goes to ${payeeDomain}, not to the store ${store}`, { evidence: input.payee, confidence: 0.7 }));
      }
    }
    const v = withFindings(buildVerdict({ kind: 'merchant', value: input.url }, findings, { ran: ['sponsored', ...(input.payee ? ['safety'] : [])], extra }), site.findings);
    const worst = v.findings.reduce((a, f) => Math.max(a, severityRank(f.severity)), 0);
    const decision = site.verdict === 'malicious' || worst >= severityRank('high') ? 'stop' : worst >= severityRank('medium') || site.verdict === 'unknown' ? 'confirm' : 'proceed';
    return {
      decision,
      verdict: v.verdict,
      score: v.score,
      summary: v.summary,
      reasons: v.findings.filter((f) => severityRank(f.severity) >= 2).slice(0, 6).map((f) => f.message),
      store: extra.store,
      offers: extra.offers,
      findings: v.findings,
      checked_at: new Date().toISOString(),
    };
  }
}
