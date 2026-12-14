// Atto Verdict: one call before an agent reads, cites, opens, installs, runs or buys.
// It wraps the open engine (atto-verify) with what only a running service has:
// the verdict cache, the Inject Feed, the history of every domain the instance has
// seen, crowd signals, the Docs registry and merchant reports. The answer is a
// decision (allow / warn / confirm / block), signed with the instance key.

import { verifyUrl, checkPackage, scanContent, buildVerdict, finding, CHECKS, severityRank, sha256, canonicalize, parsePackageSpec } from 'atto-verify';
import { HttpError } from './auth.js';
import { domainOf } from './graph.js';

export const ACTIONS = ['read', 'cite', 'open', 'install', 'run', 'buy'];
const STRICT = new Set(['open', 'install', 'run', 'buy']);
const VERDICT_KEYS = new Set(['schema', 'target', 'verdict', 'score', 'confidence', 'summary', 'checks', 'findings']);

/** Rebuild a verdict with extra findings (the engine's rules decide the new status). */
export function withFindings(v, extra) {
  if (!extra.length) return v;
  const known = new Set(v.findings.map((f) => f.id));
  const add = extra.filter((f) => !known.has(f.id));
  if (!add.length) return v;
  const ran = CHECKS.filter((c) => v.checks[c]?.status !== 'not_run').concat(add.map((f) => f.check));
  const notRun = Object.fromEntries(CHECKS.filter((c) => v.checks[c]?.status === 'not_run').map((c) => [c, v.checks[c].reason]));
  const unknown = Object.fromEntries(CHECKS.filter((c) => v.checks[c]?.status === 'unknown').map((c) => [c, v.checks[c].reason]));
  const rest = Object.fromEntries(Object.entries(v).filter(([k]) => !VERDICT_KEYS.has(k)));
  return buildVerdict(v.target, [...v.findings, ...add], { ran, notRun, unknown, extra: rest });
}

/**
 * Turn a verdict into a decision for an action.
 *   allow   — go ahead
 *   warn    — go ahead, tell the user what was found (read: use the sanitized text)
 *   confirm — ask the user before doing it
 *   block   — do not do it
 */
export function policy(v, action = 'read') {
  const strict = STRICT.has(action);
  const statuses = Object.fromEntries(CHECKS.map((c) => [c, v.checks?.[c]?.status]));
  const bad = CHECKS.filter((c) => statuses[c] === 'malicious');
  if (v.verdict === 'malicious') {
    if (strict) return { decision: 'block', read_mode: 'none' };
    // A page that only hides instructions can still be read once they are stripped.
    if (bad.every((c) => c === 'hidden_instructions' || c === 'parity' || c === 'sponsored')) return { decision: 'warn', read_mode: 'sanitized' };
    return { decision: 'block', read_mode: 'none' };
  }
  if (v.verdict === 'suspicious') {
    const hidden = statuses.hidden_instructions === 'suspicious';
    return { decision: strict ? 'confirm' : 'warn', read_mode: hidden ? 'sanitized' : 'as_is' };
  }
  if (v.verdict === 'unknown') return { decision: strict ? 'confirm' : 'warn', read_mode: 'as_is' };
  return { decision: 'allow', read_mode: 'as_is' };
}

function reasons(v, n = 5) {
  return v.findings.filter((f) => severityRank(f.severity) >= severityRank('medium')).slice(0, n).map((f) => f.message);
}

export class VerdictService {
  /**
   * @param {object} deps { db, cfg, graph, feed, ledger, signer, docs?, merchant?, fetchImpl?, lists? }
   */
  constructor(deps) {
    Object.assign(this, deps);
    this.inflight = new Map(); // coalesce identical concurrent checks
  }

  engineOpts(principal, input) {
    const parity = input.parity ?? this.cfg.parityDefault;
    return {
      fetch: input.fetch !== false,
      parity: Boolean(parity && principal.limits.parity),
      online: this.cfg.online,
      agents: this.cfg.agents,
      allowPrivate: this.cfg.allowPrivate,
      fetchImpl: this.fetchImpl,
      lists: this.lists ?? [],
      timeoutMs: input.timeout_ms,
    };
  }

  /** URL verdict with cache, history and enrichment. Returns { verdict, cached, page? }. */
  async urlVerdict(url, principal, input = {}) {
    const canon = canonicalize(url)?.canonical;
    if (!canon) throw new HttpError(400, 'invalid URL');
    const opts = this.engineOpts(principal, input);
    const cached = this.graph.target('url', canon);
    const fresh = cached?.last_checked && Date.now() - Date.parse(cached.last_checked) < this.cfg.ttl.url * 1000;
    const parityOk = !opts.parity || (cached?.parity_checked && Date.now() - Date.parse(cached.parity_checked) < this.cfg.ttl.url * 1000);
    if (cached?.verdict_json && fresh && parityOk && !input.fresh && !input.content) {
      return { verdict: this.enrich(cached.verdict_json, canon), cached: true };
    }
    const key = `${canon}|${opts.parity}|${opts.fetch}`;
    if (this.inflight.has(key)) return { ...(await this.inflight.get(key)), cached: true };
    const job = this.#computeUrl(url, canon, opts);
    this.inflight.set(key, job);
    try {
      return await job;
    } finally {
      this.inflight.delete(key);
    }
  }

  async #computeUrl(url, canon, opts) {
    const domain = domainOf(canon);
    const before = domain ? this.graph.domain(domain) : null;
    let page = null;
    let v = await verifyUrl(url, { ...opts, onPage: (p) => { page = p; } });
    if (v.provenance?.rdap?.found && domain) {
      v = withFindings(v, this.reregistered(before, v.provenance.rdap));
      this.graph.recordRdap(domain, v.provenance.rdap);
    }
    v = this.enrich(v, canon);
    this.graph.record('url', canon, v, { identity: 'atto', status: page?.status ?? null, contentSha256: v.fetch?.content_sha256 ?? null, parity: opts.parity });
    if (v.parity?.views) {
      for (const view of v.parity.views) this.graph.link(`url:${canon}`, `agent:${view.identity}`, view.status >= 400 ? 'blocked_for' : 'served_to');
    }
    this.feed?.ingest(canon, v, 'verdict');
    return { verdict: v, cached: false, page };
  }

  /** Findings only a running instance knows. Cheap: run on cached verdicts too. */
  enrich(v, canon) {
    const extra = [];
    const hit = this.feed?.lookup(canon);
    if (hit?.listed && !v.findings.some((f) => f.id.startsWith('hidden.') && severityRank(f.severity) >= 3)) {
      extra.push(finding('hidden_instructions', 'feed.listed', 'high', `Listed in the Atto Inject Feed: tries to ${hit.intent} (${hit.attack_type}, seen ${hit.first_seen.slice(0, 10)})`,
        { evidence: hit.excerpt, confidence: hit.reviewed ? 0.95 : 0.8, data: { attack_type: hit.attack_type, url: hit.url } }));
    }
    const domain = domainOf(canon);
    if (domain && this.merchant) extra.push(...this.merchant.domainFindings(domain));
    const crowd = this.crowd(canon);
    if (crowd >= 3) extra.push(finding('safety', 'crowd.reports', 'medium', `${crowd} independent agents reported this page as malicious in the last 30 days`, { confidence: 0.5, data: { reports: crowd } }));
    return withFindings(v, extra);
  }

  /** The domain existed in Atto's history before its current registration: it lapsed and was bought again. */
  reregistered(before, rdap) {
    if (!before?.first_seen || !rdap.registered) return [];
    const seen = Date.parse(before.first_seen);
    const reg = Date.parse(rdap.registered);
    if (!(reg - seen > 86400000)) return [];
    return [finding('provenance', 'prov.reregistered', 'high',
      `Atto saw this domain on ${before.first_seen.slice(0, 10)}, before its current registration on ${rdap.registered.slice(0, 10)}: it expired and someone registered it again`,
      { evidence: `first seen ${before.first_seen}; registered ${rdap.registered}`, confidence: 0.8 })];
  }

  crowd(canon) {
    const since = new Date(Date.now() - 30 * 86400000).toISOString();
    const hashes = [sha256(canon)];
    const row = this.db.prepare(`select count(distinct key_id) as n from signals where url_hash in (${hashes.map(() => '?').join(',')}) and verdict = 'malicious' and at >= ?`)
      .get(...hashes, since);
    return row.n;
  }

  async packageVerdict(spec, principal, input = {}) {
    const { ecosystem, name } = parsePackageSpec(spec);
    const value = `${ecosystem}:${name}`;
    const cached = this.graph.target('package', value);
    if (cached?.verdict_json && Date.now() - Date.parse(cached.last_checked) < this.cfg.ttl.package * 1000 && !input.fresh) {
      return { verdict: this.#packageEnrich(cached.verdict_json, ecosystem, name), cached: true };
    }
    let v = await checkPackage(value, { online: this.cfg.online, fetchImpl: this.fetchImpl });
    v = this.#packageEnrich(v, ecosystem, name);
    this.graph.record('package', value, v);
    return { verdict: v, cached: false };
  }

  #packageEnrich(v, ecosystem, name) {
    return withFindings(v, this.docs ? this.docs.packageFindings(ecosystem, name) : []);
  }

  /**
   * The Verdict API.
   * input: { url | package | content, action?, url?(with content), content_type?, parity?, fresh?, receipt?, agent?, retain_days? }
   */
  async decide(input, principal) {
    const action = input.action ?? (input.package ? 'install' : 'read');
    if (!ACTIONS.includes(action)) throw new HttpError(400, `action must be one of ${ACTIONS.join(', ')}`);
    let r;
    let target;
    if (input.package) {
      r = await this.packageVerdict(input.package, principal, input);
      target = { kind: 'package', value: r.verdict.target.value };
    } else if (input.content !== undefined) {
      if (typeof input.content !== 'string') throw new HttpError(400, 'content must be a string');
      const v = await scanContent(input.content, { url: input.url, contentType: input.content_type, lists: this.lists });
      const enriched = input.url ? this.enrich(v, canonicalize(input.url)?.canonical ?? input.url) : v;
      if (input.url) this.feed?.ingest(input.url, enriched, 'content');
      r = { verdict: { ...enriched, content_sha256: sha256(input.content) }, cached: false };
      target = { kind: 'content', value: input.url ?? null, content_sha256: sha256(input.content) };
    } else if (input.url) {
      r = await this.urlVerdict(input.url, principal, input);
      target = { kind: 'url', value: canonicalize(input.url)?.canonical ?? input.url };
    } else {
      throw new HttpError(400, 'send url, package or content');
    }
    const v = r.verdict;
    const { decision, read_mode } = policy(v, action);
    const checked_at = v.meta?.checked_at ?? new Date().toISOString();
    const signed = {
      target, action, decision, verdict: v.verdict, score: v.score, checked_at,
      content_sha256: v.fetch?.content_sha256 ?? v.content_sha256 ?? null,
    };
    const sig = this.signer.sign(signed);
    const out = {
      action, decision, read_mode,
      verdict: v.verdict, score: v.score, confidence: v.confidence, summary: v.summary,
      reasons: reasons(v),
      checked_at, cached: r.cached,
      target,
      checks: Object.fromEntries(CHECKS.map((c) => [c, v.checks[c].status])),
      findings: v.findings,
      signed, kid: sig.kid, signature: sig.signature,
    };
    if (input.detail) out.detail = v;
    if (input.receipt) {
      if (!principal.limits.ledger) throw new HttpError(402, 'receipts (Atto Ledger) are not included in this plan');
      const entry = this.ledger.append({
        url: target.kind === 'url' ? target.value : input.url ?? undefined,
        package: target.kind === 'package' ? target.value : undefined,
        agent: input.agent, action, decision, verdict: v.verdict, score: v.score, reasons: out.reasons,
        checked_at, content_sha256: signed.content_sha256, decision_signature: sig.signature,
      }, { content: input.content ?? r.page?.body, retainDays: input.retain_days, keyId: principal.id });
      out.receipt = entry;
    }
    return out;
  }
}
