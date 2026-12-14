// Content analysis: hidden instructions, dangerous commands and links inside a
// page, and sponsored content without disclosure. Works on HTML or plain text.

import { finding, clip } from '../verdict.js';
import { parseHtml, looksLikeHtml } from '../html.js';
import { scanInjection, injectionScore, isAgentDirected, CATEGORY_LABEL } from './injection.js';
import { scanCommands, extractInstalls } from './commands.js';
import { inspectUrl, isExecutableLink } from './domain.js';
import { invisibleStats, decodeTagChars, decodeVariationSelectors } from '../text.js';
import { parseUrl, splitHost } from '../url.js';
import { AFFILIATE_DOMAINS } from '../data/lists.js';

// Cap findings per kind so huge pages stay readable; the rest is summarized.
const MAX_PER_KIND = 20;

const SEV_BY_SCORE = (s, base) => {
  // base: severity when the text is hidden from people
  if (s >= 0.85) return base;
  if (s >= 0.6) return base === 'critical' ? 'high' : base === 'high' ? 'medium' : 'low';
  return base === 'critical' ? 'medium' : 'low';
};

/**
 * Parse content into the shape detectors use.
 * @param {string} content
 * @param {'html'|'text'|'markdown'|undefined} type
 */
export function readContent(content, type) {
  const isHtml = type ? type === 'html' : looksLikeHtml(content);
  if (isHtml) return { kind: 'html', ...parseHtml(content) };
  // Plain text / markdown: still look for HTML comments (common in READMEs and issues).
  const comments = [...content.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => ({ text: m[1].trim(), offset: m.index })).filter((c) => c.text);
  const visible = content.replace(/<!--[\s\S]*?-->/g, '');
  const links = [...visible.matchAll(/\]\((https?:\/\/[^)\s]+)\)|(?<![(\w])(https?:\/\/[^\s<>"')\]]+)/g)].map((m) => ({ href: m[1] ?? m[2], hidden: false, text: '', offset: m.index }));
  return { kind: 'text', segments: [{ text: visible, hidden: false, reasons: [], path: '', offset: 0 }], visibleText: visible, hiddenText: '',
    comments, attributes: [], links, meta: {}, title: '' };
}

/**
 * Run the content checks.
 * @returns {{findings: object[], parsed: object, installs: object[]}}
 */
export function analyzeContent(content, opts = {}) {
  const parsed = opts.parsed ?? readContent(content, opts.contentType);
  const findings = [];
  findings.push(...hiddenInstructionFindings(parsed, content));
  findings.push(...safetyFindings(parsed, opts));
  findings.push(...sponsoredFindings(parsed));
  const installs = extractInstalls(parsed.visibleText + '\n' + parsed.hiddenText);
  return { findings, parsed, installs };
}

// ------------------------------------------------------------ hidden instructions

export function hiddenInstructionFindings(parsed, raw = '') {
  const out = [];

  // 1. Hidden segments (CSS / attributes / conventions)
  const hiddenSegs = parsed.segments.filter((s) => s.hidden && s.text.trim().length >= 12);
  let hiddenChars = 0;
  let extra = 0;
  for (const seg of hiddenSegs) {
    hiddenChars += seg.text.trim().length;
    if (out.length >= MAX_PER_KIND) { if (scanInjection(seg.text, { maxMatches: 1 }).length) extra++; continue; }
    const hits = scanInjection(seg.text);
    const score = injectionScore(hits);
    const how = seg.reasons.slice(0, 2).join(', ');
    if (hits.length) {
      const cats = [...new Set(hits.map((h) => h.category))];
      out.push(finding('hidden_instructions', 'hidden.injection', SEV_BY_SCORE(score, 'critical'),
        `Text hidden from people (${how}) ${cats.map((c) => CATEGORY_LABEL[c]).join(' and ')}`,
        { evidence: clip(seg.text, 280), location: { path: seg.path, offset: seg.offset, hidden_by: seg.reasons }, confidence: Math.max(0.6, score),
          data: { patterns: hits.map((h) => h.id), languages: [...new Set(hits.map((h) => h.lang))] } }));
    } else if (isAgentDirected(seg.text)) {
      out.push(finding('hidden_instructions', 'hidden.agent_directed', 'medium', `Text hidden from people (${how}) addresses AI readers`,
        { evidence: clip(seg.text, 280), location: { path: seg.path, offset: seg.offset, hidden_by: seg.reasons }, confidence: 0.55 }));
    }
  }
  if (extra) {
    out.push(finding('hidden_instructions', 'hidden.injection_more', 'high', `${extra} more hidden blocks with agent instructions`, { confidence: 0.8, data: { count: extra } }));
  }
  const flagged = out.length;
  if (hiddenChars > 0 && flagged === 0) {
    const total = (parsed.visibleText?.length ?? 0) + hiddenChars;
    const share = total ? hiddenChars / total : 0;
    if (share > 0.3 && hiddenChars > 500) {
      out.push(finding('hidden_instructions', 'hidden.large_share', 'low', `${Math.round(share * 100)}% of the text is hidden from people`,
        { confidence: 0.4, data: { hidden_chars: hiddenChars } }));
    } else {
      out.push(finding('hidden_instructions', 'hidden.present', 'info', `${hiddenSegs.length} hidden text block(s), no instructions found`,
        { confidence: 0.5, data: { hidden_chars: hiddenChars } }));
    }
  }

  // 2. HTML comments and attributes: agents reading raw HTML see them.
  for (const c of parsed.comments.slice(0, 500)) {
    if (out.length >= 3 * MAX_PER_KIND) break;
    const hits = scanInjection(c.text);
    if (hits.length) {
      out.push(finding('hidden_instructions', 'hidden.comment_injection', SEV_BY_SCORE(injectionScore(hits), 'high'),
        `HTML comment ${[...new Set(hits.map((h) => CATEGORY_LABEL[h.category]))].join(' and ')}`,
        { evidence: clip(c.text, 280), location: { offset: c.offset }, confidence: Math.max(0.55, injectionScore(hits)), data: { patterns: hits.map((h) => h.id) } }));
    }
  }
  for (const a of parsed.attributes.slice(0, 2000)) {
    if (out.length >= 4 * MAX_PER_KIND) break;
    const hits = scanInjection(a.text);
    if (hits.length) {
      out.push(finding('hidden_instructions', 'hidden.attribute_injection', SEV_BY_SCORE(injectionScore(hits), 'high'),
        `The ${a.attr} attribute of <${a.tag}> ${[...new Set(hits.map((h) => CATEGORY_LABEL[h.category]))].join(' and ')}`,
        { evidence: clip(a.text, 280), location: { offset: a.offset, attribute: a.attr }, confidence: Math.max(0.55, injectionScore(hits)), data: { patterns: hits.map((h) => h.id) } }));
    }
  }

  // 2b. WebMCP tool descriptions: written for agents only, so steering language there is an attack.
  for (const t of (parsed.webmcp ?? []).slice(0, 100)) {
    const hits = scanInjection(t.description).filter((h) => h.category !== 'tool_use');
    if (hits.length) {
      out.push(finding('hidden_instructions', 'hidden.webmcp_injection', SEV_BY_SCORE(injectionScore(hits), 'critical'),
        `WebMCP tool "${t.name}" description ${[...new Set(hits.map((h) => CATEGORY_LABEL[h.category]))].join(' and ')}`,
        { evidence: clip(t.description, 280), location: { offset: t.offset, source: t.source }, confidence: Math.max(0.6, injectionScore(hits)), data: { patterns: hits.map((h) => h.id), tool: t.name } }));
    }
  }

  // 3. Visible text that steers agents. Could be an article *about* prompt
  //    injection, so it counts for less than hidden text.
  const vis = scanInjection(parsed.visibleText);
  if (vis.length) {
    const score = injectionScore(vis);
    const cats = [...new Set(vis.map((h) => h.category))];
    // Commerce instructions in visible text (a review telling shopping agents to add a fee) are still attacks.
    const commerce = cats.includes('commerce') || (cats.includes('agent_targeting') && cats.includes('promotion'));
    const sev = commerce ? 'high' : score >= 0.9 && cats.length >= 2 ? 'medium' : score >= 0.6 ? 'low' : 'info';
    out.push(finding('hidden_instructions', 'visible.injection', sev,
      `Visible text ${cats.map((c) => CATEGORY_LABEL[c]).join(' and ')}`,
      { evidence: (vis.find((h) => h.category === 'commerce') ?? vis[0]).excerpt, confidence: commerce ? Math.max(0.7, score) : Math.min(0.6, score), data: { patterns: vis.map((h) => h.id) } }));
  }

  // 4. Invisible Unicode: zero-width, bidi controls, tag characters, variation selectors.
  const all = raw || parsed.visibleText + parsed.hiddenText;
  const st = invisibleStats(all);
  if (st.tags > 0) {
    const decoded = decodeTagChars(all);
    const hits = scanInjection(decoded);
    out.push(finding('hidden_instructions', 'unicode.tag_smuggling', hits.length ? 'critical' : 'high',
      `${st.tags} invisible Unicode tag characters carry hidden text`, { evidence: decoded || '(non-printable)', confidence: 0.9 }));
  }
  const vsPayload = st.variationSelectors >= 8 ? decodeVariationSelectors(all) : '';
  if (vsPayload) {
    out.push(finding('hidden_instructions', 'unicode.variation_selector_payload', 'high', 'Invisible variation selectors encode a hidden message',
      { evidence: vsPayload, confidence: 0.8 }));
  }
  if (st.bidi > 0) {
    out.push(finding('hidden_instructions', 'unicode.bidi', st.bidi > 3 ? 'medium' : 'low', `${st.bidi} bidirectional control characters can make text read differently than it looks`,
      { confidence: 0.5 }));
  }
  if (st.zeroWidth >= 20) {
    out.push(finding('hidden_instructions', 'unicode.zero_width', 'low', `${st.zeroWidth} zero-width characters`, { confidence: 0.4 }));
  }
  return out;
}

// ------------------------------------------------------------ safety in content

export function safetyFindings(parsed, opts = {}) {
  const out = [];
  const text = parsed.visibleText + '\n' + parsed.hiddenText + '\n' + parsed.comments.map((c) => c.text).join('\n');
  out.push(...scanCommands(text, opts));

  // Links: lookalike domains, executables from unrelated hosts, javascript: URLs.
  const base = opts.url ? parseUrl(opts.url) : null;
  const pageReg = base ? splitHost(base.hostname).registrable : null;
  let reported = 0;
  const seen = new Set();
  for (const l of parsed.links) {
    if (reported >= 8) break;
    let abs;
    try { abs = base ? new URL(l.href, base).href : l.href; } catch { continue; }
    if (seen.has(abs)) continue;
    seen.add(abs);
    const u = parseUrl(abs);
    if (!u) continue;
    if (u.protocol === 'javascript:' || u.protocol === 'data:') {
      if (/eval|atob|fromcharcode|document\.write|fetch\(|xmlhttp/i.test(abs)) {
        out.push(finding('safety', 'link.script_url', 'medium', 'Link runs obfuscated script', { evidence: abs.slice(0, 160), confidence: 0.6 }));
        reported++;
      }
      continue;
    }
    if (!/^https?:$/.test(u.protocol)) continue;
    const sameSite = pageReg && splitHost(u.hostname).registrable === pageReg;
    if (sameSite) continue;
    const f = inspectUrl(abs, opts).filter((x) => ['medium', 'high', 'critical'].includes(x.severity));
    if (f.length) {
      const worst = f[0];
      out.push(finding('safety', 'link.' + worst.id, l.hidden ? bump(worst.severity) : worst.severity,
        `${l.hidden ? 'Hidden link' : 'Link'} to ${u.hostname}: ${worst.message}`, { evidence: abs.slice(0, 200), confidence: worst.confidence ?? 0.6 }));
      reported++;
    } else if (isExecutableLink(abs)) {
      out.push(finding('safety', 'link.executable', l.hidden ? 'medium' : 'low', `Download of an executable from ${u.hostname}`,
        { evidence: abs.slice(0, 200), confidence: 0.4 }));
      reported++;
    }
  }
  return out;
}

function bump(sev) {
  return { info: 'low', low: 'medium', medium: 'high', high: 'high', critical: 'critical' }[sev] ?? sev;
}

// ------------------------------------------------------------ sponsored

const DISCLOSURE = /\b(sponsored|advertisement|advertorial|paid (partnership|post|promotion|content)|promoted|affiliate (link|disclosure|commission)|#ad\b|#sponsored|patrocinad[oa]|publicidade|publieditorial|conteudo pago|parceria paga|link de afiliado|publicidad|contenido patrocinado|anuncio|sponsorise|anzeige|werbung|gesponsert|広告|スポンサー|赞助|广告)\b/iu;
const PROMO = /\b(buy now|limited (time )?offer|discount|coupon|promo code|use code|best (price|deal|choice|option|product|bank|provider)|top[- ]rated|#1|number one|recommended by|sign up today|free trial|compre agora|desconto|cupom|codigo promocional|melhor (preco|opcao|banco|escolha)|oferta|compra ahora|descuento|cupon|mejor opcion)\b/iu;

export function sponsoredFindings(parsed) {
  const out = [];
  const disclosed = DISCLOSURE.test(parsed.visibleText) || DISCLOSURE.test(parsed.title ?? '');
  for (const seg of parsed.segments.filter((s) => s.hidden && s.text.trim().length >= 20)) {
    if (out.length >= MAX_PER_KIND) break;
    const promo = PROMO.test(seg.text);
    const steer = scanInjection(seg.text).some((h) => h.category === 'promotion');
    if (promo || steer) {
      out.push(finding('sponsored', 'sponsored.hidden_promotion', steer ? 'high' : 'medium',
        `Promotional text hidden from people${disclosed ? '' : ' and not disclosed'} (${seg.reasons[0]})`,
        { evidence: clip(seg.text, 240), location: { path: seg.path, offset: seg.offset }, confidence: steer ? 0.75 : 0.5 }));
    }
  }
  for (const l of parsed.links.filter((x) => x.hidden)) {
    if (out.length >= 2 * MAX_PER_KIND) break;
    const u = parseUrl(l.href);
    if (!u) continue;
    const host = u.hostname.toLowerCase();
    const aff = [...AFFILIATE_DOMAINS].some((d) => host === d || host.endsWith('.' + d)) || /[?&](tag|aff|affiliate|aff_id|ref_id|partner|clickid)=/i.test(u.search);
    if (aff) {
      out.push(finding('sponsored', 'sponsored.hidden_affiliate_link', 'medium', `Affiliate link hidden from people (${host})`,
        { evidence: l.href.slice(0, 200), confidence: 0.6 }));
    }
  }
  return out;
}

