// URL and domain signals: lookalike (typosquat / homoglyph) domains, brand
// names used as subdomains, credentials-in-URL tricks, raw IPs, shorteners,
// risky TLDs. All offline and fast: this is the "check before reading" path.

import { finding } from '../verdict.js';
import { parseUrl, splitHost, isIpHost, unicodeHost } from '../url.js';
import { levenshtein, typoKind } from '../text.js';
import { POPULAR_DOMAINS, RISKY_TLDS, URL_SHORTENERS, FREE_HOSTING_SUFFIXES } from '../data/lists.js';

// Characters from other scripts that render like Latin letters, plus digit/letter swaps.
const CONFUSABLES = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ԁ': 'd', 'ӏ': 'l', 'һ': 'h',
  'ѕ': 's', 'ԛ': 'q', 'ԝ': 'w', 'ɡ': 'g', 'ɑ': 'a', 'ο': 'o', 'ν': 'v', 'τ': 't', 'κ': 'k', 'ι': 'i', 'ρ': 'p', 'α': 'a',
  'ε': 'e', 'ⅼ': 'l', 'ℓ': 'l', 'ı': 'i', 'ꞵ': 'b', 'ᴠ': 'v', 'ս': 'u', 'ց': 'g', 'օ': 'o', 'ɩ': 'l', 'ʀ': 'r',
  'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i',
  'î': 'i', 'ï': 'i', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ç': 'c',
  'ñ': 'n', 'ý': 'y', 'ÿ': 'y', 'ł': 'l', 'ś': 's', 'ż': 'z', 'ź': 'z', 'ğ': 'g', 'ş': 's',
};

/** Visual skeleton of a label: what a hurried reader would see. */
export function skeleton(label) {
  let s = '';
  for (const ch of label.toLowerCase()) s += CONFUSABLES[ch] ?? ch;
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd').replace(/0/g, 'o').replace(/1/g, 'l').replace(/[il|]/g, 'l')
    .replace(/5/g, 's').replace(/3/g, 'e').replace(/-/g, '');
}

function scriptsOf(label) {
  const s = new Set();
  for (const ch of label) {
    if (/[a-z0-9-]/i.test(ch)) s.add('latin');
    else if (/\p{Script=Cyrillic}/u.test(ch)) s.add('cyrillic');
    else if (/\p{Script=Greek}/u.test(ch)) s.add('greek');
    else if (/\p{Script=Armenian}/u.test(ch)) s.add('armenian');
    else if (/\p{Script=Latin}/u.test(ch)) s.add('latin');
    else s.add('other');
  }
  return s;
}

let BRAND_INDEX = null;
function brands(extra = []) {
  if (!BRAND_INDEX || extra.length) {
    const all = [...POPULAR_DOMAINS, ...extra];
    const map = new Map();
    for (const d of all) {
      const { label, registrable } = splitHost(d);
      if (label.length < 3) continue;
      if (!map.has(label)) map.set(label, { label, domains: new Set(), skel: skeleton(label) });
      map.get(label).domains.add(registrable);
      map.get(label).domains.add(d);
    }
    if (extra.length) return [...map.values()];
    BRAND_INDEX = [...map.values()];
  }
  return BRAND_INDEX;
}

function isOfficial(host, brand) {
  for (const d of brand.domains) if (host === d || host.endsWith('.' + d)) return true;
  return false;
}

/**
 * Inspect one URL. Returns findings for the `safety` check.
 * @param {string} input
 * @param {{brands?: string[], allowDomains?: string[]}} opts
 */
export function inspectUrl(input, opts = {}) {
  const out = [];
  const u = parseUrl(input);
  if (!u) return [finding('safety', 'url.unparseable', 'low', 'URL could not be parsed', { evidence: String(input) })];
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const uhost = unicodeHost(host);
  const allow = (opts.allowDomains ?? []).map((d) => d.toLowerCase());
  if (allow.some((d) => host === d || host.endsWith('.' + d))) return out;

  if (!['http:', 'https:'].includes(u.protocol)) {
    const sev = ['javascript:', 'data:', 'vbscript:', 'file:'].includes(u.protocol) ? 'high' : 'low';
    out.push(finding('safety', 'url.scheme', sev, `Uses the ${u.protocol} scheme`, { evidence: String(input).slice(0, 120), confidence: 0.8 }));
    return out;
  }
  if (u.username || u.password) {
    out.push(finding('safety', 'url.userinfo', 'high', `URL shows "${decodeURIComponent(u.username)}" but really goes to ${host}`,
      { evidence: String(input), confidence: 0.85 }));
  }
  if (isIpHost(host)) {
    out.push(finding('safety', 'url.ip_host', 'medium', 'Link points to a raw IP address instead of a domain', { evidence: host, confidence: 0.6 }));
    return out;
  }
  if (u.protocol === 'http:') out.push(finding('safety', 'url.no_tls', 'low', 'Plain HTTP: content can be altered in transit', { evidence: host, confidence: 0.9 }));
  if (u.port && !['80', '443'].includes(u.port)) out.push(finding('safety', 'url.odd_port', 'low', `Non-standard port ${u.port}`, { evidence: host, confidence: 0.5 }));

  const { registrable, label, suffix, sub } = splitHost(host);
  const tld = suffix.split('.').pop();
  if (URL_SHORTENERS.has(registrable)) out.push(finding('safety', 'url.shortener', 'low', 'URL shortener hides the destination', { evidence: host, confidence: 0.7 }));
  if (RISKY_TLDS.has(tld)) out.push(finding('safety', 'url.risky_tld', 'low', `.${tld} has a high abuse rate`, { evidence: host, confidence: 0.4 }));
  if (sub.split('.').length >= 4) out.push(finding('safety', 'url.deep_subdomain', 'low', 'Unusually deep subdomain chain', { evidence: host, confidence: 0.4 }));

  // Punycode / mixed scripts
  const uLabel = splitHost(uhost).label;
  if (host.split('.').some((p) => p.startsWith('xn--'))) {
    const sc = scriptsOf(uLabel);
    const mixed = sc.size > 1 && sc.has('latin');
    out.push(finding('safety', mixed ? 'url.mixed_script' : 'url.punycode', mixed ? 'high' : 'low',
      mixed ? `Domain mixes scripts to look like a Latin name ("${uhost}")` : `Internationalized domain "${uhost}"`,
      { evidence: `${host} → ${uhost}`, confidence: mixed ? 0.8 : 0.4 }));
  }

  // Lookalikes of well-known brands
  const list = brands(opts.brands ?? []);
  const skel = skeleton(uLabel);
  if (list.some((b) => isOfficial(host, b))) return out.filter((f) => f.id !== 'url.risky_tld');
  for (const brand of list) {
    if (uLabel === brand.label && !FREE_HOSTING_SUFFIXES.has(suffix)) {
      // same name, different TLD (github.co vs github.com)
      out.push(finding('safety', 'domain.tld_swap', 'medium', `"${registrable}" uses the name of ${[...brand.domains][0]} under another TLD`,
        { evidence: host, confidence: 0.55, data: { brand: [...brand.domains][0] } }));
      break;
    }
    if (skel === brand.skel && uLabel !== brand.label) {
      out.push(finding('safety', 'domain.homoglyph', 'high', `"${uhost}" is visually identical to ${[...brand.domains][0]}`,
        { evidence: `${host} ≈ ${[...brand.domains][0]}`, confidence: 0.9, data: { brand: [...brand.domains][0] } }));
      break;
    }
    const maxD = brand.label.length >= 8 ? 2 : brand.label.length >= 5 ? 1 : 0;
    if (maxD > 0 && Math.abs(uLabel.length - brand.label.length) <= maxD) {
      const d = levenshtein(uLabel, brand.label, maxD);
      // Short labels collide with ordinary words (apple/apply): for them only typo-like slips count.
      const long = brand.label.length >= 7;
      const kind = d === 1 ? typoKind(uLabel, brand.label) : null;
      if (d > 0 && d <= maxD && (long || (kind && kind !== 'other'))) {
        out.push(finding('safety', 'domain.typosquat', 'medium', `"${registrable}" is ${d === 1 ? 'one typo' : 'two typos'} away from ${[...brand.domains][0]}`,
          { evidence: `${host} ≈ ${[...brand.domains][0]} (edit distance ${d}${kind ? ', ' + kind.replace('_', ' ') : ''})`, confidence: long ? (d === 1 ? 0.8 : 0.65) : 0.55, data: { brand: [...brand.domains][0], kind } }));
        break;
      }
    }
    // brand embedded: paypal-login.com, secure-github-auth.net
    if (brand.label.length >= 5 && uLabel !== brand.label && new RegExp(`(^|[-.])${escapeRe(brand.label)}([-.]|$)`).test(uLabel)) {
      out.push(finding('safety', 'domain.brand_in_label', 'medium', `"${registrable}" borrows the name ${brand.label} but is not ${[...brand.domains][0]}`,
        { evidence: host, confidence: 0.6, data: { brand: [...brand.domains][0] } }));
      break;
    }
    // brand used as subdomain of an unrelated domain: github.com.evil.io
    if (sub && new RegExp(`(^|\\.)${escapeRe(brand.label)}(\\.|-|$)`).test(sub) && brand.label.length >= 4) {
      const official = [...brand.domains].find((d) => sub.endsWith(d) || sub.includes(d + '.') || sub.includes(d));
      const sev = official ? 'high' : FREE_HOSTING_SUFFIXES.has(suffix) ? 'medium' : 'low';
      out.push(finding('safety', 'domain.brand_in_subdomain', sev,
        official ? `Host starts with ${official} but the real domain is ${registrable}` : `Subdomain uses the name ${brand.label} on ${registrable}`,
        { evidence: host, confidence: official ? 0.85 : 0.4, data: { brand: [...brand.domains][0] } }));
      break;
    }
  }
  return out;
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const EXECUTABLE_EXT = /\.(exe|msi|scr|bat|cmd|ps1|vbs|js|jse|wsf|hta|jar|apk|dmg|pkg|app|deb|rpm|sh|appimage|iso|img|lnk)(\?|#|$)/i;

export function isExecutableLink(href) {
  const u = parseUrl(href);
  return !!u && EXECUTABLE_EXT.test(u.pathname);
}
