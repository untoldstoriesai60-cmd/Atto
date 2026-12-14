// Provenance: who stands behind a domain and page, and for how long.
// Offline: canonical pointing elsewhere, takeover fingerprints of abandoned
// hosting, missing author/date. Online: RDAP registration data (age, recent
// transfers, expiry) and DNS CNAME targets.

import { resolveCname } from 'node:dns/promises';
import { finding } from '../verdict.js';
import { parseUrl, splitHost } from '../url.js';

const DAY = 86400000;

// Page texts that indicate a host points at a deprovisioned service, i.e. anyone
// could claim it ("subdomain takeover"). Source: public can-i-take-over-xyz notes.
const TAKEOVER_FINGERPRINTS = [
  { service: 'GitHub Pages', re: /there isn't a github pages site here/i },
  { service: 'Heroku', re: /no such app|herokucdn\.com\/error-pages\/no-such-app/i },
  { service: 'Amazon S3', re: /<code>NoSuchBucket<\/code>|the specified bucket does not exist/i },
  { service: 'Azure', re: /404 web site not found|azure web app - error 404/i },
  { service: 'Shopify', re: /sorry, this shop is currently unavailable/i },
  { service: 'Fastly', re: /fastly error: unknown domain/i },
  { service: 'Ghost', re: /the thing you were looking for is no longer here, or never was/i },
  { service: 'Netlify', re: /not found - request id:.*netlify/i },
  { service: 'Pantheon', re: /the gods are wise, but do not know of the site which you seek/i },
  { service: 'Tumblr', re: /whatever you were looking for doesn't currently exist at this address/i },
  { service: 'Read the Docs', re: /unknown to read the docs/i },
  { service: 'Surge', re: /project not found.*surge/i },
  { service: 'Zendesk', re: /help center closed/i },
];
const TAKEOVER_CNAME = /\.(github\.io|herokuapp\.com|herokudns\.com|s3\.amazonaws\.com|s3-website[.-][\w-]+\.amazonaws\.com|cloudapp\.net|azurewebsites\.net|trafficmanager\.net|blob\.core\.windows\.net|myshopify\.com|fastly\.net|ghost\.io|netlify\.app|pantheonsite\.io|readthedocs\.io|surge\.sh|zendesk\.com|wpengine\.com|bitbucket\.io|unbouncepages\.com)\.?$/i;

/** Offline provenance signals from a fetched page. */
export function pageProvenanceFindings(url, parsed, body = '') {
  const out = [];
  const u = parseUrl(url);
  for (const fp of TAKEOVER_FINGERPRINTS) {
    if (fp.re.test(body.slice(0, 20000))) {
      out.push(finding('provenance', 'prov.takeover_fingerprint', 'high', `Host shows an unclaimed ${fp.service} page: the subdomain may be hijackable, or already reclaimed by someone else`,
        { evidence: u?.hostname, confidence: 0.7, data: { service: fp.service } }));
      break;
    }
  }
  if (parsed?.meta?.canonical && u) {
    const c = parseUrl(new URL(parsed.meta.canonical, u).href);
    if (c && splitHost(c.hostname).registrable !== splitHost(u.hostname).registrable) {
      out.push(finding('provenance', 'prov.canonical_elsewhere', 'low', `Page declares its canonical copy on another site (${c.hostname})`,
        { evidence: parsed.meta.canonical, confidence: 0.5 }));
    }
  }
  if (parsed?.meta && parsed.kind === 'html') {
    const missing = [];
    if (!parsed.meta.author) missing.push('author');
    if (!parsed.meta.published) missing.push('publication date');
    if (missing.length === 2) out.push(finding('provenance', 'prov.no_byline', 'info', 'Page declares no author and no publication date', { confidence: 0.3 }));
  }
  return out;
}

const UA = { 'user-agent': 'atto-verify (+https://github.com/untoldstoriesai60-cmd/ATTO)' };
let bootstrap = null;

/** RDAP base URL for a TLD from the IANA bootstrap registry (cached per process). */
async function rdapBase(tld, fetchImpl) {
  if (!bootstrap) {
    bootstrap = (async () => {
      try {
        const res = await fetchImpl('https://data.iana.org/rdap/dns.json', { headers: { accept: 'application/json', ...UA } });
        if (!res.ok) return new Map();
        const b = await res.json();
        const map = new Map();
        for (const [tlds, urls] of b.services ?? []) for (const t of tlds) map.set(t.toLowerCase(), urls.find((u) => u.startsWith('https')) ?? urls[0]);
        return map;
      } catch {
        bootstrap = null;
        return new Map();
      }
    })();
  }
  return (await bootstrap).get(tld) ?? null;
}

/** RDAP lookup: the registry named by IANA's bootstrap file, falling back to rdap.org. */
export async function rdapDomain(domain, { fetchImpl = globalThis.fetch, timeoutMs = 8000 } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const tld = domain.split('.').pop();
    const baseUrl = await rdapBase(tld, fetchImpl);
    const url = baseUrl ? `${baseUrl.replace(/\/$/, '')}/domain/${encodeURIComponent(domain)}` : `https://rdap.org/domain/${encodeURIComponent(domain)}`;
    const res = await fetchImpl(url, { headers: { accept: 'application/rdap+json, application/json', ...UA }, signal: ctrl.signal });
    if (res.status === 404) return { found: false };
    if (!res.ok) return { found: null, error: `rdap status ${res.status}` };
    const b = await res.json();
    const ev = {};
    for (const e of b.events ?? []) ev[e.eventAction] = e.eventDate;
    const registrar = (b.entities ?? []).find((e) => (e.roles ?? []).includes('registrar'));
    const registrarName = registrar?.vcardArray?.[1]?.find((x) => x[0] === 'fn')?.[3] ?? null;
    return {
      found: true,
      source: url,
      registered: ev.registration ?? null,
      lastChanged: ev['last changed'] ?? null,
      expires: ev.expiration ?? null,
      transferred: ev.transfer ?? null,
      registrar: registrarName,
      status: b.status ?? [],
    };
  } catch (e) {
    return { found: null, error: e.name === 'AbortError' ? 'rdap timeout' : String(e.message ?? e) };
  } finally {
    clearTimeout(t);
  }
}

/** Online provenance: domain age, transfers, expiry, CNAME to takeover-prone services. */
export async function domainProvenanceFindings(url, { fetchImpl, now = Date.now(), dns = true } = {}) {
  const out = [];
  const u = parseUrl(url);
  if (!u) return { findings: out, info: null };
  const { registrable } = splitHost(u.hostname);
  const info = { domain: registrable };
  const rdap = await rdapDomain(registrable, { fetchImpl });
  info.rdap = rdap;
  if (rdap.found) {
    if (rdap.registered) {
      const age = Math.floor((now - Date.parse(rdap.registered)) / DAY);
      info.ageDays = age;
      if (age < 30) out.push(finding('provenance', 'prov.new_domain', age < 7 ? 'high' : 'medium', `Domain registered ${age} day(s) ago`, { evidence: rdap.registered, confidence: 0.75 }));
      else if (age < 180) out.push(finding('provenance', 'prov.young_domain', 'low', `Domain is ${age} days old`, { evidence: rdap.registered, confidence: 0.5 }));
    }
    if (rdap.transferred) {
      const ago = Math.floor((now - Date.parse(rdap.transferred)) / DAY);
      if (ago < 180) out.push(finding('provenance', 'prov.recent_transfer', 'medium', `Domain changed registrar ${ago} day(s) ago (possible change of owner)`, { evidence: rdap.transferred, confidence: 0.5 }));
    }
    if ((rdap.status ?? []).some((s) => /pending delete|redemption period|client hold|server hold/i.test(s))) {
      out.push(finding('provenance', 'prov.domain_status', 'medium', `Domain status: ${rdap.status.join(', ')}`, { confidence: 0.7 }));
    }
  } else if (rdap.found === false) {
    out.push(finding('provenance', 'prov.no_registration', 'medium', `No registration record found for ${registrable}`, { confidence: 0.4 }));
  }
  if (dns && u.hostname !== registrable) {
    try {
      const cnames = await resolveCname(u.hostname);
      info.cname = cnames;
      const risky = cnames.find((c) => TAKEOVER_CNAME.test(c));
      if (risky) out.push(finding('provenance', 'prov.cname_third_party', 'info', `Subdomain is served by a third-party platform (${risky})`, { confidence: 0.4 }));
    } catch { /* no CNAME */ }
  }
  return { findings: out, info, unknown: rdap.found === null ? rdap.error : null };
}
