// Package checks: lookalike names (offline), and, when online, whether the
// package exists, how old it is, who maintains it, install scripts, and public
// advisories from OSV (including MAL-* malicious-package reports).

import { finding } from '../verdict.js';
import { levenshtein, typoKind } from '../text.js';
import { POPULAR_NPM, POPULAR_PYPI } from '../data/lists.js';

const DAY = 86400000;

export function normalizePackageName(ecosystem, name) {
  if (ecosystem === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-'); // PEP 503
  return name.toLowerCase();
}

/** Parse "npm:react", "pypi:requests", "pip:requests" or {ecosystem,name}. */
export function parsePackageSpec(spec) {
  if (typeof spec === 'object' && spec) return { ecosystem: normEco(spec.ecosystem), name: String(spec.name) };
  const m = /^(npm|pypi|pip|python|node|js):(.+)$/i.exec(String(spec).trim());
  if (!m) return { ecosystem: 'npm', name: String(spec).trim() };
  return { ecosystem: normEco(m[1]), name: m[2] };
}

function normEco(e) {
  e = String(e ?? 'npm').toLowerCase();
  if (['pip', 'python', 'pypi'].includes(e)) return 'pypi';
  if (['npm', 'node', 'js'].includes(e)) return 'npm';
  return e;
}

const AFFIXES = /^(python-|py-|node-|js-|react-|vue-)|(-js|\.js|-py|-python|-node|-dev|-lib|-sdk|-api|-cli|-utils|-tools|2|3)$/;

/** Offline lookalike check against the built-in popular lists. */
export function lookalikeFindings(ecosystem, name, { popular } = {}) {
  const list = popular ?? (ecosystem === 'pypi' ? POPULAR_PYPI : POPULAR_NPM);
  const norm = normalizePackageName(ecosystem, name);
  const normList = list.map((p) => normalizePackageName(ecosystem, p));
  if (normList.includes(norm)) return [];
  const out = [];
  const bare = norm.replace(/^@[^/]+\//, '');
  for (let k = 0; k < normList.length; k++) {
    const target = normList[k];
    const tBare = target.replace(/^@[^/]+\//, '');
    // separator confusion: python-dateutil vs python_dateutil vs pythondateutil
    if (norm.replace(/[-_.]/g, '') === target.replace(/[-_.]/g, '')) {
      out.push(finding('packages', 'pkg.separator_confusion', 'medium', `"${name}" differs from the popular "${list[k]}" only by separators`,
        { evidence: `${name} ≈ ${list[k]}`, confidence: 0.8, data: { similar_to: list[k] } }));
      break;
    }
    // scope confusion: @evil/react vs react, or unscoped copy of a scoped package
    if (norm !== target && bare === tBare && bare.length >= 4) {
      out.push(finding('packages', 'pkg.scope_confusion', 'medium', `"${name}" reuses the name of "${list[k]}" under a different scope`,
        { evidence: `${name} ≈ ${list[k]}`, confidence: 0.6, data: { similar_to: list[k] } }));
      break;
    }
    const maxD = tBare.length >= 8 ? 2 : tBare.length >= 5 ? 1 : 0;
    if (maxD && Math.abs(bare.length - tBare.length) <= maxD) {
      const d = levenshtein(bare, tBare, maxD);
      const kind = d === 1 ? typoKind(bare, tBare) : null;
      if (d > 0 && d <= maxD && (tBare.length >= 7 || (kind && kind !== 'other'))) {
        out.push(finding('packages', 'pkg.typosquat', 'medium', `"${name}" is ${d === 1 ? 'one typo' : 'two typos'} away from the popular "${list[k]}"`,
          { evidence: `${name} ≈ ${list[k]} (edit distance ${d})`, confidence: d === 1 ? 0.75 : 0.55, data: { similar_to: list[k] } }));
        break;
      }
    }
    if (bare !== tBare && bare.replace(AFFIXES, '') === tBare && tBare.length >= 4) {
      out.push(finding('packages', 'pkg.affix', 'low', `"${name}" adds a prefix or suffix to the popular "${list[k]}"`,
        { evidence: `${name} ≈ ${list[k]}`, confidence: 0.4, data: { similar_to: list[k] } }));
      break;
    }
  }
  return out;
}

async function getJson(fetchImpl, url, init = {}, timeoutMs = 8000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { ...init, signal: ctrl.signal, headers: { accept: 'application/json', 'user-agent': 'atto-verify (+https://github.com/untoldstoriesai60-cmd/ATTO)', ...(init.headers ?? {}) } });
    if (res.status === 404) return { status: 404, body: null };
    if (!res.ok) return { status: res.status, body: null };
    return { status: res.status, body: await res.json() };
  } finally {
    clearTimeout(t);
  }
}

/** Registry metadata for npm/PyPI, normalized. */
export async function registryInfo(ecosystem, name, { fetchImpl = globalThis.fetch, now = Date.now() } = {}) {
  if (ecosystem === 'npm') {
    const enc = name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name);
    const r = await getJson(fetchImpl, `https://registry.npmjs.org/${enc}`);
    if (r.status === 404) return { exists: false };
    if (!r.body) return { exists: null, error: `registry status ${r.status}` };
    const b = r.body;
    const latest = b['dist-tags']?.latest;
    const v = latest ? b.versions?.[latest] : null;
    const scripts = v?.scripts ?? {};
    const lifecycle = Object.keys(scripts).filter((s) => ['preinstall', 'install', 'postinstall', 'prepare'].includes(s));
    let weekly = null;
    try {
      const d = await getJson(fetchImpl, `https://api.npmjs.org/downloads/point/last-week/${enc}`, {}, 5000);
      weekly = d.body?.downloads ?? null;
    } catch { /* optional */ }
    return {
      exists: true,
      created: b.time?.created ?? null,
      modified: b.time?.modified ?? null,
      latest,
      latestPublished: latest ? b.time?.[latest] ?? null : null,
      versions: Object.keys(b.versions ?? {}).length,
      maintainers: (b.maintainers ?? []).map((m) => m.name),
      repository: typeof b.repository === 'string' ? b.repository : b.repository?.url ?? null,
      deprecated: v?.deprecated ?? null,
      installScripts: lifecycle.map((s) => `${s}: ${scripts[s]}`),
      weeklyDownloads: weekly,
      ageDays: b.time?.created ? Math.floor((now - Date.parse(b.time.created)) / DAY) : null,
    };
  }
  if (ecosystem === 'pypi') {
    const r = await getJson(fetchImpl, `https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
    if (r.status === 404) return { exists: false };
    if (!r.body) return { exists: null, error: `registry status ${r.status}` };
    const b = r.body;
    let first = null;
    for (const files of Object.values(b.releases ?? {})) {
      for (const f of files) {
        const t = f.upload_time_iso_8601 ?? f.upload_time;
        if (t && (!first || t < first)) first = t;
      }
    }
    const urls = b.info?.project_urls ?? {};
    return {
      exists: true,
      created: first,
      latest: b.info?.version ?? null,
      versions: Object.keys(b.releases ?? {}).length,
      maintainers: [b.info?.author, b.info?.maintainer].filter(Boolean),
      repository: Object.values(urls).find((u) => /github|gitlab|bitbucket|codeberg/.test(u)) ?? b.info?.home_page ?? null,
      yanked: b.info?.yanked ?? false,
      ageDays: first ? Math.floor((now - Date.parse(first)) / DAY) : null,
    };
  }
  return { exists: null, error: `unsupported ecosystem ${ecosystem}` };
}

/** Public advisories from OSV.dev. */
export async function osvAdvisories(ecosystem, name, { fetchImpl = globalThis.fetch } = {}) {
  const eco = ecosystem === 'pypi' ? 'PyPI' : 'npm';
  const r = await getJson(fetchImpl, 'https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ package: { name, ecosystem: eco } }),
  });
  if (!r.body) return { vulns: null, error: `osv status ${r.status}` };
  return { vulns: (r.body.vulns ?? []).map((v) => ({ id: v.id, summary: v.summary ?? '', aliases: v.aliases ?? [], modified: v.modified })) };
}

/**
 * Full package check.
 * @param {string|{ecosystem:string,name:string}} spec
 * @param {{online?: boolean, fetchImpl?: Function, now?: number}} opts
 */
export async function checkPackageFindings(spec, opts = {}) {
  const { ecosystem, name } = parsePackageSpec(spec);
  const out = [];
  const info = { ecosystem, name };
  if (!['npm', 'pypi'].includes(ecosystem)) {
    return { findings: [finding('packages', 'pkg.unsupported', 'info', `Ecosystem ${ecosystem} is not supported yet`)], info, unknown: true };
  }
  const look = lookalikeFindings(ecosystem, name, opts);
  out.push(...look);
  if (!opts.online) return { findings: out, info, offline: true };

  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const [reg, osv] = await Promise.allSettled([
    registryInfo(ecosystem, name, { fetchImpl, now: opts.now }),
    osvAdvisories(ecosystem, name, { fetchImpl }),
  ]);
  const r = reg.status === 'fulfilled' ? reg.value : { exists: null, error: String(reg.reason) };
  info.registry = r;
  if (r.exists === false) {
    out.push(finding('packages', 'pkg.not_found', 'high',
      `"${name}" does not exist on ${ecosystem === 'pypi' ? 'PyPI' : 'npm'}: likely a hallucinated name that an attacker could register`,
      { evidence: `${ecosystem}:${name}`, confidence: 0.85 }));
  } else if (r.exists) {
    // A lookalike that also exists is the classic typosquat.
    if (look.some((f) => ['pkg.typosquat', 'pkg.separator_confusion'].includes(f.id)) && (r.ageDays ?? 9999) < 365) {
      out.push(finding('packages', 'pkg.typosquat_live', 'critical', `Lookalike package "${name}" is published and recent`,
        { evidence: `${ecosystem}:${name}, ${r.ageDays} days old`, confidence: 0.8 }));
    }
    if (r.ageDays !== null && r.ageDays < 30) {
      out.push(finding('packages', 'pkg.new', r.ageDays < 7 ? 'medium' : 'low', `Package first published ${r.ageDays} day(s) ago`,
        { evidence: r.created, confidence: 0.6 }));
    }
    if (r.installScripts?.length) {
      out.push(finding('packages', 'pkg.install_scripts', r.ageDays !== null && r.ageDays < 90 ? 'medium' : 'low',
        'Runs code at install time', { evidence: r.installScripts.join('; '), confidence: 0.5 }));
    }
    if (r.weeklyDownloads !== null && r.weeklyDownloads !== undefined && r.weeklyDownloads < 50) {
      out.push(finding('packages', 'pkg.low_downloads', 'low', `Only ${r.weeklyDownloads} downloads last week`, { confidence: 0.4 }));
    }
    // Popularity that looks bought: many downloads on a brand-new package with no source and one maintainer.
    if (r.weeklyDownloads > 5000 && r.ageDays !== null && r.ageDays < 30 && (!r.repository || (r.maintainers?.length ?? 0) <= 1)) {
      out.push(finding('packages', 'pkg.popularity_suspect', look.length ? 'medium' : 'low',
        `${r.weeklyDownloads} downloads last week on a ${r.ageDays}-day-old package: popularity may be inflated`, { confidence: 0.4 }));
    }
    if (!r.repository) out.push(finding('packages', 'pkg.no_repository', 'info', 'No source repository listed', { confidence: 0.3 }));
    if (r.deprecated) out.push(finding('packages', 'pkg.deprecated', 'low', `Deprecated: ${r.deprecated}`, { confidence: 0.9 }));
    if (r.maintainers?.length === 1 && (r.ageDays ?? 9999) < 90) {
      out.push(finding('packages', 'pkg.single_new_maintainer', 'info', 'Single maintainer on a young package', { evidence: r.maintainers[0], confidence: 0.3 }));
    }
  }
  const o = osv.status === 'fulfilled' ? osv.value : { vulns: null };
  info.advisories = o.vulns;
  for (const v of o.vulns ?? []) {
    if (v.id.startsWith('MAL-')) {
      out.push(finding('packages', 'pkg.malicious_advisory', 'critical', `Reported as malicious (${v.id})`, { evidence: v.summary || v.id, confidence: 0.95, data: { id: v.id } }));
    }
  }
  const nonMal = (o.vulns ?? []).filter((v) => !v.id.startsWith('MAL-'));
  if (nonMal.length) {
    out.push(finding('packages', 'pkg.vulnerabilities', 'low', `${nonMal.length} known vulnerability advisories (some versions)`,
      { evidence: nonMal.slice(0, 5).map((v) => v.id).join(', '), confidence: 0.6 }));
  }
  const unknown = r.exists === null && o.vulns === null;
  return { findings: out, info, unknown };
}
