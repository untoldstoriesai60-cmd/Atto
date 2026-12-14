// Minimal robots.txt support for batch collection (the public index harness).
// One-off checks a user asks for are user-initiated fetches; batch runs obey robots.txt.

const cache = new Map();

export function parseRobots(text) {
  const groups = [];
  let current = null;
  let lastWasAgent = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const i = line.indexOf(':');
    if (i < 0) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const val = line.slice(i + 1).trim();
    if (key === 'user-agent') {
      if (!lastWasAgent) { current = { agents: [], rules: [] }; groups.push(current); }
      current.agents.push(val.toLowerCase());
      lastWasAgent = true;
    } else {
      lastWasAgent = false;
      if (!current) continue;
      if (key === 'allow' || key === 'disallow') current.rules.push({ allow: key === 'allow', path: val });
    }
  }
  return groups;
}

function matches(pattern, path) {
  if (pattern === '') return false;
  const re = new RegExp('^' + pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\\\$$/, '$'));
  return re.test(path);
}

/** Longest-match rule for the most specific group naming the agent token (or *). */
export function isAllowedBy(groups, token, path) {
  token = token.toLowerCase();
  let group = groups.find((g) => g.agents.some((a) => a !== '*' && token.includes(a)));
  group ??= groups.find((g) => g.agents.includes('*'));
  if (!group) return true;
  let best = null;
  for (const r of group.rules) {
    if (matches(r.path, path) && (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.allow))) best = r;
  }
  return best ? best.allow : true;
}

export async function robotsAllows(url, token = 'AttoBot', { fetchImpl = globalThis.fetch } = {}) {
  const u = new URL(url);
  const key = u.origin;
  if (!cache.has(key)) {
    cache.set(key, (async () => {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 5000);
        const res = await fetchImpl(`${u.origin}/robots.txt`, { signal: ctrl.signal, headers: { 'user-agent': token } });
        clearTimeout(t);
        if (res.status >= 400 && res.status < 500) return [];
        if (!res.ok) return [{ agents: ['*'], rules: [{ allow: false, path: '/' }] }]; // 5xx: be conservative
        return parseRobots(await res.text());
      } catch {
        return [];
      }
    })());
  }
  return isAllowedBy(await cache.get(key), token, u.pathname + u.search);
}
