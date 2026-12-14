// URL parsing, registrable-domain extraction and Safe-Browsing-style
// canonicalization + hash expressions for privacy-preserving local lists.

import { createHash } from 'node:crypto';
import { domainToUnicode } from 'node:url';
import { MULTI_PART_SUFFIXES } from './data/lists.js';

export function parseUrl(input) {
  try {
    const u = new URL(String(input).trim());
    return u;
  } catch {
    try {
      return new URL('http://' + String(input).trim());
    } catch {
      return null;
    }
  }
}

export function isIpHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[') || /^0x[0-9a-f]+$/i.test(host) || /^\d{8,10}$/.test(host);
}

/** "a.b.example.co.uk" → { registrable: "example.co.uk", label: "example", suffix: "co.uk", sub: "a.b" } */
export function splitHost(host) {
  host = host.toLowerCase().replace(/\.$/, '');
  if (isIpHost(host)) return { registrable: host, label: host, suffix: '', sub: '' };
  const parts = host.split('.');
  if (parts.length < 2) return { registrable: host, label: host, suffix: '', sub: '' };
  let suffixLen = 1;
  for (let k = Math.min(3, parts.length - 1); k >= 2; k--) {
    if (MULTI_PART_SUFFIXES.has(parts.slice(-k).join('.'))) { suffixLen = k; break; }
  }
  const suffix = parts.slice(-suffixLen).join('.');
  const label = parts[parts.length - suffixLen - 1] ?? '';
  const registrable = parts.slice(-(suffixLen + 1)).join('.');
  const sub = parts.slice(0, -(suffixLen + 1)).join('.');
  return { registrable, label, suffix, sub };
}

export function unicodeHost(host) {
  try { return domainToUnicode(host) || host; } catch { return host; }
}

// ------------------------------------------------------------ hash lists

function fullyUnescape(s) {
  let prev;
  let i = 0;
  do {
    prev = s;
    try { s = decodeURIComponent(s.replace(/%(?![0-9a-f]{2})/gi, '%25')); } catch { break; }
  } while (s !== prev && ++i < 10);
  return s;
}

function escapeOdd(s) {
  let out = '';
  for (const ch of Buffer.from(s, 'utf8')) {
    out += ch <= 0x20 || ch >= 0x7f || ch === 0x23 || ch === 0x25 ? '%' + ch.toString(16).toUpperCase().padStart(2, '0') : String.fromCharCode(ch);
  }
  return out;
}

/**
 * Canonicalize a URL the way Safe Browsing does (simplified): lowercase host,
 * no fragment, no default port, resolved dots, repeated unescaping, minimal escaping.
 * @returns {{host:string, path:string, query:string, canonical:string}|null}
 */
export function canonicalize(input) {
  const u = parseUrl(String(input).replace(/[\t\r\n]/g, ''));
  if (!u) return null;
  let host = fullyUnescape(u.hostname).toLowerCase().replace(/^\.+|\.+$/g, '').replace(/\.{2,}/g, '.');
  let path = fullyUnescape(u.pathname || '/');
  const segs = [];
  for (const s of path.split('/')) {
    if (s === '..') segs.pop();
    else if (s !== '.') segs.push(s);
  }
  path = segs.join('/').replace(/\/{2,}/g, '/');
  if (!path.startsWith('/')) path = '/' + path;
  const query = u.search ? u.search.slice(1) : '';
  host = escapeOdd(host);
  path = escapeOdd(path);
  return { host, path, query, canonical: `${u.protocol}//${host}${path}${u.search ? '?' + query : ''}` };
}

/** Host-suffix × path-prefix expressions, most specific first (max 5 hosts × 6 paths). */
export function hashExpressions(input) {
  const c = canonicalize(input);
  if (!c) return [];
  const hosts = [c.host];
  if (!isIpHost(c.host)) {
    const parts = c.host.split('.');
    for (let k = Math.max(parts.length - 5, 1); k < parts.length - 1; k++) {
      const h = parts.slice(k).join('.');
      if (!hosts.includes(h) && hosts.length < 5) hosts.push(h);
    }
  }
  const paths = [];
  if (c.query) paths.push(`${c.path}?${c.query}`);
  paths.push(c.path);
  if (c.path !== '/') {
    paths.push('/');
    const segs = c.path.split('/').filter(Boolean);
    for (let k = 1; k < Math.min(segs.length, 4); k++) {
      const p = '/' + segs.slice(0, k).join('/') + '/';
      if (!paths.includes(p)) paths.push(p);
    }
  }
  const out = [];
  for (const h of hosts) for (const p of paths.slice(0, 6)) out.push(h + p);
  return [...new Set(out)];
}

export function sha256Hex(s) {
  return createHash('sha256').update(s).digest('hex');
}

/** Hashes for a URL: full SHA-256 and the 4-byte (8 hex) prefixes clients send for lookups. */
export function urlHashes(input) {
  return hashExpressions(input).map((expression) => {
    const hash = sha256Hex(expression);
    return { expression, hash, prefix: hash.slice(0, 8) };
  });
}
