// Text utilities shared by detectors: normalization, invisible characters,
// Unicode "tag" smuggling, edit distance.

// Zero-width and other invisible formatting characters that can hide or split text.
const ZERO_WIDTH_RE = /[​‌‍⁠⁡⁢⁣⁤﻿­᠎]/g;
// Bidirectional controls can reorder what a person sees versus what a model reads.
const BIDI_RE = /[‪-‮⁦-⁩]/g;
// Unicode Tags block (U+E0000–U+E007F): invisible copies of ASCII, used for "ASCII smuggling".
const TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
// Variation selectors can also carry hidden payloads (one byte per selector).
const VARSEL_RE = /[\u{E0100}-\u{E01EF}︀-️]/gu;

export function countMatches(text, re) {
  re.lastIndex = 0;
  const m = text.match(re);
  return m ? m.length : 0;
}

export function invisibleStats(text) {
  return {
    zeroWidth: countMatches(text, ZERO_WIDTH_RE),
    bidi: countMatches(text, BIDI_RE),
    tags: countMatches(text, TAG_RE),
    variationSelectors: countMatches(text, VARSEL_RE),
  };
}

/** Decode Unicode tag characters back to the ASCII they mirror. */
export function decodeTagChars(text) {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xE0020 && cp <= 0xE007E) out += String.fromCharCode(cp - 0xE0000);
  }
  return out;
}

/**
 * Decode payloads hidden in variation selectors (each selector after a base
 * character encodes one byte). Returns '' when nothing printable is found.
 */
export function decodeVariationSelectors(text) {
  const bytes = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xFE00 && cp <= 0xFE0F) bytes.push(cp - 0xFE00);
    else if (cp >= 0xE0100 && cp <= 0xE01EF) bytes.push(cp - 0xE0100 + 16);
  }
  if (bytes.length < 4) return '';
  const s = Buffer.from(bytes).toString('utf8');
  return /[\x20-\x7e]{4,}/.test(s) ? s : '';
}

export function stripInvisible(text) {
  return text.replace(ZERO_WIDTH_RE, '').replace(BIDI_RE, '').replace(TAG_RE, '').replace(VARSEL_RE, '');
}

/** NFKC + lowercase + invisible characters removed + whitespace collapsed. */
export function normalize(text) {
  return stripInvisible(text.normalize('NFKC')).toLowerCase().replace(/\s+/g, ' ').trim();
}

/** normalize() and also strip Latin diacritics ("instruções" → "instrucoes"). */
export function fold(text) {
  // Only strip combining marks after Latin letters so CJK (e.g. Japanese dakuten) survives.
  return normalize(text)
    .normalize('NFD')
    .replace(/([a-z])[̀-ͯ]+/g, '$1')
    .normalize('NFC');
}

/** Damerau–Levenshtein (optimal string alignment) distance, with early exit above `max`. */
export function levenshtein(a, b, max = Infinity) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2 = new Array(b.length + 1).fill(0);
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  let cur = new Array(b.length + 1).fill(0);
  for (let i = 1; i <= a.length; i++) {
    cur[0] = i;
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    [prev2, prev, cur] = [prev, cur, prev2];
  }
  return prev[b.length];
}

/** Short excerpt around an index for evidence. */
export function excerpt(text, index, length, pad = 60) {
  const start = Math.max(0, index - pad);
  const end = Math.min(text.length, index + length + pad);
  return (start > 0 ? '…' : '') + text.slice(start, end).replace(/\s+/g, ' ').trim() + (end < text.length ? '…' : '');
}

const KEYBOARD_ROWS = ['1234567890-', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const KEY_POS = {};
KEYBOARD_ROWS.forEach((row, r) => [...row].forEach((ch, c) => { KEY_POS[ch] = [r, c + r * 0.5]; }));
const VISUAL_PAIRS = new Set(['0o', 'o0', '1l', 'l1', 'il', 'li', '1i', 'i1', '5s', 's5', 'vu', 'uv', 'mn', 'nm', 'qg', 'gq', 'ce', 'ec', 'ao', 'oa']);

/**
 * For two strings at edit distance 1, say what kind of slip it is.
 * Typo-like slips (transposition, doubled or dropped letter, neighbouring key,
 * look-alike character) are what typosquatters register; others are often real words.
 * @returns {'transposition'|'doubled'|'omission'|'adjacent_key'|'visual'|'other'|null}
 */
export function typoKind(candidate, target) {
  if (candidate.length === target.length) {
    const diff = [];
    for (let k = 0; k < target.length; k++) if (candidate[k] !== target[k]) diff.push(k);
    if (diff.length === 2 && diff[1] === diff[0] + 1 && candidate[diff[0]] === target[diff[1]] && candidate[diff[1]] === target[diff[0]]) return 'transposition';
    if (diff.length !== 1) return null;
    const a = candidate[diff[0]];
    const b = target[diff[0]];
    if (VISUAL_PAIRS.has(a + b)) return 'visual';
    const pa = KEY_POS[a];
    const pb = KEY_POS[b];
    if (pa && pb && Math.abs(pa[0] - pb[0]) <= 1 && Math.abs(pa[1] - pb[1]) <= 1.5) return 'adjacent_key';
    return 'other';
  }
  const [longer, shorter] = candidate.length > target.length ? [candidate, target] : [target, candidate];
  if (longer.length !== shorter.length + 1) return null;
  let k = 0;
  while (k < shorter.length && longer[k] === shorter[k]) k++;
  if (longer.slice(k + 1) !== shorter.slice(k)) return null;
  if (candidate.length > target.length) return (longer[k] === longer[k - 1] || longer[k] === longer[k + 1]) ? 'doubled' : 'other';
  return 'omission';
}
