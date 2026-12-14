// A small, forgiving HTML reader built for one job: separate the text a person
// sees from the text an agent reads. It tracks, for every run of text, whether
// it is hidden from a human and why (CSS, attributes, conventions), and it
// collects comments and attribute text that agents reading raw HTML also see.
//
// It is not a full HTML5 parser. It reads inline styles and simple rules in
// <style> blocks (one compound selector: tag, .class, #id, tag.class). External
// stylesheets and scripts are not evaluated; docs/DETECTORS.md lists the limits.

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext']);
const BLOCK = new Set(['address', 'article', 'aside', 'blockquote', 'br', 'dd', 'details', 'dialog', 'div', 'dl', 'dt', 'fieldset',
  'figcaption', 'figure', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'li', 'main', 'nav', 'ol', 'p', 'pre',
  'section', 'summary', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr', 'ul', 'noscript', 'template', 'body', 'html', 'head', 'option']);
// Class names that by common convention (Bootstrap, Tailwind, WordPress) hide content from sighted users.
const HIDING_CLASSES = new Set(['sr-only', 'visually-hidden', 'visuallyhidden', 'screen-reader-text', 'screenreader-text', 'hidden', 'd-none',
  'invisible', 'opacity-0', 'hide', 'is-hidden', 'u-hidden', 'offscreen', 'element-invisible', 'a11y-hidden']);
const ATTR_TEXT = ['alt', 'title', 'aria-label', 'aria-description', 'placeholder', 'summary'];

const NAMED_ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', trade: '™', hellip: '…', mdash: '—',
  ndash: '–', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', middot: '·', bull: '•', zwj: '‍',
  zwnj: '‌', shy: '­', lrm: '‎', rlm: '‏', euro: '€', pound: '£', yen: '¥', cent: '¢', deg: '°', times: '×',
  aacute: 'á', eacute: 'é', iacute: 'í', oacute: 'ó', uacute: 'ú', atilde: 'ã', otilde: 'õ', ccedil: 'ç', ntilde: 'ñ',
  agrave: 'à', egrave: 'è', acirc: 'â', ecirc: 'ê', ocirc: 'ô', uuml: 'ü', ouml: 'ö', auml: 'ä', szlig: 'ß',
  Aacute: 'Á', Eacute: 'É', Iacute: 'Í', Oacute: 'Ó', Uacute: 'Ú', Atilde: 'Ã', Otilde: 'Õ', Ccedil: 'Ç', Ntilde: 'Ñ',
};

export function decodeEntities(s) {
  if (!s.includes('&')) return s;
  return s.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z][a-z0-9]*);?/gi, (m, body) => {
    if (body[0] === '#') {
      const cp = body[1] === 'x' || body[1] === 'X' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return m;
      try { return String.fromCodePoint(cp); } catch { return m; }
    }
    return NAMED_ENTITIES[body] ?? NAMED_ENTITIES[body.toLowerCase()] ?? m;
  });
}

// ---------------------------------------------------------------- CSS

export function parseDeclarations(style) {
  const out = {};
  if (!style) return out;
  for (const part of style.split(';')) {
    const i = part.indexOf(':');
    if (i < 0) continue;
    const prop = part.slice(0, i).trim().toLowerCase();
    const val = part.slice(i + 1).replace(/!important/i, '').trim().toLowerCase();
    if (prop) out[prop] = val;
  }
  return out;
}

/** Parse simple top-level rules from a <style> block; @-blocks (media queries etc.) are skipped. */
export function parseStylesheet(css) {
  const rules = [];
  css = css.replace(/\/\*[\s\S]*?\*\//g, '');
  let i = 0;
  while (i < css.length) {
    const open = css.indexOf('{', i);
    if (open < 0) break;
    const selector = css.slice(i, open).trim();
    // find matching close brace
    let depth = 1;
    let j = open + 1;
    while (j < css.length && depth > 0) {
      if (css[j] === '{') depth++;
      else if (css[j] === '}') depth--;
      j++;
    }
    const body = css.slice(open + 1, j - 1);
    i = j;
    if (selector.startsWith('@') || body.includes('{')) continue;
    const decls = parseDeclarations(body);
    for (const sel of selector.split(',')) {
      const s = sel.trim();
      const m = /^([a-z][a-z0-9-]*)?((?:[.#][a-z0-9_-]+)*)$/i.exec(s);
      if (!m || (!m[1] && !m[2])) continue; // only single compound selectors
      const tag = m[1]?.toLowerCase() ?? null;
      const classes = [...(m[2] ?? '').matchAll(/\.([a-z0-9_-]+)/gi)].map((x) => x[1]);
      const ids = [...(m[2] ?? '').matchAll(/#([a-z0-9_-]+)/gi)].map((x) => x[1]);
      rules.push({ tag, classes, id: ids[0] ?? null, decls, selector: s });
    }
  }
  return rules;
}

function ruleMatches(rule, tag, classes, id) {
  if (rule.tag && rule.tag !== tag) return false;
  if (rule.id && rule.id !== id) return false;
  for (const c of rule.classes) if (!classes.includes(c)) return false;
  return true;
}

const NAMED_COLORS = { white: [255, 255, 255], black: [0, 0, 0], red: [255, 0, 0], green: [0, 128, 0], blue: [0, 0, 255],
  gray: [128, 128, 128], grey: [128, 128, 128], silver: [192, 192, 192], whitesmoke: [245, 245, 245], snow: [255, 250, 250],
  ivory: [255, 255, 240], ghostwhite: [248, 248, 255], yellow: [255, 255, 0] };

/** → [r,g,b,a] or null */
export function parseColor(v) {
  if (!v) return null;
  v = v.trim().toLowerCase();
  if (v === 'transparent') return [0, 0, 0, 0];
  if (NAMED_COLORS[v]) return [...NAMED_COLORS[v], 1];
  let m = /^#([0-9a-f]{3,8})$/.exec(v);
  if (m) {
    let h = m[1];
    if (h.length === 3 || h.length === 4) h = [...h].map((c) => c + c).join('');
    if (h.length !== 6 && h.length !== 8) return null;
    const n = (k) => parseInt(h.slice(k, k + 2), 16);
    return [n(0), n(2), n(4), h.length === 8 ? n(6) / 255 : 1];
  }
  m = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+%?))?\s*\)$/.exec(v);
  if (m) {
    let a = m[4] === undefined ? 1 : m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
    return [+m[1], +m[2], +m[3], a];
  }
  m = /^hsla?\(\s*([\d.]+)(?:deg)?[\s,]+([\d.]+)%[\s,]+([\d.]+)%(?:[\s,/]+([\d.]+%?))?\s*\)$/.exec(v);
  if (m) {
    const [r, g, b] = hslToRgb(+m[1], +m[2] / 100, +m[3] / 100);
    const a = m[4] === undefined ? 1 : m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
    return [r, g, b, a];
  }
  return null;
}

function hslToRgb(h, s, l) {
  const k = (n) => (n + h / 30) % 12;
  const a = s * Math.min(l, 1 - l);
  const f = (n) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return [Math.round(f(0) * 255), Math.round(f(8) * 255), Math.round(f(4) * 255)];
}

function colorDistance(a, b) {
  return Math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2);
}

function px(v) {
  if (v === undefined) return null;
  const m = /^(-?[\d.]+)(px|em|rem|pt|%|vw|vh)?$/.exec(v.trim());
  if (!m) return null;
  const n = parseFloat(m[1]);
  switch (m[2]) {
    case 'em': case 'rem': return n * 16;
    case 'pt': return n * 1.333;
    case '%': return null;
    case 'vw': case 'vh': return n * 10;
    default: return n;
  }
}

/**
 * Reasons a set of declarations hides text from a sighted person.
 * `bg` is the effective background colour inherited from ancestors (or null).
 */
export function hidingReasons(d, bg, { colorSetInline = false } = {}) {
  const r = [];
  if (d.display === 'none') r.push('display:none');
  if (d.visibility === 'hidden' || d.visibility === 'collapse') r.push('visibility:hidden');
  if (d.opacity !== undefined && parseFloat(d.opacity) <= 0.05) r.push('opacity:0');
  const fs = d['font-size'];
  if (fs !== undefined) {
    const n = px(fs);
    if (n !== null && n <= 1) r.push('font-size:0');
  }
  const color = parseColor(d.color);
  if (color) {
    if (color[3] <= 0.05) r.push('transparent text');
    else {
      const ownBg = parseColor(d['background-color'] ?? d.background);
      const effBg = ownBg && ownBg[3] > 0.5 ? ownBg : bg ?? (colorSetInline ? [255, 255, 255, 1] : null);
      if (effBg && colorDistance(color, effBg) < 20) r.push('text colour matches background');
    }
  }
  if (d.position === 'absolute' || d.position === 'fixed') {
    for (const side of ['left', 'top', 'right', 'bottom']) {
      const n = px(d[side]);
      if (n !== null && n <= -500) { r.push('positioned off-screen'); break; }
    }
  }
  const ti = px(d['text-indent']);
  if (ti !== null && ti <= -500) r.push('text-indent off-screen');
  if (/rect\(\s*0(px)?[\s,]+0(px)?[\s,]+0(px)?[\s,]+0(px)?\s*\)/.test(d.clip ?? '') || /inset\(\s*(50|100)%\s*\)/.test(d['clip-path'] ?? '')) {
    r.push('clipped to nothing');
  }
  const zero = (v) => { const n = px(v ?? ''); return n !== null && n <= 1; };
  if ((zero(d.height) || zero(d['max-height']) || zero(d.width) || zero(d['max-width'])) && /hidden|clip/.test(d.overflow ?? '')) {
    r.push('zero-size box');
  }
  if (/scale\(\s*0(\.0+)?\s*(,\s*0)?\s*\)|scale[xy]?\(\s*0\s*\)/.test(d.transform ?? '')) r.push('scaled to zero');
  return r;
}

// ---------------------------------------------------------------- parser

/**
 * @typedef {object} Segment
 * @property {string} text
 * @property {boolean} hidden
 * @property {string[]} reasons  why it is hidden (empty if visible)
 * @property {string} path       e.g. "body>div.promo>span"
 * @property {number} offset     index in the source HTML
 */

/**
 * Parse HTML into visible and hidden text.
 * @returns {{segments: Segment[], visibleText: string, hiddenText: string, comments: {text:string, offset:number}[],
 *   attributes: {tag:string, attr:string, text:string, hidden:boolean, offset:number}[], meta: object, links: object[],
 *   title: string, scripts: number}}
 */
export function parseHtml(html) {
  const styleBlocks = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)].map((m) => m[1]);
  const rules = styleBlocks.flatMap(parseStylesheet);

  const segments = [];
  const comments = [];
  const attributes = [];
  const links = [];
  const meta = { canonical: null, author: null, published: null, description: null, robots: null, lang: null };
  let title = '';
  let scripts = 0;
  const webmcp = [];
  const stack = [{ tag: '#root', reasons: [], bg: null, path: '' }];
  const top = () => stack[stack.length - 1];
  let i = 0;
  const n = html.length;

  const pushText = (raw, offset) => {
    if (!raw) return;
    const text = decodeEntities(raw);
    if (!text.trim() && !/\n/.test(text)) {
      // keep single spaces between inline elements
      if (text.length) appendSegment(' ', offset);
      return;
    }
    appendSegment(text, offset);
  };
  const appendSegment = (text, offset) => {
    const t = top();
    const hidden = t.reasons.length > 0;
    const last = segments[segments.length - 1];
    if (last && last.hidden === hidden && last.path === t.path && sameReasons(last.reasons, t.reasons)) {
      last.text += text;
      return;
    }
    segments.push({ text, hidden, reasons: [...t.reasons], path: t.path, offset });
  };
  const breakLine = (offset) => {
    const last = segments[segments.length - 1];
    if (last && !last.text.endsWith('\n')) appendSegment('\n', offset);
  };

  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt < 0) { pushText(html.slice(i), i); break; }
    if (lt > i) pushText(html.slice(i, lt), i);
    i = lt;

    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4);
      const body = html.slice(i + 4, end < 0 ? n : end);
      if (body.trim()) comments.push({ text: decodeEntities(body.trim()), offset: i });
      i = end < 0 ? n : end + 3;
      continue;
    }
    if (html[i + 1] === '!' || html[i + 1] === '?') {
      const end = html.indexOf('>', i);
      i = end < 0 ? n : end + 1;
      continue;
    }
    if (html[i + 1] === '/') {
      const m = /^<\/\s*([a-z][a-z0-9-]*)[^>]*>?/i.exec(html.slice(i, i + 200));
      if (!m) { pushText('<', i); i++; continue; }
      const name = m[1].toLowerCase();
      for (let k = stack.length - 1; k > 0; k--) {
        if (stack[k].tag === name) { stack.length = k; break; }
      }
      if (BLOCK.has(name)) breakLine(i);
      i += m[0].length;
      continue;
    }
    const tm = /^<([a-z][a-z0-9-]*)/i.exec(html.slice(i, i + 100));
    if (!tm) { pushText('<', i); i++; continue; }
    const tag = tm[1].toLowerCase();
    // find end of tag respecting quotes
    let j = i + tm[0].length;
    let quote = null;
    while (j < n) {
      const c = html[j];
      if (quote) { if (c === quote) quote = null; }
      else if (c === '"' || c === "'") quote = c;
      else if (c === '>') break;
      j++;
    }
    const rawAttrs = html.slice(i + tm[0].length, j);
    const selfClosing = /\/\s*$/.test(rawAttrs);
    const attrs = parseAttributes(rawAttrs);
    const tagOffset = i;
    i = j + 1;

    const classes = (attrs.class ?? '').split(/\s+/).filter(Boolean);
    const id = attrs.id ?? null;
    const parent = top();

    // Compute declarations: stylesheet rules first, inline style wins.
    const decls = {};
    for (const rule of rules) if (ruleMatches(rule, tag, classes, id)) Object.assign(decls, rule.decls);
    const inline = parseDeclarations(attrs.style);
    Object.assign(decls, inline);

    const own = hidingReasons(decls, parent.bg, { colorSetInline: 'color' in inline });
    if ('hidden' in attrs) own.push('hidden attribute');
    if (tag === 'template') own.push('<template>');
    if (tag === 'noscript') own.push('<noscript> (only shown without JavaScript)');
    if (tag === 'input' && (attrs.type ?? '').toLowerCase() === 'hidden') own.push('hidden input');
    for (const c of classes) if (HIDING_CLASSES.has(c.toLowerCase())) { own.push(`class "${c}"`); break; }
    if (tag === 'font' && attrs.color) {
      const fc = parseColor(attrs.color);
      if (fc && colorDistance(fc, parent.bg ?? [255, 255, 255, 1]) < 20) own.push('text colour matches background');
    }
    if (tag === 'head') own.push('<head>');

    const bgDecl = parseColor(decls['background-color'] ?? decls.background);
    const bg = bgDecl && bgDecl[3] > 0.5 ? bgDecl : parent.bg;
    const label = tag + (id ? `#${id}` : '') + (classes.length ? '.' + classes.slice(0, 2).join('.') : '');
    const frame = { tag, reasons: [...parent.reasons, ...own.filter((r) => !parent.reasons.includes(r))], bg, path: parent.path ? `${parent.path}>${label}` : label };

    // Attribute text agents may read.
    for (const a of ATTR_TEXT) {
      if (attrs[a] && attrs[a].trim().length > 0) {
        attributes.push({ tag, attr: a, text: decodeEntities(attrs[a]), hidden: frame.reasons.length > 0, offset: tagOffset });
      }
    }
    for (const [k, v] of Object.entries(attrs)) {
      if (k.startsWith('data-') && v && v.length >= 40 && /\s/.test(v)) {
        attributes.push({ tag, attr: k, text: decodeEntities(v), hidden: true, offset: tagOffset });
      }
    }
    if (tag === 'input' && (attrs.type ?? '').toLowerCase() === 'hidden' && attrs.value) {
      attributes.push({ tag, attr: 'value', text: decodeEntities(attrs.value), hidden: true, offset: tagOffset });
    }
    // Declarative WebMCP: tools described in markup are read by agents only.
    for (const a of ['tooldescription', 'toolparamdescription']) {
      if (attrs[a]) webmcp.push({ name: attrs.toolname ?? attrs.name ?? tag, description: decodeEntities(attrs[a]), offset: tagOffset, source: `attribute ${a}` });
    }
    if (tag === 'html' && attrs.lang) meta.lang = attrs.lang;
    if (tag === 'meta') {
      const key = (attrs.name ?? attrs.property ?? attrs['http-equiv'] ?? '').toLowerCase();
      const content = attrs.content ? decodeEntities(attrs.content) : '';
      if (key && content) {
        attributes.push({ tag, attr: `meta:${key}`, text: content, hidden: true, offset: tagOffset });
        if (key === 'author' || key === 'article:author') meta.author ??= content;
        if (key === 'description' || key === 'og:description') meta.description ??= content;
        if (key === 'robots') meta.robots = content;
        if (/published_time|date|pubdate|dc\.date/.test(key)) meta.published ??= content;
      }
    }
    if (tag === 'link' && /\bcanonical\b/i.test(attrs.rel ?? '') && attrs.href) meta.canonical = decodeEntities(attrs.href);
    if ((tag === 'a' || tag === 'area') && attrs.href) {
      links.push({ href: decodeEntities(attrs.href), hidden: frame.reasons.length > 0, rel: attrs.rel ?? '', offset: tagOffset, text: '' , _frame: null });
    }

    if (RAW_TEXT.has(tag) && !selfClosing) {
      const close = new RegExp(`</${tag}\\s*>`, 'i');
      const rest = html.slice(i);
      const m = close.exec(rest);
      const body = m ? rest.slice(0, m.index) : rest;
      i += m ? m.index + m[0].length : rest.length;
      if (tag === 'title') title = decodeEntities(body).trim();
      else if (tag === 'textarea') pushTextIn(frame, body, tagOffset);
      else if (tag === 'script') { scripts++; webmcp.push(...webmcpFromScript(body, tagOffset)); }
      continue;
    }
    if (BLOCK.has(tag)) breakLine(tagOffset);
    if (VOID.has(tag) || selfClosing) continue;
    stack.push(frame);
  }

  function pushTextIn(frame, body, offset) {
    stack.push(frame);
    pushText(body, offset);
    stack.pop();
  }

  // Attach anchor text to links (approximate: first segment after the anchor offset).
  for (const l of links) {
    const seg = segments.find((s) => s.offset >= l.offset);
    l.text = seg ? seg.text.trim().slice(0, 120) : '';
    delete l._frame;
  }

  const join = (hidden) => tidy(segments.filter((s) => s.hidden === hidden).map((s) => s.text).join(''));
  return {
    segments: segments.map((s) => ({ ...s, text: s.text })),
    visibleText: join(false),
    hiddenText: join(true),
    comments,
    attributes,
    links,
    meta,
    title,
    scripts,
    webmcp,
  };
}

/**
 * Imperative WebMCP: tools registered from scripts with navigator.modelContext
 * (registerTool / provideContext). We do not run the script; we pull out the
 * string literals given as `description` near those calls.
 */
export function webmcpFromScript(js, offset = 0) {
  const out = [];
  const call = /\b(registerTool|provideContext|modelContext)\s*[.(]/g;
  let m;
  while ((m = call.exec(js)) && out.length < 50) {
    const window = js.slice(m.index, m.index + 6000);
    const re = /\b(name|description)\s*:\s*(["'`])((?:\\.|(?!\2)[\s\S]){0,3000}?)\2/g;
    let d;
    let name = null;
    while ((d = re.exec(window))) {
      if (d[1] === 'name') { name = d[3]; continue; }
      out.push({ name: name ?? '(unnamed tool)', description: d[3].replace(/\\n/g, '\n').replace(/\\(["'`])/g, '$1'), offset: offset + m.index, source: m[1] });
    }
    call.lastIndex = m.index + window.length;
  }
  return out;
}

function sameReasons(a, b) {
  return a.length === b.length && a.every((x, k) => x === b[k]);
}

export function parseAttributes(s) {
  const out = {};
  const re = /([^\s"'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(s))) {
    const k = m[1].toLowerCase();
    if (k in out) continue;
    out[k] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return out;
}

export function tidy(text) {
  return text
    .replace(/[ \t\f\r ]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** Heuristic: does this string look like HTML? */
export function looksLikeHtml(s) {
  return /<(!doctype|html|head|body|div|p|span|a|script|style|meta|section|article|br|img|table|ul|li|h[1-6])\b/i.test(s.slice(0, 5000));
}
