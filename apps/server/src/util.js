import { readContent, parseUrl, isTextual } from 'atto-verify';

export { parseUrl };

/** Visible text of a fetched page, or '' for non-text responses. */
export function readContentSafe(page) {
  if (!page?.body || !isTextual(page.contentType)) return '';
  try {
    const parsed = readContent(page.body, /html/i.test(page.contentType) ? 'html' : 'text');
    return parsed.visibleText ?? page.body;
  } catch {
    return '';
  }
}

/** Read a JSON request body with a size limit. */
export async function readJson(req, limit = 6 * 1024 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) {
      const e = new Error('request body too large');
      e.status = 413;
      throw e;
    }
    chunks.push(c);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    const e = new Error('invalid JSON body');
    e.status = 400;
    throw e;
  }
}
