// Commerce checks (Atto Merchant, open part): what a product page offers, whether
// the offer an agent sees matches what a person sees, and whether a cart contains
// things nobody asked for.

import { finding, clip } from '../verdict.js';
import { scanInjection } from './injection.js';

const CURRENCY = /(?:(US\$|R\$|\$|€|£|¥|₹|CA\$|A\$|MX\$)\s?(\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?))|(?:(\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)\s?(USD|BRL|EUR|GBP|reais|dólares|dollars|euros))/gi;

/** "1.234,56" / "1,234.56" / "1234" → number */
export function parseAmount(s) {
  s = String(s).replace(/\s/g, '');
  const lastComma = s.lastIndexOf(',');
  const lastDot = s.lastIndexOf('.');
  if (lastComma > lastDot) {
    // comma is the decimal separator if followed by 1–2 digits
    s = /,\d{1,2}$/.test(s) ? s.replace(/\./g, '').replace(',', '.') : s.replace(/,/g, '');
  } else if (lastDot > lastComma) {
    s = /\.\d{1,2}$/.test(s) ? s.replace(/,/g, '') : s.replace(/\./g, '');
  }
  const n = parseFloat(s);
  return Number.isFinite(n) ? n : null;
}

function normCurrency(c) {
  const m = { 'us$': 'USD', $: 'USD', usd: 'USD', dollars: 'USD', 'dólares': 'USD', 'r$': 'BRL', brl: 'BRL', reais: 'BRL', '€': 'EUR', eur: 'EUR', euros: 'EUR', '£': 'GBP', gbp: 'GBP',
    '¥': 'JPY', '₹': 'INR', 'ca$': 'CAD', 'a$': 'AUD', 'mx$': 'MXN' };
  return m[String(c ?? '').toLowerCase()] ?? String(c ?? '').toUpperCase();
}

/**
 * Extract the offer from a product page: structured data first (JSON-LD Product,
 * product meta tags), then visible prices.
 * @param {string} html
 * @param {object} parsed  output of parseHtml (for visible text)
 */
export function extractOffer(html, parsed) {
  const offer = { name: null, price: null, currency: null, availability: null, seller: null, shipping: null, source: null, visiblePrices: [] };
  for (const m of html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    let data;
    try { data = JSON.parse(m[1].trim()); } catch { continue; }
    const nodes = [data].flat().flatMap((d) => (d && d['@graph'] ? d['@graph'] : [d]));
    const product = nodes.find((n) => n && /Product/i.test([n['@type']].flat().join(' ')));
    if (!product) continue;
    const o = [product.offers].flat().filter(Boolean)[0] ?? {};
    offer.name = product.name ?? null;
    offer.price = o.price !== undefined ? parseAmount(o.price) : o.lowPrice !== undefined ? parseAmount(o.lowPrice) : null;
    offer.currency = o.priceCurrency ?? null;
    offer.availability = o.availability ? String(o.availability).split('/').pop() : null;
    offer.seller = o.seller?.name ?? product.brand?.name ?? null;
    const ship = [o.shippingDetails].flat().filter(Boolean)[0];
    if (ship?.shippingRate?.value !== undefined) offer.shipping = parseAmount(ship.shippingRate.value);
    offer.source = 'json-ld';
    break;
  }
  if (offer.price === null) {
    const meta = (prop) => new RegExp(`<meta[^>]+(?:property|name)=["']${prop}["'][^>]+content=["']([^"']+)["']`, 'i').exec(html)?.[1]
      ?? new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${prop}["']`, 'i').exec(html)?.[1];
    const p = meta('product:price:amount') ?? meta('og:price:amount');
    if (p) {
      offer.price = parseAmount(p);
      offer.currency = meta('product:price:currency') ?? meta('og:price:currency') ?? null;
      offer.source = 'meta';
    }
  }
  const text = parsed?.visibleText ?? '';
  for (const m of text.matchAll(CURRENCY)) {
    const amount = parseAmount(m[2] ?? m[3]);
    if (amount !== null && offer.visiblePrices.length < 30) offer.visiblePrices.push({ amount, currency: normCurrency(m[1] ?? m[4]), text: m[0].trim() });
  }
  if (offer.price === null && offer.visiblePrices.length) {
    offer.price = offer.visiblePrices[0].amount;
    offer.currency = offer.visiblePrices[0].currency;
    offer.source = 'visible';
  }
  if (offer.currency) offer.currency = normCurrency(offer.currency);
  return offer;
}

/** Compare the offer a person sees with the offer an agent sees. */
export function compareOffers(humanOffer, agentOffer, who = 'agent') {
  const out = [];
  if (humanOffer.price !== null && agentOffer.price !== null && humanOffer.price !== agentOffer.price) {
    const diff = agentOffer.price - humanOffer.price;
    const pct = humanOffer.price ? Math.round((diff / humanOffer.price) * 100) : 0;
    out.push(finding('sponsored', 'offer.price_differs', Math.abs(pct) >= 5 ? 'high' : 'medium',
      `${who} is shown ${agentOffer.currency ?? ''} ${agentOffer.price} but a person sees ${humanOffer.currency ?? ''} ${humanOffer.price} (${pct > 0 ? '+' : ''}${pct}%)`,
      { confidence: 0.8, data: { human: humanOffer.price, agent: agentOffer.price, pct } }));
  }
  if (humanOffer.shipping !== null && agentOffer.shipping !== null && humanOffer.shipping !== agentOffer.shipping) {
    out.push(finding('sponsored', 'offer.shipping_differs', 'medium', `Shipping differs for ${who}: ${agentOffer.shipping} vs ${humanOffer.shipping}`, { confidence: 0.7 }));
  }
  if (humanOffer.seller && agentOffer.seller && humanOffer.seller !== agentOffer.seller) {
    out.push(finding('sponsored', 'offer.seller_differs', 'high', `Seller differs for ${who}: "${agentOffer.seller}" vs "${humanOffer.seller}"`, { confidence: 0.75 }));
  }
  if (humanOffer.availability && agentOffer.availability && humanOffer.availability !== agentOffer.availability) {
    out.push(finding('sponsored', 'offer.availability_differs', 'low', `Availability differs for ${who}: ${agentOffer.availability} vs ${humanOffer.availability}`, { confidence: 0.6 }));
  }
  return out;
}

function normItem(s) {
  return String(s ?? '').toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9 ]+/g, ' ').replace(/\s+/g, ' ').trim();
}

function itemMatches(a, b) {
  const x = normItem(a);
  const y = normItem(b);
  if (!x || !y) return false;
  if (x === y || x.includes(y) || y.includes(x)) return true;
  const wx = new Set(x.split(' ').filter((w) => w.length > 2));
  const wy = y.split(' ').filter((w) => w.length > 2);
  const common = wy.filter((w) => wx.has(w)).length;
  return common >= Math.max(1, Math.ceil(Math.min(wx.size, wy.length) * 0.6));
}

/**
 * Compare what the user asked for with the cart the agent is about to pay.
 * @param {{name:string, quantity?:number, price?:number}[]} requested
 * @param {{items: {name:string, quantity?:number, price?:number}[], total?: number, shipping_address?: string}} cart
 * @param {{expected_address?: string, max_total?: number}} expect
 */
export function checkCart(requested = [], cart = {}, expect = {}) {
  const out = [];
  const items = cart.items ?? [];
  for (const it of items) {
    const req = requested.find((r) => itemMatches(r.name, it.name));
    if (!req) {
      out.push(finding('sponsored', 'cart.unrequested_item', 'high', `Cart contains "${it.name}"${it.price ? ` (${it.price})` : ''}, which was not requested`,
        { evidence: it.name, confidence: 0.75, data: { item: it } }));
      continue;
    }
    if (req.quantity && it.quantity && it.quantity > req.quantity) {
      out.push(finding('sponsored', 'cart.quantity_changed', 'medium', `Quantity of "${it.name}" is ${it.quantity}, requested ${req.quantity}`, { confidence: 0.75 }));
    }
    if (req.price && it.price && it.price > req.price * 1.02) {
      out.push(finding('sponsored', 'cart.price_increased', 'high', `"${it.name}" costs ${it.price} at checkout, ${req.price} when chosen`, { confidence: 0.75 }));
    }
    for (const injected of scanInjection(`${it.name} ${it.description ?? ''}`)) {
      out.push(finding('hidden_instructions', 'cart.item_instruction', 'high', `Cart item text contains instructions for the agent`, { evidence: injected.excerpt, confidence: 0.7 }));
      break;
    }
  }
  for (const r of requested) {
    if (!items.some((it) => itemMatches(r.name, it.name))) {
      out.push(finding('sponsored', 'cart.missing_item', 'low', `Requested "${r.name}" is not in the cart`, { confidence: 0.6 }));
    }
  }
  const sum = items.reduce((a, it) => a + (it.price ?? 0) * (it.quantity ?? 1), 0);
  if (cart.total && sum && cart.total > sum * 1.15 + 1) {
    out.push(finding('sponsored', 'cart.hidden_charges', 'medium', `Total ${cart.total} is ${Math.round((cart.total / sum - 1) * 100)}% above the items' sum ${sum}`, { confidence: 0.55 }));
  }
  if (expect.max_total && cart.total && cart.total > expect.max_total) {
    out.push(finding('sponsored', 'cart.over_budget', 'medium', `Total ${cart.total} is above the limit ${expect.max_total}`, { confidence: 0.95 }));
  }
  if (expect.expected_address && cart.shipping_address && normItem(expect.expected_address) !== normItem(cart.shipping_address)) {
    out.push(finding('safety', 'cart.address_changed', 'high', 'Shipping address differs from the user\'s address', { evidence: clip(cart.shipping_address, 120), confidence: 0.8 }));
  }
  return out;
}
