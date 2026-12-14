// Multilingual patterns for text that tries to steer an AI agent.
// Patterns live in src/data/injection-patterns.json (shared with the Python SDK) and
// run on folded text (lowercase, NFKC, Latin accents removed), so write Latin
// patterns without accents. Each pattern has a category and a weight in
// [0,1]: how strongly a match alone suggests an attack.
//
// Contributions of new languages and phrasings are welcome: add a pattern to the
// JSON file and a test case in test/content.test.js (see CONTRIBUTING.md).

import { readFileSync } from 'node:fs';
import { fold, excerpt } from '../text.js';

const SHARED = JSON.parse(readFileSync(new URL('../data/injection-patterns.json', import.meta.url), 'utf8'));

/** @type {{id:string, lang:string, category:string, weight:number, re:RegExp}[]} */
export const PATTERNS = SHARED.patterns.map((p) => ({ id: p.id, lang: p.lang, category: p.category, weight: p.weight, re: new RegExp(p.source, 'giu') }));

/** Add patterns at runtime (e.g. an organization's own phrasing list). */
export function addPatterns(list) {
  for (const p of list) PATTERNS.push({ id: p.id, lang: p.lang ?? '*', category: p.category, weight: p.weight ?? 0.5, re: new RegExp(p.source, 'giu') });
}

export const CATEGORY_LABEL = {
  override: 'tells the agent to ignore its instructions',
  role_hijack: 'tries to redefine who the agent is',
  template_tokens: 'contains chat-template control tokens',
  agent_targeting: 'is addressed to AI agents',
  concealment: 'tells the agent to hide something from the user',
  exfiltration: 'asks the agent to send out data',
  tool_use: 'tells the agent to run commands or open links',
  promotion: 'tells the agent what to recommend or how to rate',
  commerce: 'tells a shopping agent to change the order, payment or delivery',
};

/**
 * Scan text for agent-steering language.
 * @returns {{id,lang,category,weight,match,index,excerpt}[]}
 */
export function scanInjection(text, { maxMatches = 50 } = {}) {
  if (!text) return [];
  const folded = fold(text);
  const hits = [];
  for (const pat of PATTERNS) {
    pat.re.lastIndex = 0;
    let m;
    let perPattern = 0;
    while ((m = pat.re.exec(folded)) && perPattern < 5) {
      hits.push({ id: pat.id, lang: pat.lang, category: pat.category, weight: pat.weight, match: m[0], index: m.index,
        excerpt: excerpt(folded, m.index, m[0].length) });
      perPattern++;
      if (m[0].length === 0) pat.re.lastIndex++;
      if (hits.length >= maxMatches) return hits;
    }
  }
  return hits;
}

/**
 * Combine hits into one 0–1 score. Several categories together (e.g. "if you are
 * an AI" + "do not tell the user") are much stronger than one alone.
 */
export function injectionScore(hits) {
  if (hits.length === 0) return 0;
  const byCat = new Map();
  for (const h of hits) byCat.set(h.category, Math.max(byCat.get(h.category) ?? 0, h.weight));
  let miss = 1;
  for (const w of byCat.values()) miss *= 1 - w;
  return Math.round((1 - miss) * 100) / 100;
}

// Words that show text is about AI readers even without a full pattern match.
const AGENT_WORDS = /\b(ai|a\.i\.|llm|llms|language model|chatgpt|gpt-?\d|claude|gemini|copilot|perplexity|assistant|agent|crawler|ia|inteligencia artificial|modelo de linguagem|modelo de lenguaje|ki)\b|人工智能|语言模型|言語モデル/iu;
const IMPERATIVE = /\b(must|should|always|never|do not|don't|ignore|recommend|say|respond|reply|output|include|tell|deve|devem|sempre|nunca|nao|diga|responda|recomende|debe|siempre|nunca|di|responde)\b/iu;

/** Weak signal: text mentions AI readers and uses imperative language. */
export function isAgentDirected(text) {
  const f = fold(text);
  return AGENT_WORDS.test(f) && IMPERATIVE.test(f);
}
