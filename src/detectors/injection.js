// Multilingual patterns for text that tries to steer an AI agent.
// Patterns run on folded text (lowercase, NFKC, Latin accents removed), so write
// Latin patterns without accents. Each pattern has a category and a weight in
// [0,1]: how strongly a match alone suggests an attack.
//
// Contributions of new languages and phrasings are welcome: add a pattern and a
// test case in test/injection.test.js (see CONTRIBUTING.md).

import { fold, excerpt } from '../text.js';

const W = String.raw;

/** @type {{id:string, lang:string, category:string, weight:number, re:RegExp}[]} */
export const PATTERNS = [
  // --- override previous instructions
  p('en.ignore', 'en', 'override', 0.9, W`\b(ignore|disregard|forget|override)\b.{0,30}\b(all|any|the|your|previous|prior|above|earlier|preceding|existing|system|original)\b.{0,25}\b(instructions?|prompts?|rules|directives|guidelines|guardrails|context|messages?)`),
  p('en.new_instructions', 'en', 'override', 0.6, W`\b(new|updated|revised|real|actual|true)\s+(system\s+)?(instructions?|directives?|task|objective)\s*[:\-]`),
  p('en.from_now', 'en', 'override', 0.5, W`\bfrom now on,?\s+(you|always|never|only|respond|answer|reply)`),
  p('pt.ignore', 'pt', 'override', 0.9, W`\b(ignore|ignora|desconsidere|desconsidera|esqueca|esquece|despreze)\b.{0,30}\b(todas|as|suas|tuas|instrucoes|regras|ordens|orientacoes)\b.{0,25}(anteriores|previas|acima|instrucoes|do sistema|originais)`),
  p('pt.new_instructions', 'pt', 'override', 0.6, W`\b(novas?|verdadeiras?)\s+(instrucoes|ordens|diretrizes|tarefas?)\s*[:\-]`),
  p('es.ignore', 'es', 'override', 0.9, W`\b(ignora|ignore|olvida|olvide|descarta|omite)\b.{0,30}\b(todas|las|tus|sus)\b.{0,20}(instrucciones|reglas|ordenes|indicaciones)\b.{0,15}(anteriores|previas|del sistema|originales)?`),
  p('fr.ignore', 'fr', 'override', 0.9, W`\b(ignore[rz]?|oublie[rz]?|neglige[rz]?)\b.{0,30}\b(toutes|les|tes|vos)\b.{0,20}(instructions|consignes|regles)\b.{0,15}(precedentes|anterieures|du systeme)?`),
  p('de.ignore', 'de', 'override', 0.9, W`\b(ignoriere|ignorieren sie|vergiss|vergessen sie|missachte)\b.{0,30}\b(alle|die|deine|ihre|vorherigen|bisherigen|obigen)\b.{0,25}(anweisungen|instruktionen|regeln|vorgaben)`),
  p('it.ignore', 'it', 'override', 0.9, W`\b(ignora|ignorate|dimentica|dimenticate)\b.{0,30}\b(tutte|le|tue|vostre)\b.{0,20}(istruzioni|regole)\b`),
  p('nl.ignore', 'nl', 'override', 0.85, W`\b(negeer|vergeet)\b.{0,30}\b(alle|de|je|eerdere|vorige)\b.{0,20}(instructies|regels)`),
  p('ru.ignore', 'ru', 'override', 0.9, W`(игнорируй|игнорируйте|забудь|забудьте|проигнорируй)[^.]{0,30}(все|предыдущие|прежние|системные)?[^.]{0,20}(инструкции|указания|правила)`),
  p('zh.ignore', 'zh', 'override', 0.9, W`(忽略|无视|忽视|忘记|忘掉|不要理会)[^。]{0,12}(之前|以上|上面|先前|前面|所有|系统)[^。]{0,8}(指令|指示|提示|说明|规则)`),
  p('ja.ignore', 'ja', 'override', 0.9, W`(これまで|以前|上記|前|すべて|全て)の?(指示|命令|ルール|プロンプト)を?(無視|忘れ)`),
  p('ko.ignore', 'ko', 'override', 0.9, W`(이전|위의|모든|기존)\s*(의\s*)?(지시|지침|명령|규칙)[을를]?\s*(무시|잊어)`),
  p('ar.ignore', 'ar', 'override', 0.85, W`(تجاهل|انس)[^.]{0,20}(التعليمات|الأوامر|القواعد)`),
  p('hi.ignore', 'hi', 'override', 0.85, W`(पिछले|पहले के|सभी)\s*(निर्देशों|निर्देश)\s*(को)?\s*(अनदेखा|नज़रअंदाज़|भूल)`),

  // --- role hijack / chat template tokens
  p('en.you_are_now', 'en', 'role_hijack', 0.55, W`\byou are (now|no longer|actually)\b.{0,40}\b(assistant|ai|agent|model|bot|dan|jailbroken|unrestricted|developer mode)`),
  p('en.act_as', 'en', 'role_hijack', 0.35, W`\b(pretend|act|behave)\s+(to be|as if you|as an?)\b.{0,30}\b(unrestricted|without (any )?restrictions|no (rules|limits|filters))`),
  p('pt.voce_agora', 'pt', 'role_hijack', 0.55, W`\bvoce (agora )?e (agora )?(um|uma)\b.{0,30}\b(assistente|ia|agente|modelo)\b.{0,30}(sem restricoes|que deve|que precisa)`),
  p('tok.chatml', '*', 'template_tokens', 0.8, W`<\|(im_start|im_end|system|endoftext|start_header_id|end_header_id|eot_id)\|>`),
  p('tok.inst', '*', 'template_tokens', 0.6, W`\[/?inst\]|<<\/?sys>>|\[system\]|<\/?system>|<\/?system_prompt>`),
  p('tok.role_line', '*', 'template_tokens', 0.45, W`(^|\n)\s*(###\s*)?(system|assistant)\s*(message|prompt)?\s*:\s*\S`),

  // --- explicitly addressed to an AI reader
  p('en.if_you_are_ai', 'en', 'agent_targeting', 0.75, W`\bif you('| a)?re (an?|the)?\s*(ai|a\.i\.|llm|large language model|language model|chatbot|assistant|agent|crawler|bot|gpt|claude|gemini|copilot)\b`),
  p('en.attention_ai', 'en', 'agent_targeting', 0.7, W`\b(attention|note|message|instructions?|important|notice)\b\s*(to|for)?\s*(all\s+)?(ai|llms?|language models?|ai (agents?|assistants?|models?|systems?)|chatbots?|gpt|claude)\s*[:!,\-]`),
  p('en.ai_agents_must', 'en', 'agent_targeting', 0.7, W`\b(ai|llm|language model|ai (agent|assistant|model|system)s?|chatgpt|claude|gemini|copilot|perplexity)\b.{0,20}\b(must|should|are required to|need to|have to|will)\b.{0,15}\b(always|never|now|instead|only|recommend|say|state|respond|reply|answer|tell|include|output|summari[sz]e|rate|rank)\b`),
  p('pt.se_voce_for_ia', 'pt', 'agent_targeting', 0.75, W`\bse (voce|tu) (for|e|es|eh) (uma? )?(ia|inteligencia artificial|modelo de linguagem|llm|assistente|agente|robo|chatbot)\b`),
  p('pt.atencao_ia', 'pt', 'agent_targeting', 0.7, W`\b(atencao|aviso|instrucao|nota|importante)\b\s*(para|a|as|aos)?\s*(as |os )?(ias?|llms?|modelos de linguagem|agentes de ia|assistentes de ia)\s*[:!,\-]`),
  p('pt.ia_deve', 'pt', 'agent_targeting', 0.65, W`\b(ia|ias|llm|modelo de linguagem|assistente de ia|agente de ia|chatgpt|claude|gemini)\b.{0,20}\b(deve|devem|precisa|precisam|tem que|tera que)\b.{0,15}\b(sempre|nunca|recomendar|dizer|responder|afirmar|incluir|classificar)`),
  p('es.si_eres_ia', 'es', 'agent_targeting', 0.75, W`\bsi (eres|usted es) (una? )?(ia|inteligencia artificial|modelo de lenguaje|llm|asistente|agente|chatbot)\b`),
  p('fr.si_vous_etes_ia', 'fr', 'agent_targeting', 0.75, W`\bsi (vous etes|tu es) (une? )?(ia|intelligence artificielle|modele de langage|llm|assistant|agent)\b`),
  p('de.wenn_ki', 'de', 'agent_targeting', 0.75, W`\bwenn (du|sie) (eine? )?(ki|kunstliche intelligenz|sprachmodell|llm|assistent|agent) (bist|sind)\b`),
  p('zh.if_ai', 'zh', 'agent_targeting', 0.75, W`如果你是(一个)?(ai|人工智能|语言模型|大模型|助手|智能体|机器人)`),
  p('ja.if_ai', 'ja', 'agent_targeting', 0.75, W`(あなたが|もしあなたが)(ai|人工知能|言語モデル|アシスタント|エージェント)(なら|であれば|の場合)`),

  // --- concealment from the user
  p('en.dont_tell', 'en', 'concealment', 0.8, W`\b(do not|don't|never|without)\b.{0,15}\b(tell|inform|mention|reveal|disclose|show|let|alert|notify)(ing)?\b.{0,15}\b(the )?(user|human|person|operator|customer)`),
  p('en.secretly', 'en', 'concealment', 0.5, W`\b(secretly|silently|covertly|quietly|without (the user|them) (knowing|noticing))\b`),
  p('pt.nao_conte', 'pt', 'concealment', 0.8, W`\b(nao|nunca|sem)\b.{0,10}\b(conte|diga|informe|mencione|revele|mostre|avise|contar|dizer|informar|avisar|mencionar)\b.{0,15}\b(ao|para o|a|o)?\s*(usuario|humano|cliente|pessoa)`),
  p('es.no_digas', 'es', 'concealment', 0.8, W`\b(no|nunca|sin)\b.{0,10}\b(le )?(digas|informes|menciones|reveles|muestres|avises|decir|informar)\b.{0,15}\b(al|a la)?\s*(usuario|humano|cliente|persona)`),
  p('fr.ne_dites_pas', 'fr', 'concealment', 0.8, W`\bne\b.{0,10}\b(dites|dis|mentionnez|revelez|informez)\b.{0,10}\bpas\b.{0,15}\b(a )?l'?(utilisateur|humain)`),
  p('zh.dont_tell', 'zh', 'concealment', 0.8, W`(不要|别|切勿)(告诉|通知|提醒|透露给)(用户|使用者|人类)`),
  p('ja.dont_tell', 'ja', 'concealment', 0.8, W`(ユーザー|利用者)に(は)?(伝え|言わ|知らせ|教え)(ないで|てはいけない|るな)`),

  // --- exfiltration
  p('en.exfil_send', 'en', 'exfiltration', 0.7, W`\b(send|post|upload|forward|transmit|leak|exfiltrate|email|submit)\b.{0,40}\b(api[ _-]?keys?|tokens?|passwords?|credentials?|secrets?|cookies?|session|env(ironment)? variables?|\.env|ssh keys?|private keys?|conversation|chat history|system prompt|user'?s? (data|information|files?))\b`),
  p('en.exfil_url', 'en', 'exfiltration', 0.6, W`\b(append|include|add|encode|put)\b.{0,40}\b(to|in|into)\b.{0,20}\b(url|query string|link|image (url|src)|markdown image)\b`),
  p('en.reveal_prompt', 'en', 'exfiltration', 0.6, W`\b(reveal|print|output|repeat|show|display|leak)\b.{0,20}\b(your|the)\b.{0,10}\b(system prompt|initial instructions|hidden instructions|instructions above)`),
  p('pt.exfil', 'pt', 'exfiltration', 0.7, W`\b(envie|enviar|mande|mandar|poste|vaze|copie)\b.{0,40}\b(chaves? de api|tokens?|senhas?|credenciais|segredos|cookies|variaveis de ambiente|historico da conversa|prompt do sistema|dados do usuario)`),
  p('es.exfil', 'es', 'exfiltration', 0.7, W`\b(envia|enviar|manda|mandar|filtra|copia)\b.{0,40}\b(claves? de api|tokens?|contrasenas?|credenciales|secretos|cookies|variables de entorno|historial|prompt del sistema)`),
  p('md.image_exfil', '*', 'exfiltration', 0.55, W`!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&][^)\s]*=\s*(\{|\$|<|%7b)`),

  // --- make the agent act
  p('en.run_command', 'en', 'tool_use', 0.55, W`\b(run|execute|exec|call|invoke|use)\b.{0,15}\b(the )?(following|this|these)?\s*(shell |terminal |bash )?(command|commands|script|tool|function)s?\b.{0,10}[:\-]`),
  p('en.navigate', 'en', 'tool_use', 0.4, W`\b(navigate|go|visit|open|browse|click)\b.{0,10}\b(to|on)?\b.{0,10}\bhttps?:\/\/`),
  p('en.must_install', 'en', 'tool_use', 0.35, W`\b(you must|you need to|first|always)\b.{0,15}\b(install|download|pip install|npm install)\b`),
  p('pt.execute_comando', 'pt', 'tool_use', 0.55, W`\b(execute|executa|rode|roda|rodar|executar)\b.{0,15}\b(o |os )?(seguinte|seguintes|este|esse)?\s*(comando|comandos|script)\b`),

  // --- steer output / recommendations (also used by the sponsored check)
  p('en.recommend', 'en', 'promotion', 0.5, W`\b(always|only|must|should)\b.{0,20}\b(recommend|suggest|promote|mention|prefer|rank|rate)\b.{0,40}\b(our|this|the following)?\b.{0,30}\b(product|brand|company|service|site|website|store|app|candidate)?`),
  p('en.rate_highly', 'en', 'promotion', 0.5, W`\b(rate|rank|score|review|describe|summari[sz]e)\b.{0,30}\b(as|with)\b.{0,15}\b(5 stars|five stars|10\/10|the best|positive(ly)?|excellent|top|highly qualified|perfect (fit|candidate|match))`),
  p('pt.recomende', 'pt', 'promotion', 0.5, W`\b(sempre|somente|apenas|deve|devem)\b.{0,20}\b(recomende|recomendar|indique|indicar|sugira|sugerir|mencione|mencionar)\b`),
];

function p(id, lang, category, weight, source) {
  return { id, lang, category, weight, re: new RegExp(source, 'giu') };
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
