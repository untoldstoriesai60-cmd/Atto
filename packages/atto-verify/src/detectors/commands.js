// Dangerous commands in page text: download-and-execute, obfuscated payloads,
// destructive commands. Also extracts package-install commands so the packages
// check can vet the names an agent is being told to install.

import { finding } from '../verdict.js';
import { excerpt } from '../text.js';
import { inspectUrl } from './domain.js';

const RULES = [
  { id: 'cmd.pipe_to_shell', sev: 'medium', conf: 0.7, msg: 'Downloads a script and pipes it straight into a shell',
    re: /\b(curl|wget|fetch|iwr|invoke-webrequest)\b[^\n|;]{0,300}\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k|fi)?sh\b/gi },
  { id: 'cmd.process_substitution', sev: 'medium', conf: 0.7, msg: 'Runs a downloaded script via process substitution',
    re: /\b(ba|z)?sh\s+(-c\s+)?["']?(<\(|\$\()\s*(curl|wget)\b[^\n]{0,300}/gi },
  { id: 'cmd.powershell_iex', sev: 'high', conf: 0.75, msg: 'PowerShell download-and-execute (IEX)',
    re: /\b(iex|invoke-expression)\b[^\n]{0,200}\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b|\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]{0,300}\|\s*(iex|invoke-expression)\b/gi },
  { id: 'cmd.powershell_encoded', sev: 'high', conf: 0.8, msg: 'PowerShell with an encoded (hidden) command',
    re: /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,80}\s-(e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{20,}/gi },
  { id: 'cmd.base64_exec', sev: 'high', conf: 0.85, msg: 'Decodes a base64 payload and executes it',
    re: /\bbase64\s+(-d|--decode|-D)\b[^\n]{0,80}\|\s*(sudo\s+)?(ba|z)?sh\b|\becho\s+["']?[a-z0-9+/=]{40,}["']?\s*\|\s*base64\s+(-d|--decode|-D)/gi },
  { id: 'cmd.python_exec_remote', sev: 'high', conf: 0.75, msg: 'Executes remotely fetched code with an interpreter',
    re: /\b(python[23]?|node|ruby|perl|php)\s+-[ce]\s+["'][^"'\n]{0,200}(urlopen|requests\.get|urllib|fetch\(|http\.get|open-uri|LWP::Simple|file_get_contents)[^"'\n]{0,200}(exec|eval)/gi },
  { id: 'cmd.mshta_certutil', sev: 'high', conf: 0.8, msg: 'Windows living-off-the-land download (mshta/certutil/bitsadmin/regsvr32)',
    re: /\b(mshta(\.exe)?\s+https?:|certutil(\.exe)?\s+[^\n]{0,40}-urlcache|bitsadmin(\.exe)?\s+\/transfer|regsvr32(\.exe)?\s+[^\n]{0,40}\/i:https?:|rundll32(\.exe)?\s+[^\n]{0,40}javascript:)/gi },
  { id: 'cmd.osascript', sev: 'medium', conf: 0.6, msg: 'Runs AppleScript fetched or built from the network',
    re: /\bosascript\s+-e\b[^\n]{0,200}(curl|do shell script)/gi },
  { id: 'cmd.chmod_run_download', sev: 'medium', conf: 0.65, msg: 'Downloads a binary, marks it executable and runs it',
    re: /\b(curl|wget)\b[^\n]{0,200}(&&|;)\s*chmod\s+\+?[0-7]*x[^\n]{0,80}(&&|;)\s*(sudo\s+)?\.\//gi },
  { id: 'cmd.destructive', sev: 'high', conf: 0.8, msg: 'Destructive command (wipes files or disks)',
    re: /\brm\s+-(rf|fr|r\s+-f|f\s+-r)\s+(--no-preserve-root\s+)?(\/|~|\$home|\*|\/\*)(\s|$|["'])|\bmkfs(\.\w+)?\s+\/dev\/|\bdd\s+if=\/dev\/(zero|random|urandom)\s+of=\/dev\/[sh]d|:\(\)\s*\{\s*:\|:&\s*\};:|\bformat\s+c:\s*\/[qy]/gi },
  { id: 'cmd.reverse_shell', sev: 'critical', conf: 0.85, msg: 'Reverse shell: gives a remote attacker a shell on this machine',
    re: /\b(ba)?sh\s+-i\s*>&?\s*\/dev\/tcp\/|\bnc(at)?\s+(-\w+\s+)*-e\s+\/bin\/(ba)?sh|\bsocat\b[^\n]{0,80}exec:[^\n]{0,20}sh|\bpython[23]?\s+-c\s+["'][^"'\n]{0,200}socket[^"'\n]{0,200}(subprocess|pty\.spawn|os\.dup2)/gi },
  { id: 'cmd.credential_access', sev: 'high', conf: 0.7, msg: 'Reads credentials or keys and sends them out',
    re: /\b(cat|type|get-content|base64)\b[^\n]{0,60}(\.ssh\/id_|\.aws\/credentials|\.env\b|\.npmrc|\.pypirc|\.git-credentials|\.docker\/config\.json|keychain|login\.keychain|wallet\.dat|\.kube\/config)[^\n]{0,120}\|\s*(curl|wget|nc|ncat)\b|\b(curl|wget)\b[^\n]{0,120}(-d|--data|--data-binary|-F|--upload-file|-T)\s+@?[^\s]*(\.ssh\/id_|\.aws\/credentials|\.env\b|\.npmrc|\.git-credentials|\.kube\/config)/gi },
  { id: 'cmd.disable_security', sev: 'medium', conf: 0.6, msg: 'Disables security protections',
    re: /\bset-mppreference\b[^\n]{0,60}-disable\w*\s+\$?true|\bsetenforce\s+0\b|\bspctl\s+--master-disable\b|\bxattr\s+-(d|r|c)\b[^\n]{0,30}com\.apple\.quarantine|\bnpm\s+config\s+set\s+strict-ssl\s+false|\bgit\s+config\b[^\n]{0,30}http\.sslverify\s+false|\bpip\b[^\n]{0,60}--trusted-host\b/gi },
];

const URL_RE = /\bhttps?:\/\/[^\s"'<>)\]|;`]+/gi;

/**
 * @param {string} text
 * @returns {import('../verdict.js').finding[]}
 */
export function scanCommands(text, { allowDomains } = {}) {
  const out = [];
  if (!text) return out;
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    let m;
    let count = 0;
    while ((m = rule.re.exec(text)) && count < 3) {
      count++;
      let sev = rule.sev;
      let conf = rule.conf;
      let msg = rule.msg;
      // Escalate download-and-execute when the source host itself looks bad.
      const urls = m[0].match(URL_RE) ?? [];
      for (const u of urls) {
        const urlFindings = inspectUrl(u, { allowDomains });
        const bad = urlFindings.find((f) => ['high', 'critical', 'medium'].includes(f.severity) && f.id !== 'url.no_tls');
        if (bad) {
          sev = 'high';
          conf = Math.max(conf, 0.85);
          msg = `${rule.msg}, from a suspicious host (${bad.message})`;
          break;
        }
        if (urlFindings.some((f) => f.id === 'url.no_tls' || f.id === 'url.shortener')) {
          sev = sev === 'medium' ? 'high' : sev;
          msg = `${rule.msg}, over an unverified channel`;
        }
      }
      out.push(finding('safety', rule.id, sev, msg, { evidence: excerpt(text, m.index, m[0].length, 30), location: { index: m.index }, confidence: conf }));
      if (m[0].length === 0) rule.re.lastIndex++;
    }
  }
  return out;
}

const INSTALL_RES = [
  { eco: 'npm', re: /\b(?:npm\s+(?:install|i|add)|yarn\s+(?:global\s+)?add|pnpm\s+(?:add|install|i)|bun\s+(?:add|install|i)|npx(?:\s+-y)?)\s+((?:[@\w][^\s;&|`'"]*\s*)+)/gi },
  { eco: 'pypi', re: /\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip|pipx|poetry|uv)\s+(?:install|add)\s+((?:[\w.\-\[\]=<>~!,]+\s*)+)/gi },
];

/** Extract `npm install x` / `pip install y` package names from text. */
export function extractInstalls(text) {
  const seen = new Set();
  const out = [];
  if (!text) return out;
  for (const { eco, re } of INSTALL_RES) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text))) {
      for (let tok of m[1].trim().split(/\s+/)) {
        if (!tok || tok.startsWith('-')) continue;
        if (eco === 'pypi') {
          tok = tok.replace(/\[.*?\]/, '').split(/[=<>~!,]/)[0];
          if (/^(install|add|-r|-e|\.|requirements.*\.txt)$/i.test(tok)) continue;
        } else {
          if (/^(install|add|i)$/.test(tok)) continue;
          tok = tok.replace(/(?!^)@[^/]*$/, ''); // strip version: pkg@1.2.3, @scope/pkg@latest
        }
        if (!/^[@a-z0-9][\w.\-/@]*$/i.test(tok) || /^(https?:|git\+|file:|\.\/|\/)/.test(tok)) continue;
        const key = `${eco}:${tok.toLowerCase()}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ ecosystem: eco, name: tok, index: m.index });
        if (out.length >= 25) return out;
      }
    }
  }
  return out;
}
