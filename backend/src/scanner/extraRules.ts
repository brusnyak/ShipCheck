import { IssueCategory, IssueSeverity } from '../types.ts';

interface Rule {
  ruleId: string;
  title: string;
  remediation: string;
  severity: IssueSeverity;
  blocker: boolean;
}

interface Hit extends Rule {
  index: number;
}

interface LineRule extends Rule {
  regex: RegExp;
  requires?: RegExp;
}

const critical = { severity: IssueSeverity.CRITICAL, blocker: true };

const RULES: LineRule[] = [
  { ruleId: 'code/hardcoded-ai-key', title: 'Hardcoded AI provider API key', ...critical,
    regex: /['"`](?:sk-(?:ant|proj|or-v1)-|sk-|gsk_|nvapi-)[A-Za-z0-9_-]{32,}['"`]/,
    remediation: 'Rotate the key and load it from server-side configuration.' },
  { ruleId: 'ai/key-exposed-to-client', title: 'AI provider key exposed to the browser bundle', ...critical,
    regex: /\b(?:VITE|NEXT_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:OPENAI|ANTHROPIC|GROQ|GEMINI|OPENROUTER|NVIDIA)[A-Z0-9_]*(?:KEY|TOKEN)\b/,
    remediation: 'Call the model from a server route; never ship provider keys to the client.' },
  { ruleId: 'security/disabled-tls-verification', title: 'TLS certificate verification disabled', ...critical,
    regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['"\]]*\s*=\s*['"]?0/,
    remediation: 'Keep verification on; trust a private CA explicitly if needed.' },
  { ruleId: 'auth/jwt-none-algorithm', title: 'JWT accepts the "none" algorithm', ...critical,
    regex: /algorithms?\s*:\s*\[?[^\]\n}]*['"]none['"]/i, requires: /jwt|jsonwebtoken|jose/i,
    remediation: 'Pin the expected signing algorithm.' },
  { ruleId: 'security/shell-injection', title: 'Request data interpolated into a shell command', ...critical,
    regex: /\bexec(?:Sync)?\s*\(\s*(?:`[^`\n]*\$\{|['"][^'"\n]*['"]\s*\+\s*)\s*req\.(?:body|query|params|headers)/,
    requires: /child_process/,
    remediation: 'Use execFile with an argument array and validate input.' },
  { ruleId: 'security/open-redirect', title: 'Redirect target taken directly from the request',
    severity: IssueSeverity.HIGH, blocker: false,
    regex: /\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?(?:String\()?req\.(?:body|query|params)\b/,
    remediation: 'Redirect only to relative paths or an allowlist.' },
];

const LLM_CALL = /\b(?:chat\.completions\.create|messages\.create|responses\.create)\s*\(\s*\{/g;
// A spread may carry the cap, so it counts as capped: precision over recall.
const TOKEN_CAP = /max_tokens|max_completion_tokens|max_output_tokens|\.\.\./;

/** Returns the object literal that starts at `open`, bounded so a broken file stays cheap. */
function objectBody(content: string, open: number): string {
  let depth = 0;
  const end = Math.min(content.length, open + 4000);
  for (let i = open; i < end; i += 1) {
    if (content[i] === '{') depth += 1;
    else if (content[i] === '}' && --depth === 0) return content.slice(open, i + 1);
  }
  return content.slice(open, end);
}

function sqlHits(content: string, allSql: string): Hit[] {
  const hits: Hit[] = [];
  const bare = content.replace(/--[^\n]*/g, (m) => ' '.repeat(m.length));
  for (const m of bare.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?\s*\(/gi)) {
    const enabled = new RegExp(
      `alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:"?public"?\\.)?"?${m[1]}"?\\s+enable\\s+row\\s+level\\s+security`,
      'i'
    );
    if (!enabled.test(allSql)) {
      hits.push({ ruleId: 'database/supabase-missing-rls', title: `Supabase table "${m[1]}" has no row level security`,
        remediation: 'Enable row level security and add scoped policies.', ...critical, index: m.index });
    }
  }
  for (const m of bare.matchAll(/create\s+policy[^;]*?for\s+(?:all|insert|update|delete)\b[^;]*?(?:using|with\s+check)\s*\(\s*true\s*\)/gi)) {
    if (/to\s+service_role/i.test(m[0])) continue;
    hits.push({ ruleId: 'database/permissive-rls-policy', title: 'RLS policy allows any caller to write',
      remediation: 'Scope the policy to the signed-in user or a role.', ...critical, index: m.index });
  }
  return hits;
}

export function scanExtraRules(relPath: string, content: string, supabaseSql: string) {
  let hits: Hit[] = [];
  if (relPath.endsWith('.sql')) {
    if (/(^|\/)supabase\//.test(relPath)) hits = sqlHits(content, supabaseSql);
  } else {
    for (const { regex, requires, ...rule } of RULES) {
      if (requires && !requires.test(content)) continue;
      for (const m of content.matchAll(new RegExp(regex.source, `${regex.flags}g`))) {
        const start = content.lastIndexOf('\n', m.index) + 1;
        if (/^\s*(?:\/\/|\*|\/\*)/.test(content.slice(start, m.index + 1))) continue;
        hits.push({ ...rule, index: m.index });
        break;
      }
    }
    for (const m of content.matchAll(LLM_CALL)) {
      if (TOKEN_CAP.test(objectBody(content, m.index + m[0].length - 1))) continue;
      hits.push({ ruleId: 'ai/missing-token-limit', title: 'LLM call has no output token limit',
        remediation: 'Set max_tokens (or the provider equivalent) to bound cost.',
        severity: IssueSeverity.WARNING, blocker: false, index: m.index });
      break;
    }
  }

  const lines = content.split('\n');
  return hits.flatMap((hit) => {
    const line = content.slice(0, hit.index).split('\n').length;
    if (lines[line - 1]?.includes('shipcheck-ignore')) return [];
    return [{
      category: hit.ruleId.startsWith('database/') ? IssueCategory.DATABASE : IssueCategory.SECURITY,
      severity: hit.severity,
      title: hit.title,
      description: `${hit.title} in ${relPath}:${line}.`,
      remediation: hit.remediation,
      pageUrl: `${relPath}:${line}`,
      file: relPath,
      line,
      evidence: { ruleId: hit.ruleId, confidence: 'high', isBlocker: hit.blocker },
    }];
  });
}
