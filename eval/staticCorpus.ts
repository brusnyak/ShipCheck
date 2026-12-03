/** Paired fixtures: each rule has a vulnerable file and a safe twin. The key is assembled so no secret is committed. */
const fakeKey = ['sk', 'proj', 'A1b2C3d4'.repeat(5)].join('-');
const table = 'create table public.notes (id int);\n';

export const STATIC_CORPUS: Array<{ ruleId: string; file: string; bad: string; good: string }> = [
  { ruleId: 'code/hardcoded-ai-key', file: 'src/llm.ts',
    bad: `export const key = "${fakeKey}";`, good: 'export const key = loadKey();' },
  { ruleId: 'ai/key-exposed-to-client', file: 'src/client.ts',
    bad: 'export const k = import.meta.env.VITE_OPENAI_API_KEY;', good: 'export const k = import.meta.env.VITE_API_URL;' },
  { ruleId: 'security/disabled-tls-verification', file: 'src/http.ts',
    bad: 'export const agent = { rejectUnauthorized: false };', good: 'export const agent = { rejectUnauthorized: true };' },
  { ruleId: 'auth/jwt-none-algorithm', file: 'src/auth.ts',
    bad: "import jwt from 'jsonwebtoken';\njwt.verify(t, s, { algorithms: ['HS256', 'none'] });",
    good: "import jwt from 'jsonwebtoken';\njwt.verify(t, s, { algorithms: ['HS256'] });" },
  { ruleId: 'security/shell-injection', file: 'src/run.ts',
    bad: "import { exec } from 'node:child_process';\nexec(`ping ${req.query.host}`);",
    good: "import { execFile } from 'node:child_process';\nexecFile('ping', [host]);" },
  { ruleId: 'security/open-redirect', file: 'src/go.ts',
    bad: 'res.redirect(req.query.next);', good: "res.redirect('/home');" },
  { ruleId: 'ai/missing-token-limit', file: 'src/chat.ts',
    bad: 'await client.chat.completions.create({ model, messages: [{ role: "user", content }] });',
    good: 'await client.chat.completions.create({ model, messages: [{ role: "user", content }], max_tokens: 500 });' },
  { ruleId: 'database/supabase-missing-rls', file: 'supabase/migrations/1.sql',
    bad: table, good: `${table}alter table public.notes enable row level security;` },
  { ruleId: 'database/permissive-rls-policy', file: 'supabase/migrations/2.sql',
    bad: 'create policy w on public.notes for insert with check (true);',
    good: 'create policy w on public.notes for insert with check (auth.uid() = owner);' },
];
