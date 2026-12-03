import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { computeTargetFingerprint, managePrePushHook, scanCodebaseDirectory } from '../../scripts/shipcheck-code.ts';
import { PrismaStore } from '../../backend/src/db/prismaStore.ts';
import { SqliteStore } from '../../backend/src/db/store.ts';

const dirs: string[] = [];
function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-durability-'));
  dirs.push(dir);
  return dir;
}
function git(dir: string, ...args: string[]) {
  return execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: 'pipe' });
}
function repo() {
  const dir = fixture();
  git(dir, 'init');
    // shipcheck-ignore: test fixture setup, not request path
  fs.writeFileSync(path.join(dir, 'app.ts'), 'export const value = 1;'); // shipcheck-ignore: test fixture setup
  git(dir, 'add', '.');
  git(dir, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'fixture');
  return dir;
}
afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('release gate durability', () => {
  it('refuses production database resets before touching either database engine', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    await expect(PrismaStore.prototype.clearForTesting.call({} as PrismaStore)).rejects.toThrow('Database reset requires NODE_ENV=test');
    await expect(SqliteStore.prototype.clearForTesting.call({} as SqliteStore)).rejects.toThrow('Database reset requires NODE_ENV=test');
  });

  it('invalidates receipts for ignored source that is still scanned', () => {
    const dir = repo();
    fs.writeFileSync(path.join(dir, '.gitignore'), 'ignored.ts\n'); // shipcheck-ignore: test fixture setup
    fs.writeFileSync(path.join(dir, 'ignored.ts'), 'const x = 1;'); // shipcheck-ignore: test fixture setup
    const before = computeTargetFingerprint(dir);
    fs.writeFileSync(path.join(dir, 'ignored.ts'), 'const x = 2;'); // shipcheck-ignore: test fixture setup
    expect(computeTargetFingerprint(dir)).not.toBe(before);
  });
  it('keeps static mode read-only and refuses incomplete coverage under --fail-on critical', () => {
    const dir = fixture();
    const sentinel = path.join(dir, 'executed');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ scripts: { // shipcheck-ignore: test fixture setup
      test: `node -e "require('fs').writeFileSync('${sentinel}', 'yes')"`,
    } }));
    fs.writeFileSync(path.join(dir, 'large.ts'), ' '.repeat(1024 * 1024 + 1)); // shipcheck-ignore: test fixture setup
    const cli = spawnSync(process.execPath, ['--import', 'tsx', 'scripts/shipcheck-code.ts', dir,
      '--no-save', '--fail-on', 'critical', '--format', 'json'], {
      cwd: process.cwd(), encoding: 'utf8', env: { ...process.env, VITEST: 'false' }, timeout: 10000,
    });
    expect(cli.stderr).toBe('');
    expect(cli.status).toBe(4);
    expect(JSON.parse(cli.stdout).verdict).toBe('unverified');
    expect(fs.existsSync(sentinel)).toBe(false); // shipcheck-ignore: test fixture assertion
    expect(fs.existsSync(path.join(dir, '.shipcheck'))).toBe(false); // shipcheck-ignore: test fixture assertion
  });
  it('invalidates an audit when an already untracked source changes', () => {
    const dir = repo();
    const file = path.join(dir, 'new.ts');
    fs.writeFileSync(file, 'export const x = 1;'); // shipcheck-ignore: test fixture setup
    const before = computeTargetFingerprint(dir);
    fs.writeFileSync(file, 'export const x = 2;'); // shipcheck-ignore: test fixture setup
    expect(computeTargetFingerprint(dir)).not.toBe(before);
  });

  it('invalidates an audit when already staged source changes again', () => {
    const dir = repo();
    const file = path.join(dir, 'app.ts');
    fs.writeFileSync(file, 'export const value = 2;');  // shipcheck-ignore: scanner sync-io
    git(dir, 'add', '.');
    const before = computeTargetFingerprint(dir);
    fs.writeFileSync(file, 'export const value = 3;');  // shipcheck-ignore: scanner sync-io
    git(dir, 'add', '.');
    expect(computeTargetFingerprint(dir)).not.toBe(before);
  });

  it('hashes bytes outside git even when size and timestamps are preserved', () => {
    const dir = fixture();
    const file = path.join(dir, 'app.ts');
    fs.writeFileSync(file, 'const x = 1;');  // shipcheck-ignore: scanner sync-io
    fs.utimesSync(file, 1700000000, 1700000000);
    const before = computeTargetFingerprint(dir);
    fs.writeFileSync(file, 'const x = 2;');  // shipcheck-ignore: scanner sync-io
    fs.utimesSync(file, 1700000000, 1700000000);
    expect(computeTargetFingerprint(dir)).not.toBe(before);
  });

  it('invalidates receipts when audited sidecars or ignored bundles change', () => {
    const dir = fixture();
    fs.mkdirSync(path.join(dir, 'dist'));  // shipcheck-ignore: scanner sync-io
    const sidecar = path.join(dir, '.env.example');
    const bundle = path.join(dir, 'dist', 'app.js');
    fs.writeFileSync(sidecar, 'FIRST_KEY=\n');  // shipcheck-ignore: scanner sync-io
    fs.writeFileSync(bundle, 'const x = 1;');  // shipcheck-ignore: scanner sync-io
    const first = computeTargetFingerprint(dir);
    fs.writeFileSync(sidecar, 'SECOND_KEY=\n');  // shipcheck-ignore: scanner sync-io
    const second = computeTargetFingerprint(dir);
    expect(second).not.toBe(first);
    fs.writeFileSync(bundle, 'const x = 2;');  // shipcheck-ignore: scanner sync-io
    expect(computeTargetFingerprint(dir)).not.toBe(second);
  });

  it('propagates scanner failure even when an existing hook ends with exit 0', () => {
    const dir = repo();
    const hook = path.join(dir, '.git/hooks/pre-push');
    fs.writeFileSync(hook, '#!/bin/sh\necho existing-hook\nexit 0\n', { mode: 0o755 });  // shipcheck-ignore: scanner sync-io
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);  // shipcheck-ignore: scanner sync-io
    fs.writeFileSync(path.join(bin, 'shipcheck.mjs'), 'process.exit(1);');  // shipcheck-ignore: scanner sync-io
    managePrePushHook(dir, 'install');
    expect(() => execFileSync('sh', [hook], { cwd: dir, stdio: 'pipe' })).toThrow();
    managePrePushHook(dir, 'uninstall');
    expect(fs.readFileSync(hook, 'utf8')).toContain('exit 0');  // shipcheck-ignore: scanner sync-io
  });

  it('refuses a missing local CLI without downloading or executing remote packages', () => {
    const dir = repo();
    const result = managePrePushHook(dir, 'install');
    const hook = fs.readFileSync(result.hookPath, 'utf8');  // shipcheck-ignore: scanner sync-io
    expect(hook).not.toContain('npx');
    const run = spawnSync('sh', [result.hookPath], { cwd: dir, encoding: 'utf8' });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('No local CLI found');
  });

  it('reports oversize input rather than reading it or calling the scan complete', () => {
    const dir = fixture();
    fs.writeFileSync(path.join(dir, 'large.ts'), ' '.repeat(1024 * 1024 + 1));  // shipcheck-ignore: scanner sync-io
    const result = scanCodebaseDirectory(dir);
    expect(result.filesScanned).toBe(0);
    expect(result.findings.some(f => f.evidence?.ruleId === 'code/incomplete-scan')).toBe(true);
  });

  it('reports depth truncation and terminates symlink loops', () => {
    const dir = fixture();
    const deep = path.join(dir, ...Array(26).fill('nested'));
    fs.mkdirSync(deep, { recursive: true });  // shipcheck-ignore: scanner sync-io
    fs.writeFileSync(path.join(deep, 'hidden.ts'), 'const x = 1;');  // shipcheck-ignore: scanner sync-io
    fs.symlinkSync(dir, path.join(dir, 'loop'));
    const result = scanCodebaseDirectory(dir);
    expect(result.filesScanned).toBe(0);
    expect(result.findings.some(f => f.evidence?.ruleId === 'code/incomplete-scan')).toBe(true);
  });

  it('reports bundle truncation rather than silently accepting the first 40 files', () => {
    const dir = fixture();
    fs.mkdirSync(path.join(dir, 'dist'));  // shipcheck-ignore: scanner sync-io
    for (let i = 0; i < 41; i++) fs.writeFileSync(path.join(dir, 'dist', `${i}.js`), 'const x = 1;');  // shipcheck-ignore: scanner sync-io
    expect(scanCodebaseDirectory(dir).findings.some(f => f.evidence?.ruleId === 'code/incomplete-scan')).toBe(true);
  });

  it('rejects sidecar symlinks escaping the repository', () => {
    const dir = fixture();
    const outside = fixture();
    fs.writeFileSync(path.join(dir, 'app.ts'), 'const x = 1;');  // shipcheck-ignore: scanner sync-io
    fs.writeFileSync(path.join(outside, 'example'), 'OUTSIDE_SECRET=\n');  // shipcheck-ignore: scanner sync-io
    fs.symlinkSync(path.join(outside, 'example'), path.join(dir, '.env.example'));
    const result = scanCodebaseDirectory(dir);
    expect(result.findings.some(f => f.evidence?.ruleId === 'code/incomplete-scan')).toBe(true);
  });
});
