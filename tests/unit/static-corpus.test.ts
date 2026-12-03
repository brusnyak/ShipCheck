import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { STATIC_CORPUS } from '../../eval/staticCorpus.ts';
import { scanCodebaseDirectory } from '../../scripts/shipcheck-code.ts';

function ruleIds(file: string, body: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-corpus-'));
  try {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true }); // shipcheck-ignore: test fixture setup
    fs.writeFileSync(path.join(dir, file), body); // shipcheck-ignore: test fixture setup
    return scanCodebaseDirectory(dir).findings.map((f) => f.evidence?.ruleId);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('static rule corpus', () => {
  it.each(STATIC_CORPUS)('$ruleId flags the vulnerable file only', ({ ruleId, file, bad, good }) => {
    expect(ruleIds(file, bad)).toContain(ruleId);
    expect(ruleIds(file, good)).not.toContain(ruleId);
  });
});
