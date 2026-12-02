import { describe, expect, it } from 'vitest';
import { runShipCheckEvalSuite } from '../../eval/evalRunner.ts';

describe('ShipCheck Ground-Truth Evaluation Suite', () => {
  it('achieves 100% verdict accuracy, 0 false READY verdicts, and 100% blocker recall across all 5 packs', async () => {
    const summary = await runShipCheckEvalSuite();

    expect(summary.totalCases).toBe(16);
    expect(summary.falseReadyCount).toBe(0);
    expect(summary.blockerRecallPct).toBe(100);
    expect(summary.verdictAccuracyPct).toBe(100);
    expect(summary.passedCases).toBe(summary.totalCases);
  }, 20000);
});
