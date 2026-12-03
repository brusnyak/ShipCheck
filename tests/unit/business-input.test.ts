import { describe, expect, it } from 'vitest';
import { parseBusinessOfferContent, runBusinessAudit } from '../../backend/src/scanner/businessEngine.ts';

describe('business offer input', () => {
  it('reads euro-denominated unit economics', () => {
    const parsed = parseBusinessOfferContent('price: €300\ncogs: EUR 60\ncac: 200 \nchurn: 3%', 'offer.md');
    expect(parsed.economics).toMatchObject({ priceMonthlyUsd: 300, cogsMonthlyUsd: 60, cacUsd: 200 });
  });

  it('tells the author how to make a prose offer assessable', async () => {
    const report = await runBusinessAudit(parseBusinessOfferContent('We sell bookkeeping cleanup.', 'offer.md'));
    expect(report.limitations.join(' ')).toContain('prose is not scored');
    expect(report.verdict).not.toBe('ready');
  });
});
