import { IssueSeverity, type ScanRunRecord } from '../types.ts';

function sarifLevel(severity: IssueSeverity): 'error' | 'warning' | 'note' {
  if (severity === IssueSeverity.CRITICAL) return 'error';
  if (severity === IssueSeverity.WARNING) return 'warning';
  return 'note';
}

export function buildSarifReport(scan: ScanRunRecord): Record<string, unknown> {
  const issues = scan.issues ?? [];
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: 'error' | 'warning' | 'note' };
    }
  >();

  const results = issues.map((issue) => {
    const ruleId =
      typeof issue.evidence?.ruleId === 'string' && issue.evidence.ruleId
        ? issue.evidence.ruleId
        : `${issue.category.toLowerCase()}/${issue.severity.toLowerCase()}`;

    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: issue.title,
        shortDescription: { text: issue.title },
        help: { text: issue.remediation },
        defaultConfiguration: { level: sarifLevel(issue.severity) },
      });
    }

    return {
      ruleId,
      level: sarifLevel(issue.severity),
      message: {
        text: `${issue.description}\n\nRemediation: ${issue.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: issue.pageUrl,
            },
          },
        },
      ],
      properties: {
        category: issue.category,
        confidence:
          typeof issue.evidence?.confidence === 'string' ? issue.evidence.confidence : 'high',
        isBlocker:
          issue.evidence?.isBlocker !== undefined
            ? Boolean(issue.evidence.isBlocker)
            : issue.severity === IssueSeverity.CRITICAL,
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ShipCheck',
            version: '1.0.0',
            informationUri: 'https://github.com/brusnyak/shipcheck',
            rules: Array.from(rulesMap.values()),
          },
        },
        invocations: [
          {
            executionSuccessful: scan.status === 'COMPLETED',
            properties: {
              targetUrl: scan.targetUrl,
              score: scan.score,
              grade: scan.grade,
              verdict: scan.summary?.verdict ?? null,
              pagesScanned: scan.pagesScanned,
              detectedStack: scan.summary?.detectedStack ?? [],
            },
          },
        ],
        results,
      },
    ],
  };
}
