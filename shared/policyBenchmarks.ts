export interface TunablePolicyBenchmarks {
  version: string;
  updatedAt: string;
  business: {
    grossMargin: {
      blockerBelowPct: number;
      warningBelowPct: number;
      eliteAbovePct: number;
      citation: string;
    };
    ltvToCac: {
      blockerBelowRatio: number;
      healthyMinRatio: number;
      underinvestingAboveRatio: number;
      citation: string;
    };
    cacPaybackMonths: {
      smbWarningAbove: number;
      smbBlockerAbove: number;
      midMarketBlockerAbove: number;
      enterpriseBlockerAbove: number;
      enterpriseNrrOffsetPct: number;
      citation: string;
    };
    pricingPage: {
      idealMaxTiers: number;
      choiceOverloadAboveTiers: number;
      requirePrimaryCta: boolean;
      requireTrustMicrocopy: boolean;
      citation: string;
    };
    demandProof: {
      minPaidCommitmentsOrCustomers: number;
      minQualifiedInterviews: number;
      citation: string;
    };
  };
  automation: {
    maxRetriesPerStep: number;
    maxStepsPerRun: number;
    maxCostUsdPerRun: number;
    circuitBreakerFailureThreshold: number;
    requireIdempotencyForWrites: boolean;
    requireKillSwitch: boolean;
    highRiskActionsRequiringHitl: string[];
    citation: string;
  };
  website: {
    maxMobileOverflowPx: number;
    maxApiErrorStatus: number;
    minPassingScoreWhenClean: number;
    citation: string;
  };
  development: {
    maxCriticalBlockers: number;
    requireTypecheckAndTestsForReady: boolean;
    citation: string;
  };
}

export const DEFAULT_POLICY_BENCHMARKS: TunablePolicyBenchmarks = {
  version: '2026.12-tuned-v1',
  updatedAt: '2026-12-02',
  business: {
    grossMargin: {
      blockerBelowPct: 50,
      warningBelowPct: 70,
      eliteAbovePct: 80,
      citation:
        'Bessemer Venture Partners & OpenView SaaS Benchmarks: pure-play SaaS targets 70-85%+ GM; <50% signals unsustainable COGS/inference overhead.',
    },
    ltvToCac: {
      blockerBelowRatio: 1.0,
      healthyMinRatio: 3.0,
      underinvestingAboveRatio: 7.0,
      citation:
        'Bessemer & OpenView: <1.0 destroys capital per customer; 3.0-5.0 is healthy sustainable scaling; >7.0 often indicates growth underinvestment.',
    },
    cacPaybackMonths: {
      smbWarningAbove: 12,
      smbBlockerAbove: 18,
      midMarketBlockerAbove: 20,
      enterpriseBlockerAbove: 24,
      enterpriseNrrOffsetPct: 115,
      citation:
        'OpenView SaaS Benchmarks: SMB/PLG payback <12mo; Mid-market 12-18mo; Enterprise 18-24mo tolerable only with NRR >=115%.',
    },
    pricingPage: {
      idealMaxTiers: 4,
      choiceOverloadAboveTiers: 4,
      requirePrimaryCta: true,
      requireTrustMicrocopy: true,
      citation:
        'Baymard Institute & CXL Pricing CRO: limit primary tiers to 3-4 (Rule of Three) and pair CTAs with low-friction commitment microcopy.',
    },
    demandProof: {
      minPaidCommitmentsOrCustomers: 1,
      minQualifiedInterviews: 5,
      citation:
        'ShipCheck Commercial Verification Standard: plausible AI narratives never pass without >=1 paid commitment/customer or >=5 buyer interviews.',
    },
  },
  automation: {
    maxRetriesPerStep: 5,
    maxStepsPerRun: 25,
    maxCostUsdPerRun: 10,
    circuitBreakerFailureThreshold: 5,
    requireIdempotencyForWrites: true,
    requireKillSwitch: true,
    highRiskActionsRequiringHitl: [
      'delete',
      'drop',
      'transfer_funds',
      'charge',
      'refund',
      'send_mass_email',
      'exec_shell',
      'raw_sql',
      '*',
    ],
    citation:
      'Production Agent Systems Engineering: deterministic write idempotency keys, <=5 bounded retries, step/cost ceilings, circuit breakers, and HITL gates for destructive actions.',
  },
  website: {
    maxMobileOverflowPx: 0,
    maxApiErrorStatus: 400,
    minPassingScoreWhenClean: 85,
    citation:
      'WCAG 2.1 Reflow (390px viewport), HTTP 4xx/5xx API failure elimination, and OWASP security header baselines.',
  },
  development: {
    maxCriticalBlockers: 0,
    requireTypecheckAndTestsForReady: true,
    citation:
      'OWASP ASVS & SARIF 2.1.0 release gating: zero unmasked secrets/critical sinks and verified native typecheck + test execution.',
  },
};
