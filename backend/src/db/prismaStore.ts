import crypto from 'node:crypto';
import { Prisma, PrismaClient } from '@prisma/client';
import {
  IssueCategory,
  IssueSeverity,
  LaunchGrade,
  PlanTier,
  ProjectRecord,
  ScanIssueInput,
  ScanIssueRecord,
  ScanMode,
  ScanRunRecord,
  ScanStatus,
  ScanSummary,
  SubscriptionStatus,
  TriggerType,
  UserRecord,
} from '../types.ts';
import { getSeedDataset } from './seed.ts';
import type {
  CreateProjectInput,
  CreateScanInput,
  ShipCheckStore,
  UpdateScanInput,
  UpdateUserBillingInput,
  UpsertUserInput,
} from './store.ts';

function generateWebhookToken(): string {
  return `sc_wh_${crypto.randomBytes(18).toString('hex')}`;
}

export class PrismaStore implements ShipCheckStore {
  private readonly prisma: PrismaClient;
  private initPromise: Promise<void> | null = null;

  constructor(options: { seedOnEmpty?: boolean } = {}) {
    let client: PrismaClient;
    try {
      client = new PrismaClient();
    } catch {
      console.warn('[AI Studio] Database not connected — using mock PrismaClient');
      const noOp = {
        findMany: async () => [],
        findFirst: async () => null,
        findUnique: async () => null,
        count: async () => 0,
        create: async (d: { data?: Record<string, unknown> }) => d?.data ?? {},
        createMany: async () => ({ count: 0 }),
        update: async (d: { data?: Record<string, unknown> }) => d?.data ?? {},
        updateMany: async () => ({ count: 0 }),
        delete: async () => ({}),
        deleteMany: async () => ({ count: 0 }),
      };
      client = new Proxy(
        {
          $transaction: async (arg: unknown) => (typeof arg === 'function' ? arg(client) : []),
        },
        {
          get: (target, prop) => (prop in target ? target[prop as keyof typeof target] : noOp),
        }
      ) as unknown as PrismaClient;
    }
    this.prisma = client;
    if (options.seedOnEmpty) {
      this.initPromise = this.seedIfEmpty().catch((err) => {
        console.error('Prisma initial seed error:', err);
      });
    }
  }

  private async ensureReady(): Promise<void> {
    if (this.initPromise) {
      await this.initPromise;
      this.initPromise = null;
    }
  }

  private async seedIfEmpty(): Promise<void> {
    const existingUsers = await this.prisma.user.count();
    if (existingUsers > 0) return;

    const { users, projects, scans } = getSeedDataset();

    await this.prisma.$transaction(async (tx) => {
      const doubleCheck = await tx.user.count();
      if (doubleCheck > 0) return;

      for (const u of users) {
        await tx.user.create({
          data: {
            uid: u.uid,
            email: u.email,
            displayName: u.displayName,
            plan: u.plan,
            subscriptionStatus: u.subscriptionStatus,
            stripeCustomerId: u.stripeCustomerId,
            stripeSubscriptionId: u.stripeSubscriptionId,
            currentPeriodEnd: u.currentPeriodEnd ? new Date(u.currentPeriodEnd) : null,
            createdAt: new Date(u.createdAt),
            updatedAt: new Date(u.createdAt),
          },
        });
      }

      for (const p of projects) {
        await tx.project.create({
          data: {
            id: p.id,
            ownerId: p.ownerId,
            name: p.name,
            targetUrl: p.targetUrl,
            webhookToken: p.webhookToken,
            minScoreGate: p.minScoreGate,
            createdAt: new Date(p.createdAt),
            updatedAt: new Date(p.createdAt),
          },
        });
      }

      for (const s of scans) {
        const createdAt = new Date(Date.now() - s.minutesAgo * 60 * 1000);
        const startedAt = createdAt;
        const completedAt = new Date(createdAt.getTime() + s.durationMs);
        const summary = {
          criticalCount: s.issues.filter((i) => i.severity === IssueSeverity.CRITICAL).length,
          warningCount: s.issues.filter((i) => i.severity === IssueSeverity.WARNING).length,
          infoCount: s.issues.filter((i) => i.severity === IssueSeverity.INFO).length,
          passedChecks: s.passedChecks,
        };

        await tx.scanRun.create({
          data: {
            id: s.id,
            shareSlug: s.shareSlug,
            ownerId: s.ownerId,
            projectId: s.projectId,
            isPublic: s.isPublic,
            targetUrl: s.targetUrl,
            status: ScanStatus.COMPLETED,
            triggerType: s.triggerType,
            scanMode: s.scanMode,
            score: s.score,
            grade: s.grade,
            summary: summary as unknown as Prisma.InputJsonValue,
            pagesScanned: s.pagesScanned,
            durationMs: s.durationMs,
            errorMessage: null,
            createdAt,
            startedAt,
            completedAt,
          },
        });

        if (s.issues.length > 0) {
          await tx.scanIssue.createMany({
            data: s.issues.map((issue) => ({
              id: issue.id,
              scanRunId: s.id,
              category: issue.category,
              severity: issue.severity,
              title: issue.title,
              description: issue.description,
              remediation: issue.remediation,
              pageUrl: issue.pageUrl,
              evidence: issue.evidence as unknown as Prisma.InputJsonValue,
              createdAt: completedAt,
            })),
          });
        }
      }
    });
  }

  private mapUser(row: {
    uid: string;
    email: string;
    displayName: string;
    plan: string;
    subscriptionStatus: string;
    stripeCustomerId: string | null;
    stripeSubscriptionId: string | null;
    currentPeriodEnd: Date | null;
    createdAt: Date;
    updatedAt: Date;
  }): UserRecord {
    return {
      uid: row.uid,
      email: row.email,
      displayName: row.displayName,
      plan: (row.plan as PlanTier) || PlanTier.AUDIT,
      subscriptionStatus: (row.subscriptionStatus as SubscriptionStatus) || SubscriptionStatus.NONE,
      stripeCustomerId: row.stripeCustomerId,
      stripeSubscriptionId: row.stripeSubscriptionId,
      currentPeriodEnd: row.currentPeriodEnd ? row.currentPeriodEnd.toISOString() : null,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
    };
  }

  private mapIssue(row: {
    id: string;
    scanRunId: string;
    category: string;
    severity: string;
    title: string;
    description: string;
    remediation: string;
    pageUrl: string;
    evidence: unknown;
    createdAt: Date;
  }): ScanIssueRecord {
    return {
      id: row.id,
      scanRunId: row.scanRunId,
      category: row.category as IssueCategory,
      severity: row.severity as IssueSeverity,
      title: row.title,
      description: row.description,
      remediation: row.remediation,
      pageUrl: row.pageUrl,
      evidence: (row.evidence && typeof row.evidence === 'object' ? row.evidence : {}) as Record<string, unknown>,
      createdAt: row.createdAt.toISOString(),
    };
  }

  private mapScanRun(
    row: {
      id: string;
      shareSlug: string;
      ownerId: string | null;
      isPublic: boolean;
      targetUrl: string;
      status: string;
      triggerType: string;
      scanMode: string;
      score: number | null;
      grade: string | null;
      summary: unknown;
      pagesScanned: number;
      durationMs: number | null;
      errorMessage: string | null;
      projectId: string | null;
      createdAt: Date;
      startedAt: Date | null;
      completedAt: Date | null;
      issues?: Array<{
        id: string;
        scanRunId: string;
        category: string;
        severity: string;
        title: string;
        description: string;
        remediation: string;
        pageUrl: string;
        evidence: unknown;
        createdAt: Date;
      }>;
    }
  ): ScanRunRecord {
    return {
      id: row.id,
      shareSlug: row.shareSlug,
      ownerId: row.ownerId,
      isPublic: row.isPublic,
      targetUrl: row.targetUrl,
      status: row.status as ScanStatus,
      triggerType: row.triggerType as TriggerType,
      scanMode: row.scanMode as ScanMode,
      score: row.score,
      grade: (row.grade as LaunchGrade | null) ?? null,
      summary: (row.summary as ScanSummary | null) ?? null,
      pagesScanned: row.pagesScanned,
      durationMs: row.durationMs,
      errorMessage: row.errorMessage,
      projectId: row.projectId,
      createdAt: row.createdAt.toISOString(),
      startedAt: row.startedAt ? row.startedAt.toISOString() : null,
      completedAt: row.completedAt ? row.completedAt.toISOString() : null,
      ...(row.issues !== undefined ? { issues: row.issues.map((i) => this.mapIssue(i)) } : {}),
    };
  }

  async upsertAuthenticatedUser(input: UpsertUserInput): Promise<UserRecord> {
    await this.ensureReady();
    const normalizedEmail = input.email.trim().toLowerCase();
    const displayName = (input.displayName || normalizedEmail.split('@')[0] || 'Engineer').slice(0, 120);

    const byUid = await this.prisma.user.findUnique({ where: { uid: input.uid } });
    if (byUid) {
      const updated = await this.prisma.user.update({
        where: { uid: input.uid },
        data: { email: normalizedEmail, displayName },
      });
      return this.mapUser(updated);
    }

    if (input.emailVerified !== false) {
      const byEmail = await this.prisma.user.findFirst({
        where: { email: { equals: normalizedEmail, mode: 'insensitive' } },
      });
      if (byEmail) {
        const oldUid = byEmail.uid;
        const rebound = await this.prisma.$transaction(async (tx) => {
          const updatedUser = await tx.user.update({
            where: { uid: oldUid },
            data: { uid: input.uid, displayName },
          });
          await tx.project.updateMany({
            where: { ownerId: oldUid },
            data: { ownerId: input.uid },
          });
          await tx.scanRun.updateMany({
            where: { ownerId: oldUid },
            data: { ownerId: input.uid },
          });
          return updatedUser;
        });
        return this.mapUser(rebound);
      }
    }

    const created = await this.prisma.user.create({
      data: {
        uid: input.uid,
        email: normalizedEmail,
        displayName,
        plan: PlanTier.AUDIT,
        subscriptionStatus: SubscriptionStatus.NONE,
      },
    });
    return this.mapUser(created);
  }

  async getUserByUid(uid: string): Promise<UserRecord | null> {
    await this.ensureReady();
    const row = await this.prisma.user.findUnique({ where: { uid } });
    return row ? this.mapUser(row) : null;
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    await this.ensureReady();
    const row = await this.prisma.user.findFirst({
      where: { email: { equals: email.trim(), mode: 'insensitive' } },
    });
    return row ? this.mapUser(row) : null;
  }

  async getUserByStripeCustomerId(customerId: string): Promise<UserRecord | null> {
    await this.ensureReady();
    const row = await this.prisma.user.findUnique({ where: { stripeCustomerId: customerId } });
    return row ? this.mapUser(row) : null;
  }

  async updateUserBilling(uid: string, patch: UpdateUserBillingInput): Promise<UserRecord | null> {
    await this.ensureReady();
    const existing = await this.prisma.user.findUnique({ where: { uid } });
    if (!existing) return null;

    const updated = await this.prisma.user.update({
      where: { uid },
      data: {
        plan: patch.plan ?? (existing.plan as PlanTier),
        subscriptionStatus:
          patch.subscriptionStatus ?? (existing.subscriptionStatus as SubscriptionStatus),
        stripeCustomerId:
          patch.stripeCustomerId !== undefined ? patch.stripeCustomerId : existing.stripeCustomerId,
        stripeSubscriptionId:
          patch.stripeSubscriptionId !== undefined
            ? patch.stripeSubscriptionId
            : existing.stripeSubscriptionId,
        currentPeriodEnd:
          patch.currentPeriodEnd !== undefined
            ? patch.currentPeriodEnd
              ? new Date(patch.currentPeriodEnd)
              : null
            : existing.currentPeriodEnd,
      },
    });
    return this.mapUser(updated);
  }

  async listUsers(): Promise<UserRecord[]> {
    await this.ensureReady();
    const rows = await this.prisma.user.findMany({ orderBy: { createdAt: 'asc' } });
    return rows.map((r) => this.mapUser(r));
  }

  async countProjectsByOwner(ownerId: string): Promise<number> {
    await this.ensureReady();
    return this.prisma.project.count({ where: { ownerId } });
  }

  async countMonthlyScansByOwner(ownerId: string): Promise<number> {
    await this.ensureReady();
    const now = new Date();
    const monthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0));
    return this.prisma.scanRun.count({
      where: {
        ownerId,
        createdAt: { gte: monthStart },
      },
    });
  }

  async recordStripeEventIfNew(eventId: string, eventType: string): Promise<boolean> {
    await this.ensureReady();
    const res = await this.prisma.stripeEvent.createMany({
      data: [{ eventId, eventType }],
      skipDuplicates: true,
    });
    return res.count > 0;
  }

  async createProject(input: CreateProjectInput): Promise<ProjectRecord> {
    await this.ensureReady();
    const minScoreGate = Math.max(0, Math.min(100, Math.round(input.minScoreGate ?? 80)));
    const row = await this.prisma.project.create({
      data: {
        ...(input.id ? { id: input.id } : {}),
        ownerId: input.ownerId,
        name: input.name,
        targetUrl: input.targetUrl,
        webhookToken: input.webhookToken || generateWebhookToken(),
        minScoreGate,
      },
    });
    return {
      id: row.id,
      ownerId: row.ownerId,
      name: row.name,
      targetUrl: row.targetUrl,
      webhookToken: row.webhookToken,
      minScoreGate: row.minScoreGate,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
      recentScans: [],
    };
  }

  async syncProjects(ownerId: string, projects: CreateProjectInput[]): Promise<ProjectRecord[]> {
    await this.ensureReady();
    for (const p of projects) {
      if (!p.id) continue;
      const existing = await this.prisma.project.findUnique({ where: { id: p.id } });
      if (existing && existing.ownerId !== ownerId) {
        continue;
      }
      if (existing) {
        await this.prisma.project.update({
          where: { id: p.id },
          data: {
            name: p.name,
            targetUrl: p.targetUrl,
            webhookToken: p.webhookToken || existing.webhookToken,
          },
        });
      } else {
        await this.prisma.project.create({
          data: {
            id: p.id,
            ownerId,
            name: p.name,
            targetUrl: p.targetUrl,
            webhookToken: p.webhookToken || generateWebhookToken(),
            minScoreGate: Math.max(0, Math.min(100, Math.round(p.minScoreGate ?? 80))),
          },
        });
      }
    }
    return this.listProjectsByOwner(ownerId);
  }

  async listProjectsByOwner(ownerId: string): Promise<ProjectRecord[]> {
    await this.ensureReady();
    const rows = await this.prisma.project.findMany({
      where: { ownerId },
      orderBy: { createdAt: 'desc' },
      include: {
        scanRuns: {
          orderBy: { createdAt: 'desc' },
          take: 5,
        },
      },
    });
    return rows.map((row) => ({
      id: row.id,
      ownerId: row.ownerId,
      name: row.name,
      targetUrl: row.targetUrl,
      webhookToken: row.webhookToken,
      minScoreGate: row.minScoreGate,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
      recentScans: row.scanRuns.map((s) => this.mapScanRun(s)),
    }));
  }

  async getProjectById(id: string): Promise<ProjectRecord | null> {
    await this.ensureReady();
    const row = await this.prisma.project.findUnique({ where: { id } });
    if (!row) return null;
    return {
      id: row.id,
      ownerId: row.ownerId,
      name: row.name,
      targetUrl: row.targetUrl,
      webhookToken: row.webhookToken,
      minScoreGate: row.minScoreGate,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
    };
  }

  async getProjectByWebhookToken(token: string): Promise<ProjectRecord | null> {
    await this.ensureReady();
    const row = await this.prisma.project.findUnique({ where: { webhookToken: token } });
    if (!row) return null;
    return {
      id: row.id,
      ownerId: row.ownerId,
      name: row.name,
      targetUrl: row.targetUrl,
      webhookToken: row.webhookToken,
      minScoreGate: row.minScoreGate,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
    };
  }

  async rotateProjectWebhookToken(id: string, ownerId: string): Promise<ProjectRecord | null> {
    await this.ensureReady();
    const existing = await this.prisma.project.findFirst({ where: { id, ownerId } });
    if (!existing) return null;

    const updated = await this.prisma.project.update({
      where: { id },
      data: { webhookToken: generateWebhookToken() },
      include: {
        scanRuns: {
          orderBy: { createdAt: 'desc' },
          take: 5,
        },
      },
    });
    return {
      id: updated.id,
      ownerId: updated.ownerId,
      name: updated.name,
      targetUrl: updated.targetUrl,
      webhookToken: updated.webhookToken,
      minScoreGate: updated.minScoreGate,
      createdAt: updated.createdAt.toISOString(),
      updatedAt: updated.updatedAt.toISOString(),
      recentScans: updated.scanRuns.map((s) => this.mapScanRun(s)),
    };
  }

  async deleteProject(id: string, ownerId: string): Promise<boolean> {
    await this.ensureReady();
    const res = await this.prisma.project.deleteMany({ where: { id, ownerId } });
    return res.count > 0;
  }

  async createScanRun(input: CreateScanInput): Promise<ScanRunRecord> {
    await this.ensureReady();
    const shareSlug = crypto.randomBytes(5).toString('hex');
    const row = await this.prisma.scanRun.create({
      data: {
        shareSlug,
        ownerId: input.ownerId ?? null,
        projectId: input.projectId ?? null,
        isPublic: input.isPublic !== false,
        targetUrl: input.targetUrl,
        status: ScanStatus.QUEUED,
        triggerType: input.triggerType ?? TriggerType.MANUAL,
        scanMode: ScanMode.PLAYWRIGHT,
      },
      include: { issues: true },
    });
    return this.mapScanRun(row);
  }

  async updateScanRun(id: string, patch: UpdateScanInput): Promise<ScanRunRecord | null> {
    await this.ensureReady();
    const existing = await this.prisma.scanRun.findUnique({ where: { id } });
    if (!existing) return null;

    const row = await this.prisma.scanRun.update({
      where: { id },
      data: {
        ...(patch.status !== undefined ? { status: patch.status } : {}),
        ...(patch.scanMode !== undefined ? { scanMode: patch.scanMode } : {}),
        ...(patch.score !== undefined ? { score: patch.score } : {}),
        ...(patch.grade !== undefined ? { grade: patch.grade } : {}),
        ...(patch.summary !== undefined
          ? {
              summary: patch.summary
                ? (patch.summary as unknown as Prisma.InputJsonValue)
                : Prisma.DbNull,
            }
          : {}),
        ...(patch.pagesScanned !== undefined ? { pagesScanned: patch.pagesScanned } : {}),
        ...(patch.durationMs !== undefined ? { durationMs: patch.durationMs } : {}),
        ...(patch.errorMessage !== undefined ? { errorMessage: patch.errorMessage } : {}),
        ...(patch.startedAt !== undefined
          ? { startedAt: patch.startedAt ? new Date(patch.startedAt) : null }
          : {}),
        ...(patch.completedAt !== undefined
          ? { completedAt: patch.completedAt ? new Date(patch.completedAt) : null }
          : {}),
      },
      include: { issues: { orderBy: { createdAt: 'asc' } } },
    });
    return this.mapScanRun(row);
  }

  async addScanIssues(scanRunId: string, issues: ScanIssueInput[]): Promise<ScanIssueRecord[]> {
    await this.ensureReady();
    if (issues.length > 0) {
      await this.prisma.scanIssue.createMany({
        data: issues.map((issue) => ({
          scanRunId,
          category: issue.category,
          severity: issue.severity,
          title: issue.title,
          description: issue.description,
          remediation: issue.remediation,
          pageUrl: issue.pageUrl,
          evidence: (issue.evidence ?? {}) as unknown as Prisma.InputJsonValue,
        })),
      });
    }
    const rows = await this.prisma.scanIssue.findMany({
      where: { scanRunId },
      orderBy: { createdAt: 'asc' },
    });
    return rows.map((r) => this.mapIssue(r));
  }

  async getScanByIdOrSlug(idOrSlug: string): Promise<ScanRunRecord | null> {
    await this.ensureReady();
    const row = await this.prisma.scanRun.findFirst({
      where: {
        OR: [{ id: idOrSlug }, { shareSlug: idOrSlug }],
      },
      include: {
        issues: { orderBy: { createdAt: 'asc' } },
      },
    });
    return row ? this.mapScanRun(row) : null;
  }

  async listRecentScans(limit = 15): Promise<ScanRunRecord[]> {
    await this.ensureReady();
    const rows = await this.prisma.scanRun.findMany({
      where: { isPublic: true },
      orderBy: { createdAt: 'desc' },
      take: limit,
    });
    return rows.map((r) => this.mapScanRun(r));
  }

  async listScansByOwner(ownerId: string, limit = 25): Promise<ScanRunRecord[]> {
    await this.ensureReady();
    const rows = await this.prisma.scanRun.findMany({
      where: { ownerId },
      orderBy: { createdAt: 'desc' },
      take: limit,
    });
    return rows.map((r) => this.mapScanRun(r));
  }

  async listScansByProject(projectId: string, limit = 10): Promise<ScanRunRecord[]> {
    await this.ensureReady();
    const rows = await this.prisma.scanRun.findMany({
      where: { projectId },
      orderBy: { createdAt: 'desc' },
      take: limit,
    });
    return rows.map((r) => this.mapScanRun(r));
  }

  async findPreviousCompletedScan(current: ScanRunRecord): Promise<ScanRunRecord | null> {
    await this.ensureReady();
    const createdBefore = new Date(current.createdAt);
    let row = current.projectId
      ? await this.prisma.scanRun.findFirst({
          where: {
            projectId: current.projectId,
            id: { not: current.id },
            status: ScanStatus.COMPLETED,
            createdAt: { lt: createdBefore },
          },
          orderBy: { createdAt: 'desc' },
          include: { issues: { orderBy: { createdAt: 'asc' } } },
        })
      : null;

    if (!row) {
      row = await this.prisma.scanRun.findFirst({
        where: {
          targetUrl: current.targetUrl,
          id: { not: current.id },
          status: ScanStatus.COMPLETED,
          createdAt: { lt: createdBefore },
          OR: [
            { isPublic: true },
            ...(current.ownerId ? [{ ownerId: current.ownerId }] : []),
          ],
        },
        orderBy: { createdAt: 'desc' },
        include: { issues: { orderBy: { createdAt: 'asc' } } },
      });
    }

    return row ? this.mapScanRun(row) : null;
  }

  async clearForTesting(): Promise<void> {
    if (process.env.NODE_ENV !== 'test') throw new Error('Database reset requires NODE_ENV=test');
    await this.ensureReady();
    await this.prisma.$transaction([
      // shipcheck-ignore: test-only NODE_ENV=test-guarded reset
      this.prisma.scanIssue.deleteMany(),
      // shipcheck-ignore: test-only NODE_ENV=test-guarded reset
      this.prisma.scanRun.deleteMany(),
      // shipcheck-ignore: test-only NODE_ENV=test-guarded reset
      this.prisma.project.deleteMany(),
      // shipcheck-ignore: test-only NODE_ENV=test-guarded reset
      this.prisma.stripeEvent.deleteMany(),
      // shipcheck-ignore: test-only NODE_ENV=test-guarded reset
      this.prisma.user.deleteMany(),
    ]);
  }
}
