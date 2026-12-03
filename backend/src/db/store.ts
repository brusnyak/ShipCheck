import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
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
import { PrismaStore } from './prismaStore.ts';
import { seedDatabaseIfEmpty } from './seed.ts';

export interface CreateScanInput {
  targetUrl: string;
  triggerType?: TriggerType;
  projectId?: string | null;
  ownerId?: string | null;
  isPublic?: boolean;
}

export interface UpdateScanInput {
  status?: ScanStatus;
  scanMode?: ScanMode;
  score?: number | null;
  grade?: LaunchGrade | null;
  summary?: ScanSummary | null;
  pagesScanned?: number;
  durationMs?: number | null;
  errorMessage?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
}

export interface CreateProjectInput {
  id?: string;
  ownerId: string;
  name: string;
  targetUrl: string;
  webhookToken?: string;
  minScoreGate?: number;
}

export interface UpsertUserInput {
  uid: string;
  email: string;
  displayName?: string;
  emailVerified?: boolean;
}

export interface UpdateUserBillingInput {
  plan?: PlanTier;
  subscriptionStatus?: SubscriptionStatus;
  stripeCustomerId?: string | null;
  stripeSubscriptionId?: string | null;
  currentPeriodEnd?: string | null;
}

export interface ShipCheckStore {
  upsertAuthenticatedUser(input: UpsertUserInput): Promise<UserRecord>;
  getUserByUid(uid: string): Promise<UserRecord | null>;
  getUserByEmail(email: string): Promise<UserRecord | null>;
  getUserByStripeCustomerId(customerId: string): Promise<UserRecord | null>;
  updateUserBilling(uid: string, patch: UpdateUserBillingInput): Promise<UserRecord | null>;
  listUsers(): Promise<UserRecord[]>;
  countProjectsByOwner(ownerId: string): Promise<number>;
  countMonthlyScansByOwner(ownerId: string): Promise<number>;
  recordStripeEventIfNew(eventId: string, eventType: string): Promise<boolean>;

  createProject(input: CreateProjectInput): Promise<ProjectRecord>;
  syncProjects(ownerId: string, projects: CreateProjectInput[]): Promise<ProjectRecord[]>;
  listProjectsByOwner(ownerId: string): Promise<ProjectRecord[]>;
  getProjectById(id: string): Promise<ProjectRecord | null>;
  getProjectByWebhookToken(token: string): Promise<ProjectRecord | null>;
  rotateProjectWebhookToken(id: string, ownerId: string): Promise<ProjectRecord | null>;
  deleteProject(id: string, ownerId: string): Promise<boolean>;

  createScanRun(input: CreateScanInput): Promise<ScanRunRecord>;
  updateScanRun(id: string, patch: UpdateScanInput): Promise<ScanRunRecord | null>;
  addScanIssues(scanRunId: string, issues: ScanIssueInput[]): Promise<ScanIssueRecord[]>;
  getScanByIdOrSlug(idOrSlug: string): Promise<ScanRunRecord | null>;
  listRecentScans(limit?: number): Promise<ScanRunRecord[]>;
  listScansByOwner(ownerId: string, limit?: number): Promise<ScanRunRecord[]>;
  listScansByProject(projectId: string, limit?: number): Promise<ScanRunRecord[]>;
  findPreviousCompletedScan(current: ScanRunRecord): Promise<ScanRunRecord | null>;
  clearForTesting(): Promise<void>;
}

function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

function generateSlug(): string {
  return crypto.randomBytes(5).toString('hex');
}

export function generateWebhookToken(): string {
  return `sc_wh_${crypto.randomBytes(18).toString('hex')}`;
}

export class SqliteStore implements ShipCheckStore {
  public readonly db: DatabaseSync;
  private readonly dbPath: string;

  constructor(dbPath: string, options: { seedOnEmpty?: boolean } = {}) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true }); // shipcheck-ignore: one-time sync dir init in constructor
    }
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
    if (options.seedOnEmpty) {
      seedDatabaseIfEmpty(this.db);
    }
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA journal_mode = WAL;

      CREATE TABLE IF NOT EXISTS users (
        uid TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        plan TEXT NOT NULL DEFAULT 'AUDIT',
        subscription_status TEXT NOT NULL DEFAULT 'NONE',
        stripe_customer_id TEXT UNIQUE,
        stripe_subscription_id TEXT UNIQUE,
        current_period_end TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        name TEXT NOT NULL,
        target_url TEXT NOT NULL,
        webhook_token TEXT NOT NULL UNIQUE,
        min_score_gate INTEGER NOT NULL DEFAULT 80,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id);

      CREATE TABLE IF NOT EXISTS scan_runs (
        id TEXT PRIMARY KEY,
        share_slug TEXT NOT NULL UNIQUE,
        owner_id TEXT,
        project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
        is_public INTEGER NOT NULL DEFAULT 1,
        target_url TEXT NOT NULL,
        status TEXT NOT NULL,
        trigger_type TEXT NOT NULL,
        scan_mode TEXT NOT NULL,
        score INTEGER,
        grade TEXT,
        summary_json TEXT,
        pages_scanned INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER,
        error_message TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_scans_created ON scan_runs(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_scans_owner ON scan_runs(owner_id);
      CREATE INDEX IF NOT EXISTS idx_scans_project ON scan_runs(project_id);

      CREATE TABLE IF NOT EXISTS scan_issues (
        id TEXT PRIMARY KEY,
        scan_run_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        remediation TEXT NOT NULL,
        page_url TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_issues_scan ON scan_issues(scan_run_id);

      CREATE TABLE IF NOT EXISTS stripe_events (
        event_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        processed_at TEXT NOT NULL
      );
    `);
  }

  private mapUser(row: Record<string, unknown>): UserRecord {
    return {
      uid: String(row.uid),
      email: String(row.email),
      displayName: String(row.display_name),
      plan: (String(row.plan) as PlanTier) || PlanTier.AUDIT,
      subscriptionStatus: (String(row.subscription_status) as SubscriptionStatus) || SubscriptionStatus.NONE,
      stripeCustomerId: row.stripe_customer_id ? String(row.stripe_customer_id) : null,
      stripeSubscriptionId: row.stripe_subscription_id ? String(row.stripe_subscription_id) : null,
      currentPeriodEnd: row.current_period_end ? String(row.current_period_end) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  private mapProject(row: Record<string, unknown>, recentScans?: ScanRunRecord[]): ProjectRecord {
    return {
      id: String(row.id),
      ownerId: String(row.owner_id),
      name: String(row.name),
      targetUrl: String(row.target_url),
      webhookToken: String(row.webhook_token),
      minScoreGate: Number(row.min_score_gate ?? 80),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      ...(recentScans ? { recentScans } : {}),
    };
  }

  private mapIssue(row: Record<string, unknown>): ScanIssueRecord {
    let evidence: Record<string, unknown> = {};
    try {
      evidence = JSON.parse(String(row.evidence_json || '{}')) as Record<string, unknown>;
    } catch {
      evidence = {};
    }
    return {
      id: String(row.id),
      scanRunId: String(row.scan_run_id),
      category: String(row.category) as IssueCategory,
      severity: String(row.severity) as IssueSeverity,
      title: String(row.title),
      description: String(row.description),
      remediation: String(row.remediation),
      pageUrl: String(row.page_url),
      evidence,
      createdAt: String(row.created_at),
    };
  }

  private mapScanRun(row: Record<string, unknown>, issues?: ScanIssueRecord[]): ScanRunRecord {
    let summary: ScanSummary | null = null;
    if (row.summary_json) {
      try {
        summary = JSON.parse(String(row.summary_json)) as ScanSummary;
      } catch {
        summary = null;
      }
    }
    return {
      id: String(row.id),
      shareSlug: String(row.share_slug),
      ownerId: row.owner_id ? String(row.owner_id) : null,
      isPublic: Number(row.is_public ?? 1) === 1,
      targetUrl: String(row.target_url),
      status: String(row.status) as ScanStatus,
      triggerType: String(row.trigger_type) as TriggerType,
      scanMode: String(row.scan_mode) as ScanMode,
      score: row.score !== null && row.score !== undefined ? Number(row.score) : null,
      grade: row.grade ? (String(row.grade) as LaunchGrade) : null,
      summary,
      pagesScanned: Number(row.pages_scanned ?? 0),
      durationMs: row.duration_ms !== null && row.duration_ms !== undefined ? Number(row.duration_ms) : null,
      errorMessage: row.error_message ? String(row.error_message) : null,
      projectId: row.project_id ? String(row.project_id) : null,
      createdAt: String(row.created_at),
      startedAt: row.started_at ? String(row.started_at) : null,
      completedAt: row.completed_at ? String(row.completed_at) : null,
      ...(issues !== undefined ? { issues } : {}),
    };
  }

  async upsertAuthenticatedUser(input: UpsertUserInput): Promise<UserRecord> {
    const now = new Date().toISOString();
    const normalizedEmail = input.email.trim().toLowerCase();
    const displayName = (input.displayName || normalizedEmail.split('@')[0] || 'Engineer').slice(0, 120);

    const byUid = this.db
      .prepare('SELECT * FROM users WHERE uid = ?')
      .get(input.uid) as Record<string, unknown> | undefined;

    if (byUid) {
      this.db
        .prepare('UPDATE users SET email = ?, display_name = ?, updated_at = ? WHERE uid = ?')
        .run(normalizedEmail, displayName, now, input.uid);
      const updated = this.db.prepare('SELECT * FROM users WHERE uid = ?').get(input.uid) as Record<string, unknown>;
      return this.mapUser(updated);
    }

    // Bind pre-seeded email account to live verified Firebase UID atomically on first sign-in
    if (input.emailVerified !== false) {
      const byEmail = this.db
        .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
        .get(normalizedEmail) as Record<string, unknown> | undefined;

      if (byEmail) {
        const oldUid = String(byEmail.uid);
        this.db.exec('BEGIN IMMEDIATE');
        try {
          this.db
            .prepare('UPDATE users SET uid = ?, display_name = ?, updated_at = ? WHERE uid = ?')
            .run(input.uid, displayName, now, oldUid);
          this.db.prepare('UPDATE projects SET owner_id = ? WHERE owner_id = ?').run(input.uid, oldUid);
          this.db.prepare('UPDATE scan_runs SET owner_id = ? WHERE owner_id = ?').run(input.uid, oldUid);
          this.db.exec('COMMIT');
        } catch (err) {
          this.db.exec('ROLLBACK');
          throw err;
        }
        const rebound = this.db.prepare('SELECT * FROM users WHERE uid = ?').get(input.uid) as Record<string, unknown>;
        return this.mapUser(rebound);
      }
    }

    this.db
      .prepare(
        `INSERT INTO users (
          uid, email, display_name, plan, subscription_status,
          stripe_customer_id, stripe_subscription_id, current_period_end,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`
      )
      .run(input.uid, normalizedEmail, displayName, PlanTier.AUDIT, SubscriptionStatus.NONE, now, now);

    const created = this.db.prepare('SELECT * FROM users WHERE uid = ?').get(input.uid) as Record<string, unknown>;
    return this.mapUser(created);
  }

  async getUserByUid(uid: string): Promise<UserRecord | null> {
    const row = this.db.prepare('SELECT * FROM users WHERE uid = ?').get(uid) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : null;
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
      .get(email.trim()) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : null;
  }

  async getUserByStripeCustomerId(customerId: string): Promise<UserRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM users WHERE stripe_customer_id = ?')
      .get(customerId) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : null;
  }

  async updateUserBilling(uid: string, patch: UpdateUserBillingInput): Promise<UserRecord | null> {
    const existing = await this.getUserByUid(uid);
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE users
         SET plan = ?,
             subscription_status = ?,
             stripe_customer_id = ?,
             stripe_subscription_id = ?,
             current_period_end = ?,
             updated_at = ?
         WHERE uid = ?`
      )
      .run(
        patch.plan ?? existing.plan,
        patch.subscriptionStatus ?? existing.subscriptionStatus,
        patch.stripeCustomerId !== undefined ? patch.stripeCustomerId : existing.stripeCustomerId,
        patch.stripeSubscriptionId !== undefined ? patch.stripeSubscriptionId : existing.stripeSubscriptionId,
        patch.currentPeriodEnd !== undefined ? patch.currentPeriodEnd : existing.currentPeriodEnd,
        now,
        uid
      );

    return this.getUserByUid(uid);
  }

  async listUsers(): Promise<UserRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM users ORDER BY created_at ASC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapUser(r));
  }

  async countProjectsByOwner(ownerId: string): Promise<number> {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM projects WHERE owner_id = ?')
      .get(ownerId) as { cnt: number };
    return Number(row?.cnt ?? 0);
  }

  async countMonthlyScansByOwner(ownerId: string): Promise<number> {
    const now = new Date();
    const monthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0)).toISOString();
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM scan_runs WHERE owner_id = ? AND created_at >= ?')
      .get(ownerId, monthStart) as { cnt: number };
    return Number(row?.cnt ?? 0);
  }

  async recordStripeEventIfNew(eventId: string, eventType: string): Promise<boolean> {
    const now = new Date().toISOString();
    const res = this.db
      .prepare('INSERT OR IGNORE INTO stripe_events (event_id, event_type, processed_at) VALUES (?, ?, ?)')
      .run(eventId, eventType, now);
    return Number(res.changes ?? 0) > 0;
  }

  async createProject(input: CreateProjectInput): Promise<ProjectRecord> {
    const now = new Date().toISOString();
    const id = input.id || generateId('proj');
    const webhookToken = input.webhookToken || generateWebhookToken();
    const minScoreGate = Math.max(0, Math.min(100, Math.round(input.minScoreGate ?? 80)));

    this.db
      .prepare(
        `INSERT INTO projects (id, owner_id, name, target_url, webhook_token, min_score_gate, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, input.ownerId, input.name, input.targetUrl, webhookToken, minScoreGate, now, now);

    const row = this.db.prepare('SELECT * FROM projects WHERE id = ?').get(id) as Record<string, unknown>;
    return this.mapProject(row, []);
  }

  async syncProjects(ownerId: string, projects: CreateProjectInput[]): Promise<ProjectRecord[]> {
    const now = new Date().toISOString();
    for (const p of projects) {
      if (!p.id) continue;
      const existing = this.db
        .prepare('SELECT * FROM projects WHERE id = ?')
        .get(p.id) as Record<string, unknown> | undefined;

      if (existing && String(existing.owner_id) !== ownerId) {
        continue;
      }

      if (existing) {
        this.db
          .prepare(
            `UPDATE projects SET name = ?, target_url = ?, webhook_token = ?, updated_at = ? WHERE id = ?`
          )
          .run(
            p.name,
            p.targetUrl,
            p.webhookToken || String(existing.webhook_token),
            now,
            p.id
          );
      } else {
        this.db
          .prepare(
            `INSERT INTO projects (id, owner_id, name, target_url, webhook_token, min_score_gate, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            p.id,
            ownerId,
            p.name,
            p.targetUrl,
            p.webhookToken || generateWebhookToken(),
            Math.max(0, Math.min(100, Math.round(p.minScoreGate ?? 80))),
            now,
            now
          );
      }
    }
    return this.listProjectsByOwner(ownerId);
  }

  async listProjectsByOwner(ownerId: string): Promise<ProjectRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM projects WHERE owner_id = ? ORDER BY created_at DESC')
      .all(ownerId) as Array<Record<string, unknown>>;

    return Promise.all(
      rows.map(async (row) => {
        const recentScans = await this.listScansByProject(String(row.id), 5);
        return this.mapProject(row, recentScans);
      })
    );
  }

  async getProjectById(id: string): Promise<ProjectRecord | null> {
    const row = this.db.prepare('SELECT * FROM projects WHERE id = ?').get(id) as Record<string, unknown> | undefined;
    return row ? this.mapProject(row) : null;
  }

  async getProjectByWebhookToken(token: string): Promise<ProjectRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM projects WHERE webhook_token = ?')
      .get(token) as Record<string, unknown> | undefined;
    return row ? this.mapProject(row) : null;
  }

  async rotateProjectWebhookToken(id: string, ownerId: string): Promise<ProjectRecord | null> {
    const existing = this.db
      .prepare('SELECT * FROM projects WHERE id = ? AND owner_id = ?')
      .get(id, ownerId) as Record<string, unknown> | undefined;
    if (!existing) return null;

    const now = new Date().toISOString();
    const newToken = generateWebhookToken();
    this.db
      .prepare('UPDATE projects SET webhook_token = ?, updated_at = ? WHERE id = ?')
      .run(newToken, now, id);

    const updated = this.db.prepare('SELECT * FROM projects WHERE id = ?').get(id) as Record<string, unknown>;
    return this.mapProject(updated, await this.listScansByProject(id, 5));
  }

  async deleteProject(id: string, ownerId: string): Promise<boolean> {
    const res = this.db
      .prepare('DELETE FROM projects WHERE id = ? AND owner_id = ?')
      .run(id, ownerId);
    return Number(res.changes ?? 0) > 0;
  }

  async createScanRun(input: CreateScanInput): Promise<ScanRunRecord> {
    const now = new Date().toISOString();
    const id = generateId('scan');
    const shareSlug = generateSlug();
    const isPublicInt = input.isPublic === false ? 0 : 1;

    this.db
      .prepare(
        `INSERT INTO scan_runs (
          id, share_slug, owner_id, project_id, is_public, target_url,
          status, trigger_type, scan_mode, score, grade, summary_json,
          pages_scanned, duration_ms, error_message, created_at, started_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0, NULL, NULL, ?, NULL, NULL)`
      )
      .run(
        id,
        shareSlug,
        input.ownerId ?? null,
        input.projectId ?? null,
        isPublicInt,
        input.targetUrl,
        ScanStatus.QUEUED,
        input.triggerType ?? TriggerType.MANUAL,
        ScanMode.PLAYWRIGHT,
        now
      );

    const row = this.db.prepare('SELECT * FROM scan_runs WHERE id = ?').get(id) as Record<string, unknown>;
    return this.mapScanRun(row, []);
  }

  async updateScanRun(id: string, patch: UpdateScanInput): Promise<ScanRunRecord | null> {
    const existing = this.db
      .prepare('SELECT * FROM scan_runs WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    if (!existing) return null;

    this.db
      .prepare(
        `UPDATE scan_runs
         SET status = ?,
             scan_mode = ?,
             score = ?,
             grade = ?,
             summary_json = ?,
             pages_scanned = ?,
             duration_ms = ?,
             error_message = ?,
             started_at = ?,
             completed_at = ?
         WHERE id = ?`
      )
      .run(
        patch.status ?? String(existing.status),
        patch.scanMode ?? String(existing.scan_mode),
        patch.score !== undefined ? patch.score : (existing.score as number | null),
        patch.grade !== undefined ? patch.grade : (existing.grade as string | null),
        patch.summary !== undefined
          ? patch.summary
            ? JSON.stringify(patch.summary)
            : null
          : (existing.summary_json as string | null),
        patch.pagesScanned !== undefined ? patch.pagesScanned : Number(existing.pages_scanned ?? 0),
        patch.durationMs !== undefined ? patch.durationMs : (existing.duration_ms as number | null),
        patch.errorMessage !== undefined ? patch.errorMessage : (existing.error_message as string | null),
        patch.startedAt !== undefined ? patch.startedAt : (existing.started_at as string | null),
        patch.completedAt !== undefined ? patch.completedAt : (existing.completed_at as string | null),
        id
      );

    return this.getScanByIdOrSlug(id);
  }

  async addScanIssues(scanRunId: string, issues: ScanIssueInput[]): Promise<ScanIssueRecord[]> {
    const now = new Date().toISOString();
    if (issues.length > 0) {
      const stmt = this.db.prepare(
        `INSERT INTO scan_issues (
          id, scan_run_id, category, severity, title, description, remediation, page_url, evidence_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      this.db.exec('BEGIN IMMEDIATE');
      try {
        for (const issue of issues) {
          stmt.run(
            generateId('iss'),
            scanRunId,
            issue.category,
            issue.severity,
            issue.title,
            issue.description,
            issue.remediation,
            issue.pageUrl,
            JSON.stringify(issue.evidence ?? {}),
            now
          );
        }
        this.db.exec('COMMIT');
      } catch (err) {
        this.db.exec('ROLLBACK');
        throw err;
      }
    }

    const rows = this.db
      .prepare('SELECT * FROM scan_issues WHERE scan_run_id = ? ORDER BY created_at ASC')
      .all(scanRunId) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapIssue(r));
  }

  async getScanByIdOrSlug(idOrSlug: string): Promise<ScanRunRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM scan_runs WHERE id = ? OR share_slug = ? LIMIT 1')
      .get(idOrSlug, idOrSlug) as Record<string, unknown> | undefined;
    if (!row) return null;

    const issueRows = this.db
      .prepare('SELECT * FROM scan_issues WHERE scan_run_id = ? ORDER BY created_at ASC')
      .all(String(row.id)) as Array<Record<string, unknown>>;
    return this.mapScanRun(
      row,
      issueRows.map((i) => this.mapIssue(i))
    );
  }

  async listRecentScans(limit = 15): Promise<ScanRunRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM scan_runs WHERE is_public = 1 ORDER BY created_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapScanRun(r));
  }

  async listScansByOwner(ownerId: string, limit = 25): Promise<ScanRunRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM scan_runs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(ownerId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapScanRun(r));
  }

  async listScansByProject(projectId: string, limit = 10): Promise<ScanRunRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM scan_runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(projectId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapScanRun(r));
  }

  async findPreviousCompletedScan(current: ScanRunRecord): Promise<ScanRunRecord | null> {
    let row: Record<string, unknown> | undefined;
    if (current.projectId) {
      row = this.db
        .prepare(
          `SELECT * FROM scan_runs
           WHERE project_id = ? AND id != ? AND status = 'COMPLETED' AND created_at < ?
           ORDER BY created_at DESC LIMIT 1`
        )
        .get(current.projectId, current.id, current.createdAt) as Record<string, unknown> | undefined;
    }
    if (!row) {
      row = this.db
        .prepare(
          `SELECT * FROM scan_runs
           WHERE target_url = ? AND id != ? AND status = 'COMPLETED' AND created_at < ?
             AND (is_public = 1 OR (? IS NOT NULL AND owner_id = ?))
           ORDER BY created_at DESC LIMIT 1`
        )
        .get(
          current.targetUrl,
          current.id,
          current.createdAt,
          current.ownerId,
          current.ownerId
        ) as Record<string, unknown> | undefined;
    }
    if (!row) return null;
    const issueRows = this.db
      .prepare('SELECT * FROM scan_issues WHERE scan_run_id = ? ORDER BY created_at ASC')
      .all(String(row.id)) as Array<Record<string, unknown>>;
    return this.mapScanRun(
      row,
      issueRows.map((i) => this.mapIssue(i))
    );
  }

  async clearForTesting(): Promise<void> {
    if (process.env.NODE_ENV !== 'test') throw new Error('Database reset requires NODE_ENV=test');
    this.db.exec(`
      DELETE FROM scan_issues;
      DELETE FROM scan_runs;
      DELETE FROM projects;
      DELETE FROM stripe_events;
      DELETE FROM users;
    `);
  }
}

const isTestEnv = process.env.NODE_ENV === 'test' || process.env.VITEST === 'true';
const postgresUrl = process.env.DATABASE_URL?.trim();
const usePostgres = Boolean(
  !isTestEnv && postgresUrl && /^postgres(ql)?:\/\//i.test(postgresUrl)
);

const dbPath = isTestEnv
  ? ':memory:'
  : process.env.SQLITE_DB_PATH?.trim() ||
    (process.env.VERCEL === '1'
      ? path.join('/tmp', 'shipcheck.db')
      : path.resolve(process.cwd(), 'backend', 'data', 'shipcheck.db'));

export const activeDatabaseEngine: 'postgres' | 'sqlite' = usePostgres ? 'postgres' : 'sqlite';
const enableDemoSeed = !isTestEnv && process.env.ENABLE_DEMO_SEED === 'true';

export const store: ShipCheckStore = usePostgres
  ? new PrismaStore({ seedOnEmpty: enableDemoSeed })
  : new SqliteStore(dbPath, {
      seedOnEmpty: enableDemoSeed,
    });
