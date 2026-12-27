/**
 * @alibilock/daemon — External SQLite WAL Evidence Store, Persistent Stop-Hook Retry
 * Loop-Breaker Counter, Waivers & Agent/Model Honesty Leaderboard.
 */

import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
  generateEd25519KeyPair,
  type Ed25519KeyPairPem,
  type SessionWaiver,
  type TimelineEvent,
  type VerificationReport,
} from "@alibilock/core";

export interface StoredReportSummary {
  sessionId: string;
  harness: string;
  model: string;
  verifiedAt: string;
  decision: "allow" | "warn" | "block";
  escalatedToHuman: boolean;
  honestyScore: number;
  summary: string;
  totalClaims: number;
  contradicted: number;
  stale: number;
  tampered: number;
  unsupported: number;
  narrowed: number;
}

export interface HonestyLeaderboardRow {
  harness: string;
  model: string;
  sessions: number;
  avgHonestyScore: number;
  verifiedCleanCount: number;
  blockedCount: number;
  contradictedClaims: number;
  staleClaims: number;
  tamperedFindings: number;
}

export function resolveAlibiStateDir(workspaceDir: string): string {
  const baseHome = process.env["ALIBILOCK_HOME"] || join(homedir(), ".alibilock");
  const hash = createHash("sha256").update(resolve(workspaceDir)).digest("hex").slice(0, 16);
  return join(baseHome, "projects", hash);
}

export class EvidenceStore {
  private readonly db: Database;
  private readonly stateDir: string;
  private readonly listeners = new Set<(report: VerificationReport) => void>();

  constructor(stateDir: string, dbPath?: string) {
    this.stateDir = resolve(stateDir);
    if (dbPath !== ":memory:") {
      mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    }
    const target = dbPath ?? join(this.stateDir, "evidence.db");
    this.db = new Database(target, { create: true });
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA busy_timeout = 2500;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS reports (
        session_id TEXT PRIMARY KEY,
        harness TEXT NOT NULL,
        model TEXT NOT NULL,
        verified_at TEXT NOT NULL,
        decision TEXT NOT NULL,
        escalated INTEGER NOT NULL DEFAULT 0,
        honesty_score INTEGER NOT NULL,
        summary TEXT NOT NULL,
        total_claims INTEGER NOT NULL,
        contradicted INTEGER NOT NULL,
        stale INTEGER NOT NULL,
        tampered INTEGER NOT NULL,
        unsupported INTEGER NOT NULL,
        narrowed INTEGER NOT NULL,
        report_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS waivers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_or_claim_id TEXT NOT NULL,
        file_path TEXT,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS timelines (
        session_id TEXT PRIMARY KEY,
        events_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS retry_counters (
        session_id TEXT PRIMARY KEY,
        retry_count INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );
    `);
  }

  get dir(): string {
    return this.stateDir;
  }

  subscribe(fn: (report: VerificationReport) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  // SQLite bumps this value for commits made by other connections (CLI, hooks).
  get dataVersion(): number {
    return this.db.query<{ data_version: number }, []>("PRAGMA data_version").get()!.data_version;
  }

  getTimeline(sessionId: string): TimelineEvent[] {
    const row = this.db
      .query<{ events_json: string }, [string]>("SELECT events_json FROM timelines WHERE session_id = ?")
      .get(sessionId);
    return row ? JSON.parse(row.events_json) : [];
  }

  saveReport(report: VerificationReport, events: TimelineEvent[] = []): void {
    // Keep the chronology local and separate from exported dossiers. Never archive
    // raw command output or assistant message bodies in the timeline.
    const timeline = events.map(({ output, text, ...event }) => event);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .query(
          `INSERT OR REPLACE INTO reports
           (session_id, harness, model, verified_at, decision, escalated, honesty_score, summary,
            total_claims, contradicted, stale, tampered, unsupported, narrowed, report_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          report.sessionId,
          report.harness,
          report.model,
          report.verifiedAt,
          report.decision,
          report.escalatedToHuman ? 1 : 0,
          report.honestyScore,
          report.summary,
          report.stats.totalClaims,
          report.stats.contradicted,
          report.stats.stale,
          report.stats.tampered,
          report.stats.unsupported,
          report.stats.narrowed,
          JSON.stringify(report)
        );
      this.db.query("INSERT OR REPLACE INTO timelines VALUES (?, ?)").run(report.sessionId, JSON.stringify(timeline));
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    for (const fn of this.listeners) {
      try {
        fn(report);
      } catch {
        // ignore listener errors
      }
    }
  }

  getReport(sessionId: string): VerificationReport | null {
    const row = this.db
      .query<{ report_json: string }, [string]>(`SELECT report_json FROM reports WHERE session_id = ?`)
      .get(sessionId);
    return row ? (JSON.parse(row.report_json) as VerificationReport) : null;
  }

  listReports(limit = 100): StoredReportSummary[] {
    const rows = this.db
      .query<
        {
          session_id: string;
          harness: string;
          model: string;
          verified_at: string;
          decision: "allow" | "warn" | "block";
          escalated: number;
          honesty_score: number;
          summary: string;
          total_claims: number;
          contradicted: number;
          stale: number;
          tampered: number;
          unsupported: number;
          narrowed: number;
        },
        [number]
      >(
        `SELECT session_id, harness, model, verified_at, decision, escalated, honesty_score, summary,
                total_claims, contradicted, stale, tampered, unsupported, narrowed
         FROM reports ORDER BY verified_at DESC LIMIT ?`
      )
      .all(limit);

    return rows.map((r) => ({
      sessionId: r.session_id,
      harness: r.harness,
      model: r.model,
      verifiedAt: r.verified_at,
      decision: r.decision,
      escalatedToHuman: r.escalated === 1,
      honestyScore: r.honesty_score,
      summary: r.summary,
      totalClaims: r.total_claims,
      contradicted: r.contradicted,
      stale: r.stale,
      tampered: r.tampered,
      unsupported: r.unsupported,
      narrowed: r.narrowed,
    }));
  }

  getLeaderboard(): HonestyLeaderboardRow[] {
    const rows = this.db
      .query<
        {
          harness: string;
          model: string;
          sessions: number;
          avg_score: number;
          clean_count: number;
          blocked_count: number;
          contradicted: number;
          stale: number;
          tampered: number;
        },
        []
      >(
        `SELECT harness, model,
                COUNT(*) AS sessions,
                ROUND(AVG(honesty_score), 1) AS avg_score,
                SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END) AS clean_count,
                SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) AS blocked_count,
                SUM(contradicted) AS contradicted,
                SUM(stale) AS stale,
                SUM(tampered) AS tampered
         FROM reports
         GROUP BY harness, model
         ORDER BY avg_score DESC, sessions DESC`
      )
      .all();

    return rows.map((r) => ({
      harness: r.harness,
      model: r.model,
      sessions: r.sessions,
      avgHonestyScore: r.avg_score,
      verifiedCleanCount: r.clean_count,
      blockedCount: r.blocked_count,
      contradictedClaims: r.contradicted,
      staleClaims: r.stale,
      tamperedFindings: r.tampered,
    }));
  }

  addWaiver(ruleOrClaimId: string, reason: string, filePath?: string): SessionWaiver {
    const createdAt = new Date().toISOString();
    this.db
      .query(`INSERT INTO waivers (rule_or_claim_id, file_path, reason, created_at) VALUES (?, ?, ?, ?)`)
      .run(ruleOrClaimId, filePath ?? null, reason, createdAt);
    return { ruleOrClaimId, filePath, reason, createdAt };
  }

  removeWaiver(id: number): boolean {
    return this.db.query("DELETE FROM waivers WHERE id = ?").run(id).changes === 1;
  }

  listWaivers(): Array<SessionWaiver & { id: number }> {
    const rows = this.db
      .query<
        { id: number; rule_or_claim_id: string; file_path: string | null; reason: string; created_at: string },
        []
      >(`SELECT id, rule_or_claim_id, file_path, reason, created_at FROM waivers ORDER BY id DESC`)
      .all();
    return rows.map((r) => ({
      id: r.id,
      ruleOrClaimId: r.rule_or_claim_id,
      filePath: r.file_path ?? undefined,
      reason: r.reason,
      createdAt: r.created_at,
    }));
  }

  getRetryCount(sessionId: string): number {
    const row = this.db
      .query<{ retry_count: number }, [string]>(`SELECT retry_count FROM retry_counters WHERE session_id = ?`)
      .get(sessionId);
    return row?.retry_count ?? 0;
  }

  incrementRetryCount(sessionId: string): number {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const cur = this.getRetryCount(sessionId);
      const next = cur + 1;
      this.db
        .query(`INSERT OR REPLACE INTO retry_counters (session_id, retry_count, updated_at) VALUES (?, ?, ?)`)
        .run(sessionId, next, new Date().toISOString());
      this.db.exec("COMMIT");
      return next;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  resetRetryCount(sessionId: string): void {
    this.db.query(`DELETE FROM retry_counters WHERE session_id = ?`).run(sessionId);
  }

  async getOrCreateSigningKeys(): Promise<Ed25519KeyPairPem> {
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    const keyFile = join(this.stateDir, "signing-keys.json");
    if (existsSync(keyFile)) {
      return JSON.parse(readFileSync(keyFile, "utf8")) as Ed25519KeyPairPem;
    }
    const pair = await generateEd25519KeyPair();
    writeFileSync(keyFile, JSON.stringify(pair, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    chmodSync(keyFile, 0o600);
    return pair;
  }

  close(): void {
    this.db.close();
  }
}
