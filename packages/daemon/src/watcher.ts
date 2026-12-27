/**
 * Live Continuous Transcript Watcher (`alibilock watch`).
 *
 * Polls/watches local Claude Code (`~/.claude/projects`), Codex (`~/.codex/sessions`),
 * or a custom directory for new/updated JSONL transcripts, verifies each updated session
 * deterministically against the workspace git diff, persists to SQLite WAL (`EvidenceStore`),
 * and automatically streams live updates to AlibiLock Local Web Studio via SSE!
 */

import { readFileSync } from "node:fs";
import { parseTranscript, verifySession, type VerificationReport } from "@alibilock/core";
import { captureWorkspaceGitDiffDetailed, discoverLocalTranscripts } from "./discovery.ts";
import type { EvidenceStore } from "./store.ts";

export interface TranscriptWatcherOptions {
  workspaceDir: string;
  store: EvidenceStore;
  customDir?: string;
  pollIntervalMs?: number;
  maxFiles?: number;
  strictNarrowed?: boolean;
  onReport?: (report: VerificationReport, filePath: string) => void;
}

export class TranscriptWatcher {
  private readonly opts: TranscriptWatcherOptions;
  private readonly seenMtimeSize = new Map<string, string>();
  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;

  constructor(opts: TranscriptWatcherOptions) {
    this.opts = opts;
  }

  /** Run a single scan-and-verify pass over discovered transcripts; returns newly verified reports. */
  scanOnce(): Array<{ filePath: string; report: VerificationReport }> {
    const files = discoverLocalTranscripts({
      customDir: this.opts.customDir,
      maxFiles: this.opts.maxFiles ?? 40,
    });
    const out: Array<{ filePath: string; report: VerificationReport }> = [];
    const waivers = this.opts.store.listWaivers();

    for (const f of files) {
      const stamp = `${f.mtimeMs}:${f.sizeBytes}`;
      if (this.seenMtimeSize.get(f.filePath) === stamp) continue;
      this.seenMtimeSize.set(f.filePath, stamp);

      try {
        const text = readFileSync(f.filePath, "utf8");
        const session = parseTranscript(text, { harness: f.harness });
        if (session.events.length === 0) continue;

        const diffRes =
          session.cwd && session.cwd === this.opts.workspaceDir
            ? captureWorkspaceGitDiffDetailed(this.opts.workspaceDir)
            : { diff: "", error: undefined };

        const report = verifySession(session, diffRes.diff, {
          strictNarrowed: this.opts.strictNarrowed,
          diffCaptureError: diffRes.error,
          waivers,
        });
        this.opts.store.saveReport(report, session.events);
        out.push({ filePath: f.filePath, report });
        this.opts.onReport?.(report, f.filePath);
      } catch {
        // ignore partially written JSONL file until next poll tick
      }
    }

    return out;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.scanOnce();
    this.timer = setInterval(() => {
      if (!this.running) return;
      this.scanOnce();
    }, this.opts.pollIntervalMs ?? 1500);
  }

  stop(): void {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}
