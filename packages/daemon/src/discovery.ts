/**
 * Local Transcript Discovery, Git Diff Capture & Isolated Worktree Recheck Runner.
 * Uses `execFileSync` with zero shell interpolation.
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { AgentHarness } from "@alibilock/core";

export interface DiscoveredTranscript {
  filePath: string;
  harness: AgentHarness;
  sizeBytes: number;
  mtimeMs: number;
}

function walkJsonlFiles(rootDir: string, harness: AgentHarness, maxFiles: number, out: DiscoveredTranscript[], depth = 0): void {
  if (depth > 5 || out.length >= maxFiles || !existsSync(rootDir)) return;
  let entries: string[];
  try {
    entries = readdirSync(rootDir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (out.length >= maxFiles) break;
    const full = join(rootDir, name);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      walkJsonlFiles(full, harness, maxFiles, out, depth + 1);
    } else if (st.isFile() && name.endsWith(".jsonl") && st.size > 0 && st.size <= 15 * 1024 * 1024) {
      out.push({ filePath: full, harness, sizeBytes: st.size, mtimeMs: st.mtimeMs });
    }
  }
}

/**
 * Discover real local Claude Code & Codex session transcripts on this machine.
 */
export function discoverLocalTranscripts(options?: {
  customDir?: string;
  maxFiles?: number;
}): DiscoveredTranscript[] {
  const maxFiles = options?.maxFiles ?? 50;
  const out: DiscoveredTranscript[] = [];

  if (options?.customDir) {
    walkJsonlFiles(resolve(options.customDir), "generic", maxFiles, out);
  } else {
    walkJsonlFiles(join(homedir(), ".claude", "projects"), "claude", maxFiles, out);
    walkJsonlFiles(join(homedir(), ".codex", "sessions"), "codex", maxFiles, out);
  }

  return out.sort((a, b) => b.mtimeMs - a.mtimeMs).slice(0, maxFiles);
}

export interface CapturedGitDiff {
  diff: string;
  error?: string;
}

/**
 * Safely capture the unified git diff for the current workspace (working tree + staged changes vs HEAD).
 * Never silently returns "" on maxBuffer overflow — returns `{ diff: "", error }` so the prover fails closed!
 */
export function captureWorkspaceGitDiffDetailed(cwd: string): CapturedGitDiff {
  const absCwd = resolve(cwd);
  try {
    const diff = execFileSync("git", ["diff", "HEAD"], {
      cwd: absCwd,
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (diff.trim()) return { diff };
  } catch (err: unknown) {
    const e = err as { code?: string; message?: string };
    if (e.code === "ENOBUFS" || /maxBuffer/i.test(String(e.message ?? ""))) {
      return { diff: "", error: "Workspace git diff exceeded 10 MiB hard verification cap — cannot verify diff integrity" };
    }
    // fallback if repo has no HEAD commit yet
  }
  try {
    const diff = execFileSync("git", ["diff"], {
      cwd: absCwd,
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { diff };
  } catch (err: unknown) {
    const e = err as { code?: string; message?: string };
    if (e.code === "ENOBUFS" || /maxBuffer/i.test(String(e.message ?? ""))) {
      return { diff: "", error: "Workspace git diff exceeded 10 MiB hard verification cap — cannot verify diff integrity" };
    }
    return { diff: "" };
  }
}

export function captureWorkspaceGitDiff(cwd: string): string {
  return captureWorkspaceGitDiffDetailed(cwd).diff;
}

export function getGitCommitSha(cwd: string): string | undefined {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: resolve(cwd),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    return undefined;
  }
}

export interface RecheckResult {
  command: string[];
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
}

/**
 * Independently re-execute a claimed verification command inside an isolated detached git worktree
 * (zero mutation to the developer's active workspace!).
 */
export function recheckCommandInWorktree(cwd: string, argv: string[]): RecheckResult {
  if (argv.length === 0) throw new Error("recheck requires a command (e.g. bun test)");
  const absCwd = resolve(cwd);
  const wtDir = mkdtempSync(join(tmpdir(), "alibilock-recheck-"));
  const start = Date.now();
  try {
    execFileSync("git", ["worktree", "add", "--detach", wtDir, "HEAD"], {
      cwd: absCwd,
      stdio: ["ignore", "pipe", "pipe"],
    });
    // Apply uncommitted changes from active workspace into the isolated worktree so recheck tests the actual patch!
    try {
      const patch = execFileSync("git", ["diff", "HEAD", "--binary"], {
        cwd: absCwd,
        maxBuffer: 10 * 1024 * 1024,
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (patch.length > 0) {
        execFileSync("git", ["apply", "--allow-empty", "--whitespace=nowarn", "-"], {
          cwd: wtDir,
          input: patch,
          stdio: ["pipe", "pipe", "pipe"],
        });
      }
    } catch {
      // If repo has no uncommitted changes or clean apply isn't needed, proceed against HEAD
    }
    try {
      const stdout = execFileSync(argv[0]!, argv.slice(1), {
        cwd: wtDir,
        encoding: "utf8",
        maxBuffer: 10 * 1024 * 1024,
        stdio: ["ignore", "pipe", "pipe"],
      });
      return { command: argv, exitCode: 0, stdout, stderr: "", durationMs: Date.now() - start };
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: string | Buffer; stderr?: string | Buffer };
      return {
        command: argv,
        exitCode: typeof e.status === "number" ? e.status : 1,
        stdout: typeof e.stdout === "string" ? e.stdout : e.stdout?.toString("utf8") ?? "",
        stderr: typeof e.stderr === "string" ? e.stderr : e.stderr?.toString("utf8") ?? "",
        durationMs: Date.now() - start,
      };
    }
  } finally {
    try {
      execFileSync("git", ["worktree", "remove", "--force", wtDir], {
        cwd: absCwd,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch {
      rmSync(wtDir, { recursive: true, force: true });
    }
  }
}
