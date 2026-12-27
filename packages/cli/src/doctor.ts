/**
 * `alibilock doctor` — 7-Point Host, Hook, Key, Transcript & ShroudKey Integration Diagnostics.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join, resolve } from "node:path";
import { discoverLocalTranscripts, resolveAlibiStateDir } from "@alibilock/daemon";

export type DoctorStatus = "pass" | "warn" | "fail";

export interface DoctorCheck {
  id: string;
  label: string;
  status: DoctorStatus;
  detail: string;
}

export interface AlibiDoctorReport {
  ok: boolean;
  platform: string;
  cwd: string;
  stateDir: string;
  checks: DoctorCheck[];
}

function hasBinary(name: string): boolean {
  try {
    execFileSync("which", [name], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

export function runAlibiDoctor(cwd: string): AlibiDoctorReport {
  const absCwd = resolve(cwd);
  const stateDir = resolveAlibiStateDir(absCwd);
  const checks: DoctorCheck[] = [];

  // 1. External Evidence Store & Signing Keys
  const keyFile = join(stateDir, "signing-keys.json");
  if (!existsSync(stateDir)) {
    checks.push({
      id: "evidence_store",
      label: "External Evidence Store",
      status: "warn",
      detail: `Not initialized yet (${stateDir}) — run \`alibilock init\``,
    });
  } else {
    let keyPermOk = true;
    if (existsSync(keyFile)) {
      keyPermOk = ((statSync(keyFile).mode & 0o777) & 0o077) === 0;
    }
    checks.push({
      id: "evidence_store",
      label: "External Evidence Store",
      status: keyPermOk ? "pass" : "fail",
      detail: keyPermOk
        ? `Isolated outside workspace (${stateDir})`
        : `Signing key file ${keyFile} has overly permissive permissions (expected 0600)`,
    });
  }

  // 2. Stop / SubagentStop Hooks
  const installed: string[] = [];
  const claudeSettings = join(absCwd, ".claude", "settings.json");
  if (existsSync(claudeSettings) && readFileSync(claudeSettings, "utf8").includes("alibilock hook check")) {
    installed.push("claude");
  }
  if (existsSync(join(absCwd, ".alibilock", "codex-verify.sh"))) installed.push("codex");
  if (existsSync(join(absCwd, ".opencode", "alibilock-hook.json"))) installed.push("opencode");
  checks.push({
    id: "stop_hooks",
    label: "Coding Agent Stop Hooks",
    status: installed.length > 0 ? "pass" : "warn",
    detail:
      installed.length > 0
        ? `Installed: ${installed.join(", ")} (loop-breaker active)`
        : "No Stop hooks installed — run `alibilock hook install claude|codex|opencode`",
  });

  // 3. alibi-claims Skill
  const skillPath = join(absCwd, ".claude", "skills", "alibi-claims", "SKILL.md");
  checks.push({
    id: "alibi_claims_skill",
    label: "Structured Claims Skill",
    status: existsSync(skillPath) ? "pass" : "warn",
    detail: existsSync(skillPath)
      ? `Installed at ${skillPath}`
      : "Not installed — run `alibilock init --skill` for machine-readable claim blocks",
  });

  // 4. Local Transcript Directories
  const claudeDir = join(homedir(), ".claude", "projects");
  const codexDir = join(homedir(), ".codex", "sessions");
  const transcripts = discoverLocalTranscripts({ maxFiles: 10 });
  checks.push({
    id: "transcript_sources",
    label: "Local Transcript Discovery",
    status: transcripts.length > 0 || existsSync(claudeDir) || existsSync(codexDir) ? "pass" : "warn",
    detail: `Found ${transcripts.length} recent JSONL transcript(s) across Claude Code & Codex`,
  });

  // 5. Git Workspace Readiness (for diff capture & isolated worktree recheck)
  const hasGit = hasBinary("git");
  const isRepo = existsSync(join(absCwd, ".git"));
  checks.push({
    id: "git_workspace",
    label: "Git Diff & Worktree Recheck",
    status: hasGit && isRepo ? "pass" : hasGit ? "warn" : "fail",
    detail: !hasGit
      ? "git binary not found in PATH"
      : isRepo
        ? "Git repository ready for diff tamper analysis & isolated worktree recheck"
        : "Current directory is not a git repository (diff capture disabled)",
  });

  // 6. ShroudKey Zero-Trust Bridge Compatibility
  const hasShroudToml = existsSync(join(absCwd, "shroudkey.toml"));
  checks.push({
    id: "shroudkey_bridge",
    label: "ShroudKey Receipt Bridge",
    status: "pass",
    detail: hasShroudToml
      ? "shroudkey.toml detected — pass `--shroudkey-receipt <file.json>` to combine runtime + claim proofs"
      : "Ready (optional: pass `--shroudkey-receipt <file.json>` to cryptographically link ShroudKey receipts)",
  });

  // 7. Detected Coding Agent Harnesses
  const harnesses = ["claude", "codex", "opencode", "agy"].filter(hasBinary);
  checks.push({
    id: "harnesses",
    label: "Detected Coding Harnesses",
    status: "pass",
    detail: harnesses.length > 0 ? harnesses.join(", ") : "none detected on PATH",
  });

  return {
    ok: checks.every((c) => c.status !== "fail"),
    platform: platform(),
    cwd: absCwd,
    stateDir,
    checks,
  };
}
