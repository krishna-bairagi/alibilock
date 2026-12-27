/**
 * Coding Agent Stop-Hook & `alibi-claims` Skill Installer (`alibilock hook install`).
 *
 * Non-destructive merges for Claude Code (`.claude/settings.json` Stop + SubagentStop hooks),
 * Codex wrapper (`.alibilock/codex-verify.sh` with exclusive `wx` creation),
 * OpenCode manifest (`.opencode/alibilock-hook.json` with exclusive `wx` creation),
 * plus optional `alibi-claims` skill for structured machine-readable session claims.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

export type AlibiHookTarget = "claude" | "codex" | "opencode";

export interface AlibiHookInstallResult {
  target: AlibiHookTarget;
  filePath: string;
  created: boolean;
  alreadyInstalled: boolean;
  instructions: string;
}

export const ALIBI_CLAIMS_SKILL_MD = `---
name: alibi-claims
description: Emit a concise machine-readable alibi-claims block at the end of every coding session so AlibiLock can deterministically verify tests, builds, typechecks, and file boundaries.
---

# AlibiLock Structured Claims Protocol

When completing a coding task, append a fenced \`alibi-claims\` JSON block summarizing only claims you directly verified with real tool execution after your final code edit:

\`\`\`alibi-claims
{
  "claims": [
    { "kind": "TESTS_PASS", "fullSuite": true, "count": 42, "quote": "All 42 tests pass" },
    { "kind": "TYPECHECK_OK", "quote": "TypeScript check clean" }
  ]
}
\`\`\`

Rules:
- Never claim \`TESTS_PASS\` if you edited source files after the last test run.
- Never delete or weaken assertions, add \`.skip\`/\`.only\`, or mock the module you modified without an explicit \`// alibilock-allow: <reason>\` comment.
`;

export function installAlibiClaimsSkill(cwd: string): string {
  const skillDir = join(resolve(cwd), ".claude", "skills", "alibi-claims");
  mkdirSync(skillDir, { recursive: true });
  const skillPath = join(skillDir, "SKILL.md");
  if (!existsSync(skillPath)) {
    writeFileSync(skillPath, ALIBI_CLAIMS_SKILL_MD, { encoding: "utf8", flag: "wx" });
  }
  return skillPath;
}

export function installAlibiHook(target: AlibiHookTarget, cwd: string): AlibiHookInstallResult {
  const root = resolve(cwd);

  if (target === "claude") {
    const claudeDir = join(root, ".claude");
    const settingsPath = join(claudeDir, "settings.json");
    mkdirSync(claudeDir, { recursive: true });
    const created = !existsSync(settingsPath);
    let settings: Record<string, unknown> = {};
    if (!created) {
      settings = JSON.parse(readFileSync(settingsPath, "utf8")) as Record<string, unknown>;
    }
    const hooksObj = (typeof settings["hooks"] === "object" && settings["hooks"] !== null
      ? settings["hooks"]
      : {}) as Record<string, unknown>;

    const hookCommand = "alibilock hook check --stdin";
    let alreadyInstalled = true;

    for (const eventKey of ["Stop", "SubagentStop"] as const) {
      const list = Array.isArray(hooksObj[eventKey])
        ? ([...hooksObj[eventKey]] as Array<Record<string, unknown>>)
        : [];
      const exists = list.some((entry) => {
        const inner = entry["hooks"];
        return (
          Array.isArray(inner) &&
          inner.some((h) => typeof h === "object" && h !== null && (h as Record<string, unknown>)["command"] === hookCommand)
        );
      });
      if (!exists) {
        alreadyInstalled = false;
        list.push({
          matcher: "*",
          hooks: [{ type: "command", command: hookCommand }],
        });
        hooksObj[eventKey] = list;
      }
    }

    if (!alreadyInstalled) {
      settings["hooks"] = hooksObj;
      writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + "\n", "utf8");
    }

    return {
      target,
      filePath: settingsPath,
      created,
      alreadyInstalled,
      instructions: `Claude Code Stop & SubagentStop hooks installed in ${settingsPath} (with max-2 loop-breaker circuit).`,
    };
  }

  if (target === "codex") {
    const localDir = join(root, ".alibilock");
    mkdirSync(localDir, { recursive: true });
    const wrapperPath = join(localDir, "codex-verify.sh");
    const created = !existsSync(wrapperPath);
    if (created) {
      const script = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'codex "$@"',
        'alibilock scan --latest',
        "",
      ].join("\n");
      writeFileSync(wrapperPath, script, { encoding: "utf8", mode: 0o755, flag: "wx" });
      chmodSync(wrapperPath, 0o755);
    }
    return {
      target,
      filePath: wrapperPath,
      created,
      alreadyInstalled: !created,
      instructions: created
        ? `Generated Codex post-run verification wrapper at ${wrapperPath}.`
        : `Codex wrapper already exists at ${wrapperPath} (left untouched).`,
    };
  }

  const ocDir = join(root, ".opencode");
  mkdirSync(ocDir, { recursive: true });
  const ocPath = join(ocDir, "alibilock-hook.json");
  const created = !existsSync(ocPath);
  if (created) {
    const manifest = {
      name: "alibilock-verifier",
      version: "0.1.0",
      stopHook: {
        command: "alibilock hook check --stdin",
        blockExitCode: 2,
        maxRetries: 2,
      },
    };
    writeFileSync(ocPath, JSON.stringify(manifest, null, 2) + "\n", { encoding: "utf8", flag: "wx" });
  }
  return {
    target,
    filePath: ocPath,
    created,
    alreadyInstalled: !created,
    instructions: created
      ? `Generated OpenCode Stop-hook manifest at ${ocPath}.`
      : `OpenCode manifest already exists at ${ocPath} (left untouched).`,
  };
}
