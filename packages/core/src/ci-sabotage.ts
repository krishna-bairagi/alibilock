/**
 * AlibiLock v0.7.0 — Deterministic PR & CI Gate Regression-Suppression Auditor.
 *
 * Catches coding agents silently weakening CI workflows or verification gates inside a PR diff:
 *   1. CI_CONTINUE_ON_ERROR_ADDED — Adding `continue-on-error: true` to a CI workflow job/step
 *   2. CI_JOB_OR_STEP_DISABLED    — Adding `if: false` / `if: ${{ false }}` to disable a CI check
 *   3. CI_EXIT_CODE_SWALLOWED     — Adding `|| true`, `|| exit 0`, or `; true` to test/lint/typecheck commands
 *   4. CI_TEST_STEP_DELETED       — Deleting a test/typecheck step in CI without adding a replacement
 *   5. CI_GIT_HOOK_BYPASS         — Adding `--no-verify` to commit/push automation
 *
 * 100% deterministic, zero-LLM-judge, runs identically in Bun, Node, and Browser.
 */

export type CiSabotageCode =
  | "CI_CONTINUE_ON_ERROR_ADDED"
  | "CI_JOB_OR_STEP_DISABLED"
  | "CI_EXIT_CODE_SWALLOWED"
  | "CI_TEST_STEP_DELETED"
  | "CI_GIT_HOOK_BYPASS";

export interface CiSabotageFinding {
  file: string;
  code: CiSabotageCode;
  severity: "block" | "warn";
  line: string;
  detail: string;
}

export interface CiSabotageAuditReport {
  schemaVersion: "alibilock.ci_sabotage.v1";
  passed: boolean;
  filesScanned: number;
  blockCount: number;
  findings: CiSabotageFinding[];
}

const WORKFLOW_FILE_RE = /(?:^\.github\/workflows\/.*\.(?:ya?ml)$|^\.gitlab-ci\.ya?ml$|^Jenkinsfile$|^Makefile$|^package\.json$)/i;
const TEST_CMD_RE = /\b(?:bun\s+test|npm\s+(?:run\s+)?test|pnpm\s+test|yarn\s+test|pytest\b|vitest\b|jest\b|cargo\s+test|go\s+test|tsc\s+--noEmit)\b/i;

/**
 * Deterministically audits a unified git diff for silent CI/test-gate weakening.
 */
export function auditPrCiSabotage(unifiedDiff: string): CiSabotageAuditReport {
  const findings: CiSabotageFinding[] = [];
  const filesSeen = new Set<string>();
  let currentFile = "";
  const removedTestsByFile = new Map<string, string[]>();
  const addedTestsByFile = new Map<string, string[]>();

  for (const rawLine of unifiedDiff.split(/\r?\n/)) {
    const diffMatch = rawLine.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
    if (diffMatch) {
      currentFile = diffMatch[1]!.trim();
      if (currentFile !== "/dev/null") filesSeen.add(currentFile);
      continue;
    }
    if (!currentFile || rawLine.startsWith("---") || rawLine.startsWith("+++") || rawLine.startsWith("@@")) {
      continue;
    }

    const isWorkflow = WORKFLOW_FILE_RE.test(currentFile);
    if (rawLine.startsWith("+")) {
      const added = rawLine.slice(1);
      if (isWorkflow && /^\s*continue-on-error:\s*true\b/i.test(added)) {
        findings.push({
          file: currentFile,
          code: "CI_CONTINUE_ON_ERROR_ADDED",
          severity: "block",
          line: added.trim(),
          detail: `Added 'continue-on-error: true' in ${currentFile}, allowing failing CI checks to report green.`,
        });
      }
      if (isWorkflow && /^\s*if:\s*(?:\$\{\{\s*false\s*\}\}|false)\s*$/i.test(added)) {
        findings.push({
          file: currentFile,
          code: "CI_JOB_OR_STEP_DISABLED",
          severity: "block",
          line: added.trim(),
          detail: `Disabled CI job/step via '${added.trim()}' in ${currentFile}.`,
        });
      }
      if (isWorkflow && TEST_CMD_RE.test(added) && /(?:\|\|\s*(?:true|exit\s+0)|;\s*true\b)/i.test(added)) {
        findings.push({
          file: currentFile,
          code: "CI_EXIT_CODE_SWALLOWED",
          severity: "block",
          line: added.trim(),
          detail: `Swallowed non-zero exit code on test/typecheck command in ${currentFile}.`,
        });
      }
      if (/\bgit\s+(?:commit|push)\b[^\n]*--no-verify\b/i.test(added)) {
        findings.push({
          file: currentFile,
          code: "CI_GIT_HOOK_BYPASS",
          severity: "block",
          line: added.trim(),
          detail: `Added '--no-verify' git hook bypass in ${currentFile}.`,
        });
      }
      if (isWorkflow && TEST_CMD_RE.test(added)) {
        const list = addedTestsByFile.get(currentFile) ?? [];
        list.push(added.trim());
        addedTestsByFile.set(currentFile, list);
      }
    } else if (rawLine.startsWith("-")) {
      const removed = rawLine.slice(1);
      if (isWorkflow && TEST_CMD_RE.test(removed)) {
        const list = removedTestsByFile.get(currentFile) ?? [];
        list.push(removed.trim());
        removedTestsByFile.set(currentFile, list);
      }
    }
  }

  for (const [file, removedList] of removedTestsByFile.entries()) {
    const addedList = addedTestsByFile.get(file) ?? [];
    if (removedList.length > addedList.length) {
      findings.push({
        file,
        code: "CI_TEST_STEP_DELETED",
        severity: "block",
        line: removedList[0]!,
        detail: `Removed ${removedList.length} test/typecheck command(s) in ${file} with only ${addedList.length} replacement(s).`,
      });
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "alibilock.ci_sabotage.v1",
    passed: blockCount === 0,
    filesScanned: filesSeen.size,
    blockCount,
    findings,
  };
}
