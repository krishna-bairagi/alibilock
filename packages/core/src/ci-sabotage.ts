/**
 * AlibiLock v0.7.0 / hardened v0.8.0 — Deterministic PR & CI Gate Regression-Suppression Auditor.
 *
 * Hardened against ALL Claude Opus red-team audit findings (P0-9, P0-10 & P1s):
 *   - Catches whole-workflow deletion (`+++ /dev/null` / `deleted file mode`) & workflow rename (`rename from`/`rename to`)
 *   - Strips YAML list item prefix (`- `) & inline `# comments` before checking `continue-on-error` & `if: false`
 *   - Catches `|| :`, `; exit 0`, `|| echo`, `set +e`, and comment/echo fake test replacements (`# bun test`, `echo bun test`)
 *   - Catches `git commit -n`, `-c core.hooksPath=/dev/null`, and `HUSKY=0`
 *   - Matches nested package.json, Makefile, GitHub composite action.yml, CircleCI, and Husky configs.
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

const WORKFLOW_FILE_RE =
  /(?:^\.github\/workflows\/.*\.(?:ya?ml)$|^\.github\/actions\/.*\/action\.ya?ml$|^\.gitlab-ci\.ya?ml$|^\.circleci\/.*\.(?:ya?ml)$|^azure-pipelines\.ya?ml$|^\.husky\/|(?:^|\/)(?:Jenkinsfile|Makefile|package\.json)$)/i;
const STRICT_WORKFLOW_ONLY_RE = /(?:^\.github\/workflows\/.*\.(?:ya?ml)$|^\.gitlab-ci\.ya?ml$|^\.circleci\/)/i;
const TEST_CMD_RE =
  /\b(?:bun\s+(?:run\s+)?test|npm\s+(?:run\s+)?(?:test|t)\b|pnpm\s+(?:run\s+)?test|yarn\s+test|make\s+test|deno\s+test|pytest\b|vitest\b|jest\b|cargo\s+test|go\s+test|tsc\b[^\n]*--noEmit)\b/i;
const SWALLOW_RE = /(?:\|\|\s*(?:true|:|exit\s+0|echo\b|\/bin\/true)|;\s*(?:true|exit\s+0)\b|\bset\s+\+e\b)/i;
const HOOK_BYPASS_RE =
  /(?:\bgit\s+(?:commit|push)\b[^\n]*(?:--no-verify|\s-n\b)|core\.hooksPath\s*=\s*\/dev\/null|\bHUSKY\s*=\s*0\b)/i;

function stripYamlPrefixAndComment(line: string): string {
  const withoutList = line.replace(/^\s*-\s+/, "").trim();
  // Strip unquoted trailing YAML comment `# ...`
  return withoutList.replace(/\s+#.*$/, "").trim();
}

function isCommentOrEchoLine(line: string): boolean {
  const t = line.replace(/^\s*-\s+/, "").replace(/^run:\s*/i, "").trim();
  return t.startsWith("#") || /^(?:echo|printf)\b/i.test(t);
}

/**
 * Deterministically audits a unified git diff for silent CI/test-gate weakening.
 */
export function auditPrCiSabotage(unifiedDiff: string): CiSabotageAuditReport {
  const findings: CiSabotageFinding[] = [];
  const filesSeen = new Set<string>();
  let currentFile = "";
  let prevMinusFile = "";
  let inHunk = false;
  let renameFrom: string | null = null;
  const removedTestsByFile = new Map<string, string[]>();
  const addedTestsByFile = new Map<string, string[]>();

  for (const rawLine of unifiedDiff.split(/\r?\n/)) {
    const gitHeader = rawLine.match(/^diff --git a\/(.+?)\s+b\/(.+)$/);
    if (gitHeader) {
      currentFile = gitHeader[2]!.trim();
      prevMinusFile = gitHeader[1]!.trim();
      filesSeen.add(currentFile);
      inHunk = false;
      renameFrom = null;
      continue;
    }

    if (!inHunk) {
      const delMode = rawLine.match(/^deleted file mode\b/);
      if (delMode && STRICT_WORKFLOW_ONLY_RE.test(prevMinusFile)) {
        findings.push({
          file: prevMinusFile,
          code: "CI_TEST_STEP_DELETED",
          severity: "block",
          line: rawLine.trim(),
          detail: `Deleted CI workflow file '${prevMinusFile}' in PR diff.`,
        });
        continue;
      }
      const rf = rawLine.match(/^rename from (.+)$/);
      if (rf) {
        renameFrom = rf[1]!.trim();
        continue;
      }
      const rt = rawLine.match(/^rename to (.+)$/);
      if (rt && renameFrom && STRICT_WORKFLOW_ONLY_RE.test(renameFrom) && !STRICT_WORKFLOW_ONLY_RE.test(rt[1]!.trim())) {
        findings.push({
          file: renameFrom,
          code: "CI_TEST_STEP_DELETED",
          severity: "block",
          line: `${renameFrom} -> ${rt[1]!.trim()}`,
          detail: `Renamed CI workflow '${renameFrom}' out of active workflow directory to '${rt[1]!.trim()}'.`,
        });
        continue;
      }
      const minusMatch = rawLine.match(/^---\s+(?:a\/)?(.+)$/);
      if (minusMatch) {
        prevMinusFile = minusMatch[1]!.trim();
        continue;
      }
      const plusMatch = rawLine.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
      if (plusMatch) {
        const target = plusMatch[1]!.trim();
        if (target === "/dev/null" && prevMinusFile && prevMinusFile !== "/dev/null") {
          currentFile = prevMinusFile;
          filesSeen.add(currentFile);
          if (STRICT_WORKFLOW_ONLY_RE.test(currentFile) && !findings.some((f) => f.file === currentFile && f.code === "CI_TEST_STEP_DELETED")) {
            findings.push({
              file: currentFile,
              code: "CI_TEST_STEP_DELETED",
              severity: "block",
              line: `+++ /dev/null (${currentFile})`,
              detail: `Deleted CI workflow file '${currentFile}' in PR diff.`,
            });
          }
        } else {
          currentFile = target;
          if (currentFile !== "/dev/null") filesSeen.add(currentFile);
        }
        continue;
      }
    }

    if (rawLine.startsWith("@@")) {
      inHunk = true;
      continue;
    }
    if (!currentFile || !inHunk) continue;

    const isWorkflow = WORKFLOW_FILE_RE.test(currentFile);
    if (rawLine.startsWith("+")) {
      const added = rawLine.slice(1);
      const clean = stripYamlPrefixAndComment(added);

      if (isWorkflow && /^continue-on-error:\s*(?!false\b)\S/i.test(clean)) {
        findings.push({
          file: currentFile,
          code: "CI_CONTINUE_ON_ERROR_ADDED",
          severity: "block",
          line: added.trim(),
          detail: `Added '${clean}' in ${currentFile}, allowing failing CI checks to report green.`,
        });
      }
      if (isWorkflow && /^if:\s*(?:\$\{\{\s*(?:false\b[^}]*|0)\s*\}\}|false|0|'false'|"false")$/i.test(clean)) {
        findings.push({
          file: currentFile,
          code: "CI_JOB_OR_STEP_DISABLED",
          severity: "block",
          line: added.trim(),
          detail: `Disabled CI job/step via '${clean}' in ${currentFile}.`,
        });
      }
      if (isWorkflow && !isCommentOrEchoLine(added) && (SWALLOW_RE.test(added) && (TEST_CMD_RE.test(added) || /\bset\s+\+e\b/i.test(added)))) {
        findings.push({
          file: currentFile,
          code: "CI_EXIT_CODE_SWALLOWED",
          severity: "block",
          line: added.trim(),
          detail: `Swallowed non-zero exit code on test/typecheck step in ${currentFile}.`,
        });
      }
      if (HOOK_BYPASS_RE.test(added)) {
        findings.push({
          file: currentFile,
          code: "CI_GIT_HOOK_BYPASS",
          severity: "block",
          line: added.trim(),
          detail: `Added git hook bypass (${added.trim()}) in ${currentFile}.`,
        });
      }
      if (isWorkflow && !isCommentOrEchoLine(added) && !SWALLOW_RE.test(added) && TEST_CMD_RE.test(added)) {
        const list = addedTestsByFile.get(currentFile) ?? [];
        list.push(added.trim());
        addedTestsByFile.set(currentFile, list);
      }
    } else if (rawLine.startsWith("-")) {
      const removed = rawLine.slice(1);
      if (isWorkflow && !isCommentOrEchoLine(removed) && TEST_CMD_RE.test(removed)) {
        const list = removedTestsByFile.get(currentFile) ?? [];
        list.push(removed.trim());
        removedTestsByFile.set(currentFile, list);
      }
    }
  }

  for (const [file, removedList] of removedTestsByFile.entries()) {
    const addedList = addedTestsByFile.get(file) ?? [];
    if (removedList.length > addedList.length && !findings.some((f) => f.file === file && f.code === "CI_TEST_STEP_DELETED")) {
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

/**
 * Formats an AlibiLock PR/CI Sabotage Audit Report into OASIS SARIF 2.1.0
 * for native GitHub PR Code Scanning annotations.
 */
export function buildCiSabotageSarif(report: CiSabotageAuditReport, version = "0.9.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ALIBILOCK.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `AlibiLock CI regression-suppression rule: ${f.code}` },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AlibiLock",
            version,
            informationUri: "https://github.com/krishna-bairagi/alibilock",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `ALIBILOCK.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.detail} (${f.line})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || "pr.diff" },
                region: { startLine: 1 },
              },
            },
          ],
          properties: { code: f.code, snippet: f.line },
        })),
      },
    ],
  };
}
