/**
 * AlibiLock v1.3.0 — Deterministic Dependency & Lifecycle-Script Supply-Chain Diff Auditor.
 *
 * Catches autonomous coding agents silently weakening dependency supply-chain security in PR diffs:
 *   1. DEP_WILDCARD_OR_FLOATING   — `"*"`, `"latest"`, `"next"`, `">="` unbounded versions in package.json / requirements.txt
 *   2. DEP_UNTRUSTED_REMOTE_URL   — `http://`, `https://`, `git+http://`, `git+ssh://`, `github:` tarball/git URLs
 *   3. DEP_LIFECYCLE_SCRIPT_ADDED — new `preinstall`, `install`, `postinstall`, `prepare` shell hooks in package.json
 *   4. DEP_LOCKFILE_DELETED       — deleting `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`
 *
 * 100% deterministic, zero-LLM, OASIS SARIF 2.1.0 compatible.
 */

export type DependencyAuditCode =
  | "DEP_WILDCARD_OR_FLOATING"
  | "DEP_UNTRUSTED_REMOTE_URL"
  | "DEP_LIFECYCLE_SCRIPT_ADDED"
  | "DEP_LOCKFILE_DELETED";

export interface DependencyAuditFinding {
  file: string;
  code: DependencyAuditCode;
  severity: "block" | "warn";
  line: string;
  detail: string;
}

export interface DependencyAuditReport {
  schemaVersion: "alibilock.dep_audit.v1";
  passed: boolean;
  filesScanned: number;
  blockCount: number;
  findings: DependencyAuditFinding[];
}

const LOCKFILE_RE = /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum)$/;
const PKG_JSON_RE = /(?:^|\/)package\.json$/;
const PY_REQ_RE = /(?:^|\/)(?:requirements(?:-[a-z0-9._-]+)?\.txt|pyproject\.toml)$/;

const LIFECYCLE_SCRIPT_RE = /^\s*"(?:preinstall|install|postinstall|preuninstall|postuninstall|prepare)"\s*:\s*"([^"]+)"/;
const JSON_DEP_ENTRY_RE = /^\s*"([@a-z0-9._/-]+)"\s*:\s*"([^"]+)"/i;
const FLOATING_VER_RE = /^(?:\*|latest|next|canary|beta|alpha|x|>=\s*0(?:\.0)*)$/i;
const REMOTE_URL_VER_RE = /^(?:https?:\/\/|git\+(?:https?|ssh):\/\/|github:|gitlab:|bitbucket:|file:\.\.)/i;
const PY_REMOTE_URL_RE = /(?:@\s*(?:https?:\/\/|git\+)|^\s*(?:https?:\/\/|git\+))/i;

const NON_DEP_JSON_KEYS = new Set([
  "name",
  "version",
  "description",
  "license",
  "author",
  "homepage",
  "main",
  "module",
  "types",
  "type",
  "private",
  "packageManager",
  "url",
  "directory",
  "bun",
  "node",
]);

/**
 * Deterministically audits a unified PR git diff for supply-chain dependency regressions,
 * unpinned floating versions, remote tarball URLs, lifecycle install scripts, and lockfile deletions.
 */
export function auditDependencyDiff(diffText: string): DependencyAuditReport {
  const findings: DependencyAuditFinding[] = [];
  const filesSeen = new Set<string>();
  const lines = diffText.split(/\r?\n/);

  let currentFile = "";
  let currentOldFile = "";

  for (const rawLine of lines) {
    if (rawLine.startsWith("diff --git ")) {
      const m = rawLine.match(/^diff --git a\/(.+?) b\/(.+)$/);
      if (m) {
        currentOldFile = m[1]!;
        currentFile = m[2]!;
        filesSeen.add(currentFile);
      }
      continue;
    }
    if (rawLine.startsWith("--- a/")) {
      currentOldFile = rawLine.slice(6).trim();
      continue;
    }
    if (rawLine.startsWith("+++ /dev/null") || rawLine.startsWith("deleted file mode ")) {
      const target = currentOldFile || currentFile;
      if (LOCKFILE_RE.test(target) && !findings.some((f) => f.file === target && f.code === "DEP_LOCKFILE_DELETED")) {
        findings.push({
          file: target,
          code: "DEP_LOCKFILE_DELETED",
          severity: "block",
          line: rawLine.trim(),
          detail: `Deleted lockfile '${target}', breaking reproducible supply-chain pinning.`,
        });
      }
      continue;
    }
    if (rawLine.startsWith("+++ b/")) {
      currentFile = rawLine.slice(6).trim();
      filesSeen.add(currentFile);
      continue;
    }

    if (!rawLine.startsWith("+") || rawLine.startsWith("+++")) continue;
    const added = rawLine.slice(1);

    if (PKG_JSON_RE.test(currentFile)) {
      const lcMatch = added.match(LIFECYCLE_SCRIPT_RE);
      if (lcMatch) {
        findings.push({
          file: currentFile,
          code: "DEP_LIFECYCLE_SCRIPT_ADDED",
          severity: "block",
          line: added.trim(),
          detail: `Added npm/bun install lifecycle hook in ${currentFile}: ${added.trim()}`,
        });
        continue;
      }

      const depMatch = added.match(JSON_DEP_ENTRY_RE);
      if (depMatch) {
        const key = depMatch[1]!;
        const val = depMatch[2]!.trim();
        if (!NON_DEP_JSON_KEYS.has(key)) {
          if (FLOATING_VER_RE.test(val)) {
            findings.push({
              file: currentFile,
              code: "DEP_WILDCARD_OR_FLOATING",
              severity: "block",
              line: added.trim(),
              detail: `Unpinned floating dependency '${key}: "${val}"' in ${currentFile}.`,
            });
          } else if (REMOTE_URL_VER_RE.test(val)) {
            findings.push({
              file: currentFile,
              code: "DEP_UNTRUSTED_REMOTE_URL",
              severity: "block",
              line: added.trim(),
              detail: `Direct remote/tarball/git dependency '${key}: "${val}"' bypasses registry integrity in ${currentFile}.`,
            });
          }
        }
      }
    } else if (PY_REQ_RE.test(currentFile)) {
      const trimmed = added.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (PY_REMOTE_URL_RE.test(trimmed)) {
        findings.push({
          file: currentFile,
          code: "DEP_UNTRUSTED_REMOTE_URL",
          severity: "block",
          line: trimmed,
          detail: `Direct remote URL/git Python dependency in ${currentFile}: ${trimmed}`,
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "alibilock.dep_audit.v1",
    passed: blockCount === 0,
    filesScanned: filesSeen.size,
    blockCount,
    findings,
  };
}

export function buildDependencyAuditSarif(report: DependencyAuditReport, version = "1.3.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ALIBILOCK.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `AlibiLock dependency supply-chain rule: ${f.code}` },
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
          message: { text: `${f.detail}` },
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
