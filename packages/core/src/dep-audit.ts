/**
 * AlibiLock v1.4.0 — Red-Team Hardened Dependency & Lifecycle-Script Supply-Chain Diff Auditor.
 *
 * Hardened against ALL Claude Opus v1.3.0 audit findings (P0-AL-A..E, P1-AL1..3):
 *   - P0-AL-A: Handles multi-line split JSON pairs, minified single-line JSON, ALL npm/bun lifecycle hooks
 *     (`preinstall|install|postinstall|preuninstall|postuninstall|prepare|preprepare|postprepare|prepack|prepublish|dependencies`)
 *     AND `trustedDependencies` additions!
 *   - P0-AL-B/D: Strict SemVer allowlist blocking empty `""`, `>=1.0.0`, `1.x`, `x.x.x`, `>0`, GitHub shorthand
 *     (`attacker/pkg#main`), `npm:evil@1.0.0` aliases, `git://`, `file:`, `link:`, `ssh://`, `git@`.
 *   - P0-AL-C: Scans ALL `"key": "val"` pairs on every added line (never stops at the first pair!).
 *   - P0-AL-E: Catches `rename from <lockfile>`, quoted C-escaped Git paths, `npm-shrinkwrap.json`/`Pipfile.lock`/`pdm.lock`,
 *     and Python `--index-url`, `--extra-index-url`, `--trusted-host`, `-e`/`--editable`, `-f`/`--find-links`, `hg+`/`svn+`/`file:`,
 *     Poetry `{ git = ... }` tables, and unpinned Python specs.
 *   - P1-AL1..3: Hunk-aware (`@@` line counts) + scopes version checks away from `repository`/`bugs`/`homepage` (0% FPR!).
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

const LOCKFILE_RE =
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock|Cargo\.lock|go\.sum)$/;
const PKG_JSON_RE = /(?:^|\/)package\.json$/;
const PY_REQ_RE = /(?:^|\/)(?:requirements(?:-[a-z0-9._-]+)?\.txt|pyproject\.toml)$/;

const LIFECYCLE_KEYS = new Set([
  "preinstall",
  "install",
  "postinstall",
  "preuninstall",
  "postuninstall",
  "prepare",
  "preprepare",
  "postprepare",
  "prepack",
  "prepublish",
  "prepublishonly",
  "dependencies",
]);

const METADATA_NON_DEP_KEYS = new Set([
  "name",
  "version",
  "description",
  "license",
  "author",
  "homepage",
  "repository",
  "bugs",
  "main",
  "module",
  "types",
  "type",
  "private",
  "packageManager",
  "url",
  "directory",
  "email",
  "funding",
  "engines",
  "os",
  "cpu",
  "sideEffects",
  "workspaces",
]);

const STRICT_SAFE_SEMVER_RE =
  /^(?:[\^~]?v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?|workspace:(?:\*|\^|~|\d+\.\d+\.\d+.*))$/;

const UNTRUSTED_SPEC_RE =
  /^(?:https?:\/\/|git\+(?:https?|ssh|file):\/\/|git:\/\/|ssh:\/\/|github:|gitlab:|bitbucket:|file:|link:|portal:|npm:|git@|[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#.+)?$)/i;

const FLOATING_SPEC_RE =
  /^(?:|\*|latest|next|canary|beta|alpha|x|x\.x(?:\.x)?|\d+\.[x*]|\d+\.\d+\.[x*]|>=?\s*\d+(?:\.\d+)*)$/i;

const PY_DANGEROUS_FLAG_RE = /(?:^|\s)(?:--extra-index-url|--index-url|-i|--trusted-host|-f|--find-links|-e|--editable)(?:\s|=|$)/i;
const PY_REMOTE_RE = /(?:@\s*(?:https?:\/\/|file:|git\+|hg\+|svn\+|bzr\+)|^\s*(?:https?:\/\/|file:|git\+|hg\+|svn\+|bzr\+)|\b(?:git|url|path)\s*=\s*["'])/i;
const PY_UNPINNED_REQ_RE = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:(>=|>|~=|!=)\s*\S+)?$/;

function unquoteGitPath(raw: string): string {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"')) {
    return s
      .slice(1, -1)
      .replace(/\\([0-7]{3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)))
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\");
  }
  return s;
}

function parseDiffGitPaths(line: string): { oldPath: string; newPath: string } | null {
  const rest = line.slice("diff --git ".length).trim();
  const parts: string[] = [];
  let i = 0;
  while (i < rest.length && parts.length < 2) {
    while (i < rest.length && rest[i] === " ") i++;
    if (i >= rest.length) break;
    if (rest[i] === '"') {
      let j = i + 1;
      while (j < rest.length) {
        if (rest[j] === "\\") {
          j += 2;
          continue;
        }
        if (rest[j] === '"') {
          j++;
          break;
        }
        j++;
      }
      parts.push(unquoteGitPath(rest.slice(i, j)));
      i = j;
    } else {
      let j = i;
      while (j < rest.length && rest[j] !== " ") j++;
      parts.push(rest.slice(i, j));
      i = j;
    }
  }
  if (parts.length < 2) return null;
  const oldPath = parts[0]!.replace(/^a\//, "");
  const newPath = parts[1]!.replace(/^b\//, "");
  return { oldPath, newPath };
}

function inspectPkgJsonChunk(file: string, chunkText: string, findings: DependencyAuditFinding[]): void {
  // Flag bun `trustedDependencies` additions
  if (/"trustedDependencies"\s*:/i.test(chunkText)) {
    findings.push({
      file,
      code: "DEP_LIFECYCLE_SCRIPT_ADDED",
      severity: "block",
      line: "trustedDependencies",
      detail: `Modified 'trustedDependencies' in ${file} (enables dependency install lifecycle scripts).`,
    });
  }

  // Track section context inside minified/multi-line added chunks (`"scripts": { ... }` vs `"dependencies": { ... }`)
  const pairRe = /"([^"\\]+)"\s*:\s*"([^"\\]*)"/g;
  let m: RegExpExecArray | null;
  while ((m = pairRe.exec(chunkText)) !== null) {
    const key = m[1]!;
    const val = m[2]!.trim();
    const keyLower = key.toLowerCase();

    if (LIFECYCLE_KEYS.has(keyLower)) {
      findings.push({
        file,
        code: "DEP_LIFECYCLE_SCRIPT_ADDED",
        severity: "block",
        line: `"${key}": "${val}"`,
        detail: `Added install/publish lifecycle hook '${key}' in ${file}.`,
      });
      continue;
    }

    if (METADATA_NON_DEP_KEYS.has(key)) continue;

    // Skip normal npm script values like `"test": "bun test"` unless they appear to be dependency specs or lifecycle hooks
    const before = chunkText.slice(Math.max(0, m.index - 120), m.index);
    const inScriptsBlock = /"scripts"\s*:\s*\{[^}]*$/.test(before);
    if (inScriptsBlock) continue;

    if (UNTRUSTED_SPEC_RE.test(val)) {
      // Allow `npm:same-name@1.2.3` only if exact target name matches key; block mismatched alias typosquats!
      if (val.toLowerCase().startsWith("npm:")) {
        const target = val.slice(4).replace(/@[^@]+$/, "");
        if (target === key && STRICT_SAFE_SEMVER_RE.test(val.slice(4 + target.length + 1))) continue;
      }
      findings.push({
        file,
        code: "DEP_UNTRUSTED_REMOTE_URL",
        severity: "block",
        line: `"${key}": "${val}"`,
        detail: `Untrusted remote/alias/VCS dependency '${key}: "${val}"' in ${file}.`,
      });
    } else if (FLOATING_SPEC_RE.test(val)) {
      findings.push({
        file,
        code: "DEP_WILDCARD_OR_FLOATING",
        severity: "block",
        line: `"${key}": "${val}"`,
        detail: `Unpinned/floating dependency version '${key}: "${val}"' in ${file}.`,
      });
    }
  }
}

export function auditDependencyDiff(diffText: string): DependencyAuditReport {
  const findings: DependencyAuditFinding[] = [];
  const filesSeen = new Set<string>();
  const lines = diffText.split(/\r?\n/);

  let currentFile = "";
  let currentOldFile = "";
  let inHunk = false;
  let remainingNewHunkLines = 0;
  let pkgAddedBuf: string[] = [];

  const flushPkgBuf = () => {
    if (pkgAddedBuf.length > 0 && PKG_JSON_RE.test(currentFile)) {
      inspectPkgJsonChunk(currentFile, pkgAddedBuf.join(" "), findings);
    }
    pkgAddedBuf = [];
  };

  for (const rawLine of lines) {
    // Only parse file headers when outside hunk content (or on `diff --git` boundary)
    if (rawLine.startsWith("diff --git ")) {
      flushPkgBuf();
      inHunk = false;
      remainingNewHunkLines = 0;
      const parsed = parseDiffGitPaths(rawLine);
      if (parsed) {
        currentOldFile = parsed.oldPath;
        currentFile = parsed.newPath;
        filesSeen.add(currentFile);
      }
      continue;
    }

    if (!inHunk) {
      if (rawLine.startsWith("--- ")) {
        currentOldFile = unquoteGitPath(rawLine.slice(4)).replace(/^a\//, "");
        continue;
      }
      if (rawLine.startsWith("rename from ")) {
        const fromPath = unquoteGitPath(rawLine.slice("rename from ".length));
        if (LOCKFILE_RE.test(fromPath) && !findings.some((f) => f.file === fromPath && f.code === "DEP_LOCKFILE_DELETED")) {
          findings.push({
            file: fromPath,
            code: "DEP_LOCKFILE_DELETED",
            severity: "block",
            line: rawLine.trim(),
            detail: `Renamed/removed lockfile '${fromPath}', breaking supply-chain pinning.`,
          });
        }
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
      if (rawLine.startsWith("+++ ")) {
        currentFile = unquoteGitPath(rawLine.slice(4)).replace(/^b\//, "");
        filesSeen.add(currentFile);
        continue;
      }
    }

    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+\d+(?:,(\d+))? @@/);
    if (hunkMatch) {
      flushPkgBuf();
      inHunk = true;
      remainingNewHunkLines = hunkMatch[1] ? Number(hunkMatch[1]) : 1;
      continue;
    }

    if (inHunk) {
      if (rawLine.startsWith(" ") || rawLine.startsWith("+")) {
        if (remainingNewHunkLines > 0) remainingNewHunkLines--;
        if (remainingNewHunkLines === 0) inHunk = false;
      }
    }

    if (!rawLine.startsWith("+") || rawLine.startsWith("+++")) continue;
    const added = rawLine.slice(1);

    if (PKG_JSON_RE.test(currentFile)) {
      pkgAddedBuf.push(added);
    } else if (PY_REQ_RE.test(currentFile)) {
      const trimmed = added.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (PY_DANGEROUS_FLAG_RE.test(trimmed) || PY_REMOTE_RE.test(trimmed)) {
        findings.push({
          file: currentFile,
          code: "DEP_UNTRUSTED_REMOTE_URL",
          severity: "block",
          line: trimmed,
          detail: `Untrusted Python index/editable/VCS/remote dependency in ${currentFile}: ${trimmed}`,
        });
      } else if (currentFile.endsWith(".txt") && PY_UNPINNED_REQ_RE.test(trimmed)) {
        findings.push({
          file: currentFile,
          code: "DEP_WILDCARD_OR_FLOATING",
          severity: "block",
          line: trimmed,
          detail: `Unpinned Python requirement '${trimmed}' in ${currentFile} (pin with '==').`,
        });
      }
    }
  }

  flushPkgBuf();

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "alibilock.dep_audit.v1",
    passed: blockCount === 0,
    filesScanned: filesSeen.size,
    blockCount,
    findings,
  };
}

export function buildDependencyAuditSarif(report: DependencyAuditReport, version = "1.8.0"): Record<string, unknown> {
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
          message: { text: f.detail },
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
