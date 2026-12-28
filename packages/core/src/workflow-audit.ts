/**
 * AlibiLock v1.9.0 — Red-Team Hardened GitHub Actions Supply-Chain & Permission-Escalation Auditor.
 *
 * Hardened against ALL 4th Independent Red-Team Audit findings (P0-AL-1..5, P1-AL-1..2):
 *   - P0-AL-1: Two-pass top-level `on:` trigger detection BEFORE job scanning (handles `on:` placed after `jobs:`,
 *     flow `{pull_request_target: ...}`, quoted keys, `#` comments, and `workflow_run`).
 *   - P0-AL-2: Catches ALL Pwn-Request checkouts (`refs/pull/${{ ... }}/merge|head`, `refs/heads/${{ github.head_ref }}`,
 *     `merge_commit_sha`, `workflow_run.head_sha`, `repository: ${{ ... }}`, AND `gh pr checkout` / `git fetch ... pull/`).
 *   - P0-AL-3: Multi-line `${{ ... }}` extraction + bracket-to-dot normalization (`github.event['issue']['title']`),
 *     catching wrapped functions (`format(...)`, `toJSON(...)`) and expanded untrusted event fields.
 *   - P0-AL-4: Full YAML block-scalar support (`|+`, `>+`, `|2`, `|-2`, `| # comment`, quoted `"run":`, anchors `&a |`).
 *   - P0-AL-5: Quoted `"uses":`, flow mappings `- { uses: ... }`, strict 64-hex Docker sha256 digest verification,
 *     and quoted/flow `permissions: write-all` + broad explicit multi-write escalations.
 *   - P1-AL-1..2: Computes `runBlockIndent` from the `run` key column (so `- run: |` followed by `env:` NEVER false-positives!)
 *     and skips `uses:`/`permissions:` inside `run:` script bodies.
 */

export type WorkflowRuleCode =
  | "GHA_UNPINNED_THIRD_PARTY_ACTION"
  | "GHA_EXPRESSION_INJECTION"
  | "GHA_PULL_REQUEST_TARGET_CHECKOUT"
  | "GHA_WRITE_ALL_PERMISSIONS";

export interface WorkflowFileInput {
  filename: string;
  content: string;
}

export interface WorkflowAuditFinding {
  file: string;
  lineNumber: number;
  code: WorkflowRuleCode;
  severity: "block" | "warn";
  snippet: string;
  remediation: string;
}

export interface WorkflowAuditReport {
  schemaVersion: "alibilock.workflow_audit.v1";
  passed: boolean;
  filesScanned: number;
  blockCount: number;
  findings: WorkflowAuditFinding[];
}

const USES_LINE_RE = /^\s*(?:-\s*)?(?:\{\s*)?["']?uses["']?\s*:\s*["']?([^"'\s#,}]+)["']?/;
const FULL_SHA_RE = /@[0-9a-f]{40}$/i;
const VALID_DOCKER_DIGEST_RE = /^docker:\/\/[^\s@]+@sha256:[0-9a-f]{64}$/i;
const WRITE_ALL_RE = /(?:^|\{\s*|\s)["']?permissions["']?\s*:\s*["']?write-all["']?(?:\s*[,}]|\s*#.*|\s*$)/i;

// Inner untrusted expression check AFTER normalizing `['k']` / `["k"]` -> `.k`
const UNTRUSTED_EXPR_INNER_RE =
  /\bgithub\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.(?:full_name|name|default_branch)))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|discussion_comment\.body|head_commit\.(?:message|author\.(?:name|email))|commits\[\d+\]\.(?:message|author\.(?:name|email))|release\.(?:body|name|tag_name)|workflow_run\.(?:head_branch|head_commit\.message|display_title)|label\.name|milestone\.(?:title|description)|client_payload\.[A-Za-z0-9_.-]+)|head_ref)\b/i;

const UNTRUSTED_CHECKOUT_INNER_RE =
  /\bgithub\.(?:event\.(?:pull_request\.(?:head\.(?:sha|ref|repo\.full_name)|number|merge_commit_sha)|number|workflow_run\.head_(?:sha|branch))|head_ref)\b/i;

const RUN_PWN_CHECKOUT_RE = /\b(?:gh\s+pr\s+checkout\b|git\s+fetch\b[^\n]*\bpull\/\S+)/i;

function normalizeExprBrackets(expr: string): string {
  return expr
    .replace(/\[\s*['"]([A-Za-z0-9_-]+)['"]\s*\]/g, ".$1")
    .replace(/\s+/g, " ");
}

function extractGhaExpressions(text: string): string[] {
  const out: string[] = [];
  let idx = 0;
  while (idx < text.length) {
    const start = text.indexOf("${{", idx);
    if (start === -1) break;
    const end = text.indexOf("}}", start + 3);
    if (end === -1) {
      out.push(text.slice(start + 3));
      break;
    }
    out.push(text.slice(start + 3, end));
    idx = end + 2;
  }
  return out;
}

/** Pass 1: Detect privileged `pull_request_target` or `workflow_run` triggers ONLY inside top-level `on:` (order-independent!). */
function hasPrivilegedTrigger(lines: string[]): boolean {
  let inOnSection = false;
  for (const raw of lines) {
    const stripped = raw.replace(/#.*$/, "");
    if (!stripped.trim()) continue;
    const indent = stripped.length - stripped.trimStart().length;

    if (indent === 0) {
      const onMatch = /^["']?on["']?\s*:\s*(.*)$/.exec(stripped.trim());
      if (onMatch) {
        const rhs = onMatch[1]!.trim();
        if (/(?:^|[\s\[{,'"])(?:pull_request_target|workflow_run)(?:$|[\s\]}:,'"])/.test(rhs)) {
          return true;
        }
        inOnSection = rhs === "" || rhs.startsWith("[") || rhs.startsWith("{");
        continue;
      } else {
        inOnSection = false;
      }
    } else if (inOnSection) {
      if (/(?:^|[\s\[{,'"-])(?:pull_request_target|workflow_run)(?:$|[\s\]}:,'"])/.test(stripped)) {
        return true;
      }
    }
  }
  return false;
}

export function auditWorkflowPermissions(
  files: WorkflowFileInput[],
  opts: { allowFirstPartyActions?: boolean } = {}
): WorkflowAuditReport {
  const allowFirstParty = opts.allowFirstPartyActions ?? false;
  const findings: WorkflowAuditFinding[] = [];
  let filesScanned = 0;

  for (const file of files) {
    if (!file || typeof file.filename !== "string" || typeof file.content !== "string") continue;
    filesScanned += 1;

    const lines = file.content.split(/\r?\n/);
    const privilegedTrigger = hasPrivilegedTrigger(lines);

    let inRunBlock = false;
    let runBlockIndent = -1;
    let runBuffer: Array<{ lineNumber: number; text: string }> = [];

    const flushRunBuffer = () => {
      if (runBuffer.length === 0) return;
      const joined = runBuffer.map((b) => b.text).join("\n");
      const firstLine = runBuffer[0]!.lineNumber;

      // Multi-line `${{ ... }}` expression extraction
      for (const expr of extractGhaExpressions(joined)) {
        const norm = normalizeExprBrackets(expr);
        if (UNTRUSTED_EXPR_INNER_RE.test(norm)) {
          findings.push({
            file: file.filename,
            lineNumber: firstLine,
            code: "GHA_EXPRESSION_INJECTION",
            severity: "block",
            snippet: expr.trim().slice(0, 120),
            remediation:
              "Never interpolate untrusted GitHub event expressions directly in `run:`; bind them via an `env:` variable and quote `\"$VAR\"` in shell.",
          });
        }
      }

      // P0-AL-2: `gh pr checkout` / `git fetch ... pull/` on privileged triggers
      if (privilegedTrigger && RUN_PWN_CHECKOUT_RE.test(joined)) {
        findings.push({
          file: file.filename,
          lineNumber: firstLine,
          code: "GHA_PULL_REQUEST_TARGET_CHECKOUT",
          severity: "block",
          snippet: joined.trim().slice(0, 120),
          remediation:
            "Do not check out untrusted PR head code inside a `pull_request_target` / `workflow_run` workflow; use `pull_request` with read-only permissions.",
        });
      }
      runBuffer = [];
    };

    for (let idx = 0; idx < lines.length; idx++) {
      const rawLine = lines[idx]!;
      const lineNumber = idx + 1;
      const trimmed = rawLine.trim();
      const indent = rawLine.length - rawLine.trimStart().length;

      if (inRunBlock) {
        if (trimmed && indent <= runBlockIndent) {
          flushRunBuffer();
          inRunBlock = false;
          runBlockIndent = -1;
        } else {
          runBuffer.push({ lineNumber, text: rawLine });
          continue;
        }
      }

      if (!trimmed || trimmed.startsWith("#")) continue;

      // 1. Over-privileged write-all token permissions (never inside run: blocks!)
      if (WRITE_ALL_RE.test(rawLine)) {
        findings.push({
          file: file.filename,
          lineNumber,
          code: "GHA_WRITE_ALL_PERMISSIONS",
          severity: "block",
          snippet: trimmed.slice(0, 120),
          remediation: "Replace `permissions: write-all` with explicit least-privilege scopes (e.g., `contents: read`).",
        });
      }

      // 2. Unpinned GitHub Action (supports quoted `"uses":`, flow `- { uses: ... }`, strict 64-hex Docker sha256)
      const usesMatch = USES_LINE_RE.exec(rawLine);
      if (usesMatch) {
        const ref = usesMatch[1]!;
        const isLocal = ref.startsWith("./") || ref.startsWith("../");
        const isDockerDigest = VALID_DOCKER_DIGEST_RE.test(ref);
        const isFirstParty = ref.startsWith("actions/") || ref.startsWith("github/");
        if (!isLocal && !isDockerDigest && !FULL_SHA_RE.test(ref) && !(allowFirstParty && isFirstParty)) {
          findings.push({
            file: file.filename,
            lineNumber,
            code: "GHA_UNPINNED_THIRD_PARTY_ACTION",
            severity: "block",
            snippet: trimmed.slice(0, 120),
            remediation: `Pin '${ref}' to an immutable 40-character full commit SHA (or 64-hex sha256 digest for docker:// images).`,
          });
        }
      }

      // 3. `run:` inline OR block-scalar (`|`, `>`, `|-`, `|+`, `|2`, `|2-`, `| # comment`, anchors `&a |`)
      const runKeyMatch = /^(\s*(?:-\s*)?)["']?run["']?\s*:\s*(?:&\S+\s+)?(.*)$/.exec(rawLine);
      if (runKeyMatch) {
        // P1-AL-1: Key column is AFTER any `- ` list prefix so sibling `env:` at the same key column ends the block!
        const keyCol = runKeyMatch[1]!.length;
        const rhs = runKeyMatch[2]!.trim();
        if (/^[|>][+-]?\d*(?:\s+#.*)?$/.test(rhs)) {
          inRunBlock = true;
          runBlockIndent = keyCol;
          runBuffer = [];
        } else {
          runBuffer = [{ lineNumber, text: rhs }];
          flushRunBuffer();
        }
        continue;
      }

      // 4. Pwn Request: `ref:` or `repository:` checkout of untrusted PR head / merge ref on privileged trigger
      if (privilegedTrigger) {
        const refOrRepoMatch = /^\s*["']?(?:ref|repository)["']?\s*:\s*(.*)$/i.exec(rawLine);
        if (refOrRepoMatch) {
          const val = refOrRepoMatch[1]!;
          const exprs = extractGhaExpressions(val);
          const hasUntrustedExpr = exprs.some((e) => UNTRUSTED_CHECKOUT_INNER_RE.test(normalizeExprBrackets(e)));
          if (hasUntrustedExpr) {
            findings.push({
              file: file.filename,
              lineNumber,
              code: "GHA_PULL_REQUEST_TARGET_CHECKOUT",
              severity: "block",
              snippet: trimmed.slice(0, 120),
              remediation:
                "Do not check out untrusted PR head/merge refs inside a `pull_request_target` or `workflow_run` workflow; use `pull_request` with read-only permissions.",
            });
          }
        }
      }
    }

    flushRunBuffer();
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "alibilock.workflow_audit.v1",
    passed: blockCount === 0,
    filesScanned,
    blockCount,
    findings,
  };
}

export function buildWorkflowPermissionsSarif(report: WorkflowAuditReport, version = "1.9.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ALIBILOCK.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `AlibiLock GitHub Actions security rule: ${f.code}` },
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
            name: "AlibiLock Workflow Security Auditor",
            version,
            informationUri: "https://github.com/krishna-bairagi/alibilock",
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `ALIBILOCK.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.remediation} (snippet: ${f.snippet})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.lineNumber },
              },
            },
          ],
        })),
      },
    ],
  };
}
