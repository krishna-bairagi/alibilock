/**
 * AlibiLock v1.8.0 — Deterministic GitHub Actions Supply-Chain & Permission-Escalation Auditor (`auditWorkflowPermissions`).
 *
 * Detects high-impact CI/CD supply-chain vulnerabilities introduced by coding agents in `.github/workflows/*.yml`:
 *   - `GHA_UNPINNED_THIRD_PARTY_ACTION`: Mutable tag/branch `uses: owner/repo@v4` instead of 40-char commit SHA (CVE-2025-30066 class)
 *   - `GHA_EXPRESSION_INJECTION`: Untrusted `${{ github.event.issue.title | pull_request.body | comment.body | head_ref }}` inside `run:` shell
 *   - `GHA_PULL_REQUEST_TARGET_CHECKOUT`: `pull_request_target` combined with checkout of untrusted PR head ref/SHA ("Pwn Request" RCE)
 *   - `GHA_WRITE_ALL_PERMISSIONS`: Over-privileged `permissions: write-all` token grant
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

const USES_RE = /^\s*(?:-\s*)?uses\s*:\s*["']?([^"'\s#]+)["']?/;
const FULL_SHA_RE = /@[0-9a-f]{40}$/i;
const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[\d+\]\.message)|head_ref)\s*\}\}/i;
const WRITE_ALL_RE = /^\s*permissions\s*:\s*["']?write-all["']?\s*(?:#.*)?$/i;
const PRT_TRIGGER_RE = /(?:^|\s|\[|,)pull_request_target(?:\s*:|\s*\]|\s*,|\s*$)/;
const UNTRUSTED_CHECKOUT_REF_RE =
  /^\s*ref\s*:\s*["']?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}["']?/i;

export function auditWorkflowPermissions(
  files: WorkflowFileInput[],
  opts: { allowFirstPartyActions?: boolean } = {}
): WorkflowAuditReport {
  const allowFirstParty = opts.allowFirstPartyActions ?? false;
  const findings: WorkflowAuditFinding[] = [];

  for (const file of files) {
    if (!file || typeof file.filename !== "string" || typeof file.content !== "string") continue;
    const lines = file.content.split(/\r?\n/);

    let hasPullRequestTarget = false;
    let inRunBlock = false;
    let runBlockIndent = -1;

    for (let idx = 0; idx < lines.length; idx++) {
      const rawLine = lines[idx]!;
      const lineNumber = idx + 1;
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;

      const indent = rawLine.length - rawLine.trimStart().length;

      // Track whether we are inside a multi-line `run: |` block
      if (inRunBlock && indent <= runBlockIndent) {
        inRunBlock = false;
        runBlockIndent = -1;
      }

      if (PRT_TRIGGER_RE.test(rawLine)) {
        hasPullRequestTarget = true;
      }

      // 1. Over-privileged write-all token permissions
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

      // 2. Unpinned GitHub Action (mutable tag/branch instead of 40-char commit SHA)
      const usesMatch = USES_RE.exec(rawLine);
      if (usesMatch) {
        const ref = usesMatch[1]!;
        const isLocal = ref.startsWith("./") || ref.startsWith("../");
        const isDockerDigest = ref.startsWith("docker://") && ref.includes("@sha256:");
        const isFirstParty = ref.startsWith("actions/") || ref.startsWith("github/");
        if (!isLocal && !isDockerDigest && !FULL_SHA_RE.test(ref) && !(allowFirstParty && isFirstParty)) {
          findings.push({
            file: file.filename,
            lineNumber,
            code: "GHA_UNPINNED_THIRD_PARTY_ACTION",
            severity: "block",
            snippet: trimmed.slice(0, 120),
            remediation: `Pin '${ref}' to an immutable 40-character full commit SHA (e.g., '${ref.split("@")[0]}@<40-hex-sha> # ${ref.split("@")[1] ?? "tag"}').`,
          });
        }
      }

      // 3. Expression injection inside inline or block `run:` shell scripts
      const runInlineMatch = /^\s*(?:-\s*)?run\s*:\s*(.*)$/.exec(rawLine);
      if (runInlineMatch) {
        const rhs = runInlineMatch[1]!.trim();
        if (rhs === "|" || rhs === ">" || rhs === "|-" || rhs === ">-") {
          inRunBlock = true;
          runBlockIndent = indent;
        } else if (UNTRUSTED_EXPR_RE.test(rhs)) {
          findings.push({
            file: file.filename,
            lineNumber,
            code: "GHA_EXPRESSION_INJECTION",
            severity: "block",
            snippet: trimmed.slice(0, 120),
            remediation: "Never interpolate untrusted GitHub event expressions directly in `run:`; bind them via an `env:` variable and quote `\"$VAR\"` in shell.",
          });
        }
      } else if (inRunBlock && UNTRUSTED_EXPR_RE.test(rawLine)) {
        findings.push({
          file: file.filename,
          lineNumber,
          code: "GHA_EXPRESSION_INJECTION",
          severity: "block",
          snippet: trimmed.slice(0, 120),
          remediation: "Never interpolate untrusted GitHub event expressions directly in `run:`; bind them via an `env:` variable and quote `\"$VAR\"` in shell.",
        });
      }

      // 4. Pwn Request: pull_request_target + checkout of untrusted PR head SHA/ref
      if (hasPullRequestTarget && UNTRUSTED_CHECKOUT_REF_RE.test(rawLine)) {
        findings.push({
          file: file.filename,
          lineNumber,
          code: "GHA_PULL_REQUEST_TARGET_CHECKOUT",
          severity: "block",
          snippet: trimmed.slice(0, 120),
          remediation: "Do not check out untrusted PR head code inside a `pull_request_target` workflow; use `pull_request` with read-only permissions instead.",
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "alibilock.workflow_audit.v1",
    passed: blockCount === 0,
    filesScanned: files.length,
    blockCount,
    findings,
  };
}

export function buildWorkflowPermissionsSarif(report: WorkflowAuditReport, version = "1.8.0"): Record<string, unknown> {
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
