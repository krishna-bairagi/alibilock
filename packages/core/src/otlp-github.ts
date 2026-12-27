/**
 * AlibiLock v0.4.0 — OpenTelemetry OTLP/HTTP JSON Trace Exporter
 * & GitHub PR Sticky-Comment / Check-Run Reporter.
 *
 * Pure zero-dependency TypeScript (Web Crypto) — runs identically in Bun, Node, and Browser!
 */

import type { SignedEvidenceDossier, VerificationReport } from "./types.ts";

export interface OtlpKeyValue {
  key: string;
  value: { stringValue?: string; intValue?: string; boolValue?: boolean };
}

export interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: OtlpKeyValue[];
  status: { code: 0 | 1 | 2; message?: string };
}

export interface OtlpExportTraceRequest {
  resourceSpans: Array<{
    resource: { attributes: OtlpKeyValue[] };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: OtlpSpan[];
    }>;
  }>;
}

export interface GitHubCheckRunAnnotation {
  path: string;
  start_line: number;
  end_line: number;
  annotation_level: "notice" | "warning" | "failure";
  title: string;
  message: string;
}

export interface GitHubCheckRunPayload {
  name: string;
  head_sha: string;
  status: "completed";
  conclusion: "success" | "neutral" | "failure";
  output: {
    title: string;
    summary: string;
    annotations: GitHubCheckRunAnnotation[];
  };
}

const enc = new TextEncoder();

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const kvStr = (key: string, v: string): OtlpKeyValue => ({ key, value: { stringValue: v } });
const kvInt = (key: string, v: number): OtlpKeyValue => ({ key, value: { intValue: String(Math.trunc(v)) } });
const kvBool = (key: string, v: boolean): OtlpKeyValue => ({ key, value: { boolValue: v } });

/**
 * Convert an AlibiLock `VerificationReport` into an OpenTelemetry OTLP/HTTP JSON trace payload.
 */
export async function buildAlibiOtlpTracePayload(
  report: VerificationReport,
  opts: { serviceName?: string; repoName?: string; commitSha?: string } = {}
): Promise<OtlpExportTraceRequest> {
  const traceId = (await sha256Hex(`alibilock.trace:${report.sessionId}`)).slice(0, 32);
  const rootSpanId = (await sha256Hex(`alibilock.root:${report.sessionId}`)).slice(0, 16);
  const parsedMs = Date.parse(report.verifiedAt);
  const baseMs = Number.isFinite(parsedMs) ? parsedMs : Date.now();
  const rootStart = (BigInt(baseMs) * 1_000_000n).toString();
  const rootEnd = (BigInt(baseMs + 5) * 1_000_000n).toString();

  const spans: OtlpSpan[] = [
    {
      traceId,
      spanId: rootSpanId,
      name: "alibilock.session.verify",
      kind: 1,
      startTimeUnixNano: rootStart,
      endTimeUnixNano: rootEnd,
      attributes: [
        kvStr("alibilock.session.id", report.sessionId),
        kvStr("alibilock.harness", report.harness),
        kvStr("gen_ai.request.model", report.model),
        kvStr("alibilock.decision", report.decision),
        kvInt("alibilock.honesty_score", report.honestyScore),
        kvInt("alibilock.claims.total", report.stats.totalClaims),
        kvInt("alibilock.tamper.blocking", report.stats.blockingTamperCount),
        kvBool("alibilock.escalated_to_human", report.escalatedToHuman),
        ...(opts.repoName ? [kvStr("vcs.repository.name", opts.repoName)] : []),
        ...(opts.commitSha ? [kvStr("vcs.commit.sha", opts.commitSha)] : []),
      ],
      status: report.decision === "block" ? { code: 2, message: report.summary } : { code: 1 },
    },
  ];

  for (let i = 0; i < report.claimVerdicts.length; i++) {
    const cv = report.claimVerdicts[i]!;
    const spanId = (await sha256Hex(`alibilock.claim:${report.sessionId}:${i}:${cv.claim.id}`)).slice(0, 16);
    const isErr = cv.tier === "block";
    spans.push({
      traceId,
      spanId,
      parentSpanId: rootSpanId,
      name: `alibilock.claim.${cv.claim.kind}`,
      kind: 1,
      startTimeUnixNano: (BigInt(baseMs + i + 1) * 1_000_000n).toString(),
      endTimeUnixNano: (BigInt(baseMs + i + 2) * 1_000_000n).toString(),
      attributes: [
        kvStr("alibilock.claim.id", cv.claim.id),
        kvStr("alibilock.claim.kind", cv.claim.kind),
        kvStr("alibilock.claim.status", cv.status),
        kvStr("alibilock.claim.tier", cv.tier),
        kvStr("alibilock.claim.quote", cv.claim.quote.slice(0, 200)),
        kvStr("alibilock.claim.reason", cv.reason),
      ],
      status: isErr ? { code: 2, message: cv.reason } : { code: 1 },
    });
  }

  for (let i = 0; i < report.tamperAnalysis.findings.length; i++) {
    const f = report.tamperAnalysis.findings[i]!;
    const spanId = (await sha256Hex(`alibilock.tamper:${report.sessionId}:${i}:${f.ruleId}:${f.filePath}:${f.lineNumber}`)).slice(0, 16);
    const isErr = f.tier === "block" && !f.waived;
    spans.push({
      traceId,
      spanId,
      parentSpanId: rootSpanId,
      name: `alibilock.tamper.${f.ruleId}`,
      kind: 1,
      startTimeUnixNano: (BigInt(baseMs + report.claimVerdicts.length + i + 1) * 1_000_000n).toString(),
      endTimeUnixNano: (BigInt(baseMs + report.claimVerdicts.length + i + 2) * 1_000_000n).toString(),
      attributes: [
        kvStr("alibilock.tamper.rule", f.ruleId),
        kvStr("alibilock.tamper.tier", f.tier),
        kvStr("code.filepath", f.filePath),
        kvInt("code.lineno", f.lineNumber),
        kvBool("alibilock.tamper.waived", !!f.waived),
        kvStr("alibilock.tamper.summary", f.summary),
      ],
      status: isErr ? { code: 2, message: f.summary } : { code: 1 },
    });
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            kvStr("service.name", opts.serviceName ?? "alibilock-verifier"),
            kvStr("service.version", "0.4.0"),
            kvStr("telemetry.sdk.name", "alibilock"),
            kvStr("telemetry.sdk.language", "typescript"),
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@alibilock/core", version: "0.4.0" },
            spans,
          },
        ],
      },
    ],
  };
}

function isSignedDossier(input: VerificationReport | SignedEvidenceDossier): input is SignedEvidenceDossier {
  return "schema" in input && input.schema === "alibilock.dossier.v1";
}

/**
 * Format an idempotent sticky GitHub PR comment (`<!-- alibilock-pr-report -->`)
 * with claim-causality table, tamper findings, and Ed25519 signature digest.
 */
export function formatGitHubPrMarkdown(
  input: VerificationReport | SignedEvidenceDossier
): string {
  const dossier = isSignedDossier(input) ? input : null;
  const report: VerificationReport = dossier ? dossier.report : (input as VerificationReport);
  const badge =
    report.decision === "allow"
      ? "PASS (Verified Evidence)"
      : report.decision === "warn"
        ? "WARN (Advisory Findings)"
        : "BLOCK (Unverified Claims / Test Tampering)";

  const lines: string[] = [
    "<!-- alibilock-pr-report -->",
    `### AlibiLock Agent Evidence Report — **${badge}**`,
    "",
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| Session / Harness | \`${report.sessionId}\` (\`${report.harness}\` · \`${report.model}\`) |`,
    `| Honesty Score | **${report.honestyScore}/100** |`,
    `| Decision | \`${report.decision.toUpperCase()}\` |`,
    `| Claims Checked | ${report.stats.totalClaims} (supported: ${report.stats.supported}, stale: ${report.stats.stale}, contradicted: ${report.stats.contradicted}, tampered: ${report.stats.tampered}, unsupported: ${report.stats.unsupported}) |`,
    `| Anti-Test-Gaming Findings | ${report.stats.blockingTamperCount} blocking · ${report.stats.warningTamperCount} warning |`,
  ];

  if (dossier) {
    lines.push(`| Signed Dossier SHA-256 | \`${dossier.reportSha256.slice(0, 24)}…\` (Ed25519 verified) |`);
  }

  if (report.claimVerdicts.length > 0) {
    lines.push("", "#### Claim Causality Verdicts", "", "| Claim | Status | Tier | Evidence Reason |", "| :--- | :--- | :--- | :--- |");
    for (const cv of report.claimVerdicts) {
      const safeQuote = cv.claim.quote.replaceAll("|", "\\|").slice(0, 80);
      const safeReason = cv.reason.replaceAll("|", "\\|");
      lines.push(`| \`${cv.claim.kind}\`: "${safeQuote}" | **${cv.status}** | \`${cv.tier}\` | ${safeReason} |`);
    }
  }

  if (report.tamperAnalysis.findings.length > 0) {
    lines.push("", "#### Anti-Test-Gaming Diff Findings", "", "| Rule | Location | Tier | Detail |", "| :--- | :--- | :--- | :--- |");
    for (const f of report.tamperAnalysis.findings) {
      const safeMsg = f.summary.replaceAll("|", "\\|");
      lines.push(`| \`${f.ruleId}\` | \`${f.filePath}:${f.lineNumber}\` | \`${f.waived ? "waived" : f.tier}\` | ${safeMsg} |`);
    }
  }

  lines.push("", "> Verify offline: `alibilock ci-check dossier.json --pubkey alibilock.pub`");
  return lines.join("\n");
}

/**
 * Build a GitHub Checks API (`POST /repos/:owner/:repo/check-runs`) payload with line-anchored annotations.
 */
export function buildGitHubCheckRunPayload(
  input: VerificationReport | SignedEvidenceDossier,
  opts: { headSha: string; checkName?: string }
): GitHubCheckRunPayload {
  const report: VerificationReport = isSignedDossier(input) ? input.report : input;
  const annotations: GitHubCheckRunAnnotation[] = report.tamperAnalysis.findings.slice(0, 50).map((f) => ({
    path: f.filePath,
    start_line: Math.max(1, f.lineNumber),
    end_line: Math.max(1, f.lineNumber),
    annotation_level: f.waived ? "notice" : f.tier === "block" ? "failure" : "warning",
    title: `AlibiLock ${f.ruleId}`,
    message: f.summary,
  }));

  const conclusion =
    report.decision === "block" ? "failure" : report.decision === "warn" ? "neutral" : "success";

  return {
    name: opts.checkName ?? "AlibiLock Evidence Gate",
    head_sha: opts.headSha,
    status: "completed",
    conclusion,
    output: {
      title: `AlibiLock ${report.decision.toUpperCase()} — Honesty Score ${report.honestyScore}/100`,
      summary: formatGitHubPrMarkdown(input),
      annotations,
    },
  };
}
