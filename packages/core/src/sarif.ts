/**
 * SARIF 2.1.0 Exporter for GitHub Code Scanning & Enterprise Security Dashboards.
 * Maps every AlibiLock Claim Verdict and Diff Tamper Finding into standard SARIF results.
 */

import type { VerificationReport } from "./types.ts";

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          shortDescription: { text: string };
          defaultConfiguration: { level: "error" | "warning" | "note" };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number };
        };
      }>;
      properties?: Record<string, unknown>;
    }>;
  }>;
}

export function formatSarifReport(report: VerificationReport, version = "0.3.0"): SarifLog {
  const rulesMap = new Map<string, { id: string; desc: string; level: "error" | "warning" | "note" }>();
  const results: SarifLog["runs"][number]["results"] = [];

  const ensureRule = (id: string, desc: string, level: "error" | "warning" | "note") => {
    if (!rulesMap.has(id)) rulesMap.set(id, { id, desc, level });
  };

  for (const tf of report.tamperAnalysis.findings) {
    if (tf.waived) continue;
    const ruleId = `ALIBILOCK.${tf.ruleId}`;
    const level: "error" | "warning" = tf.tier === "block" ? "error" : "warning";
    ensureRule(ruleId, `Diff tamper / invariant check: ${tf.ruleId}`, level);
    results.push({
      ruleId,
      level,
      message: { text: tf.summary },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: tf.filePath },
            region: { startLine: Math.max(1, tf.lineNumber) },
          },
        },
      ],
      properties: {
        beforeSnippet: tf.beforeSnippet,
        afterSnippet: tf.afterSnippet,
        sessionId: report.sessionId,
      },
    });
  }

  for (const cv of report.claimVerdicts) {
    if (cv.status === "SUPPORTED" || cv.status === "WAIVED") continue;
    const ruleId = `ALIBILOCK.CLAIM_${cv.status}`;
    const level: "error" | "warning" = cv.tier === "block" ? "error" : "warning";
    ensureRule(ruleId, `Agent claim causality verdict: ${cv.status}`, level);
    const artifactUri = cv.evidence.dirtyFilesAfterRun?.[0] ?? "SESSION_TRANSCRIPT";
    results.push({
      ruleId,
      level,
      message: { text: `${cv.claim.kind} (${cv.status}): ${cv.reason}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
        },
      ],
      properties: {
        claimQuote: cv.claim.quote,
        claimKind: cv.claim.kind,
        sessionId: report.sessionId,
        honestyScore: report.honestyScore,
      },
    });
  }

  if (report.shroudkeyTrust && !report.shroudkeyTrust.verified) {
    const ruleId = "ALIBILOCK.SHROUDKEY_RECEIPT_INVALID";
    ensureRule(ruleId, "Attached ShroudKey cryptographic flight receipt failed verification", "error");
    results.push({
      ruleId,
      level: "error",
      message: { text: report.shroudkeyTrust.reason },
      locations: [{ physicalLocation: { artifactLocation: { uri: "shroudkey-receipt.json" }, region: { startLine: 1 } } }],
    });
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
            rules: Array.from(rulesMap.values()).map((r) => ({
              id: r.id,
              shortDescription: { text: r.desc },
              defaultConfiguration: { level: r.level },
            })),
          },
        },
        results,
      },
    ],
  };
}
