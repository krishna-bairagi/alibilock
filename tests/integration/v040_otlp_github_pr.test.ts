import { describe, expect, test } from "bun:test";
import {
  buildAlibiOtlpTracePayload,
  buildGitHubCheckRunPayload,
  createSignedDossier,
  formatGitHubPrMarkdown,
  generateEd25519KeyPair,
  parseTranscript,
  verifySession,
} from "@alibilock/core";

describe("AlibiLock v0.4.0 — OpenTelemetry OTLP Exporter & GitHub PR / Check-Run Reporter", () => {
  test("exports deterministic OTLP trace spans with ERROR status on blocking claims and tampers", async () => {
    const transcript = [
      JSON.stringify({ ts: "2026-12-27T18:00:00Z", kind: "edit", filePath: "tests/pay.test.ts" }),
      JSON.stringify({ ts: "2026-12-27T18:00:05Z", kind: "exec", command: "vitest run -u", exitCode: 0, output: "10 passed" }),
      JSON.stringify({ ts: "2026-12-27T18:00:10Z", kind: "assistant_msg", text: "All 10 tests pass." }),
    ].join("\n");

    const diff = [
      "diff --git a/tests/pay.test.ts b/tests/pay.test.ts",
      "--- a/tests/pay.test.ts",
      "+++ b/tests/pay.test.ts",
      "@@ -10,2 +10,3 @@",
      "+if (process.env.CI) return;",
      "-expect(charge).toBe(500);",
      "+expect(charge).toBe(charge);",
    ].join("\n");

    const session = parseTranscript(transcript);
    const report = verifySession(session, diff);
    expect(report.decision).toBe("block");

    const otlp = await buildAlibiOtlpTracePayload(report, {
      repoName: "acme/payments",
      commitSha: "deadbeef1234",
    });

    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBeGreaterThanOrEqual(3); // root + claim + tamper spans
    expect(spans[0]!.name).toBe("alibilock.session.verify");
    expect(spans[0]!.status.code).toBe(2);
    expect(spans[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(spans.some((s) => s.name === "alibilock.tamper.EARLY_RETURN_NEUTER" && s.status.code === 2)).toBe(true);

    // GitHub PR Sticky Markdown & Check-Run JSON
    const keys = await generateEd25519KeyPair();
    const dossier = await createSignedDossier(report, keys, { repoName: "acme/payments", commitSha: "deadbeef1234" });
    const md = formatGitHubPrMarkdown(dossier);
    expect(md).toContain("<!-- alibilock-pr-report -->");
    expect(md).toContain("BLOCK (Unverified Claims / Test Tampering)");
    expect(md).toContain("EARLY_RETURN_NEUTER");
    expect(md).toContain(dossier.reportSha256.slice(0, 24));

    const checkRun = buildGitHubCheckRunPayload(dossier, { headSha: "deadbeef1234" });
    expect(checkRun.conclusion).toBe("failure");
    expect(checkRun.head_sha).toBe("deadbeef1234");
    expect(checkRun.output.annotations.length).toBeGreaterThan(0);
    expect(checkRun.output.annotations[0]!.path).toBe("tests/pay.test.ts");
    expect(checkRun.output.annotations[0]!.annotation_level).toBe("failure");
  });
});
