import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditPrCiSabotage, buildCiSabotageSarif } from "@alibilock/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("AlibiLock v0.9.0 — SARIF 2.1.0 Code Scanning Output for PR/CI Sabotage Audits", () => {
  test("buildCiSabotageSarif and `alibilock audit-ci --sarif` emit valid OASIS SARIF 2.1.0 with workflow URIs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alibilock-sarif-"));
    try {
      const diffPath = join(dir, "pr.diff");
      const sarifPath = join(dir, "out", "ci-sabotage.sarif");
      const diff = [
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
        "--- a/.github/workflows/ci.yml",
        "+++ b/.github/workflows/ci.yml",
        "@@ -10,2 +10,3 @@",
        "+      continue-on-error: true",
        "-      run: bun test",
        "+      run: bun test || true",
      ].join("\n");
      writeFileSync(diffPath, diff, "utf8");

      const report = auditPrCiSabotage(diff);
      const sarif = buildCiSabotageSarif(report, "0.9.0") as {
        version: string;
        runs: Array<{
          tool: { driver: { name: string; rules: Array<{ id: string }> } };
          results: Array<{ ruleId: string; locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }>;
        }>;
      };
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0]!.tool.driver.name).toBe("AlibiLock");
      expect(sarif.runs[0]!.results.some((r) => r.ruleId === "ALIBILOCK.CI_CONTINUE_ON_ERROR_ADDED")).toBe(true);
      expect(sarif.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe(".github/workflows/ci.yml");

      const code = await cliMain(["audit-ci", diffPath, "--sarif", sarifPath]);
      expect(code).toBe(2);
      const written = JSON.parse(readFileSync(sarifPath, "utf8")) as typeof sarif;
      expect(written.version).toBe("2.1.0");
      expect(written.runs[0]!.results.length).toBeGreaterThanOrEqual(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
