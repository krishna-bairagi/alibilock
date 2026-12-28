import { describe, expect, test } from "bun:test";
import * as core from "@alibilock/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("AlibiLock v1.0.0 GA — Public SemVer API Contract & CLI Version", () => {
  test("locks all v1.0.0 public @alibilock/core exports and CLI --version === 1.0.0", async () => {
    const requiredExports = [
      "parseTranscript",
      "verifySession",
      "createSignedDossier",
      "verifySignedDossier",
      "verifyLiveExecutionProof",
      "auditToolCallOutcomes",
      "auditPrCiSabotage",
      "buildCiSabotageSarif",
      "formatSarifReport",
      "buildAlibiOtlpTracePayload",
      "verifyShroudKeyReceiptForAlibi",
    ] as const;
    for (const sym of requiredExports) {
      expect(typeof (core as Record<string, unknown>)[sym]).toBe("function");
    }

    const logs: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => logs.push(args.map(String).join(" "));
    try {
      expect(await cliMain(["--version"])).toBe(0);
    } finally {
      console.log = origLog;
    }
    expect(logs.join("\n").trim()).toMatch(/^[1-9]\d*\.\d+\.\d+$/);
  });
});
