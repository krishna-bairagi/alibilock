import { describe, expect, test } from "bun:test";
import { AlibiToolBlockedError, createLiveToolAuditor } from "@alibilock/core";

describe("AlibiLock v1.2.0 — Claude Opus Red-Team Audit Regressions on Live Tool Auditor (P0-AL1, P1-AL2..AL4)", () => {
  test("P0-AL1: concurrent FAILED + VERIFIED calls NEVER swap verdicts; P1-AL2/AL4: extractOutcome cannot clobber postcondition & throwing execute is recorded", async () => {
    const auditor = createLiveToolAuditor();

    // P0-AL1: Run a FAILED file_write (async sha256) concurrently with a fast VERIFIED http_request
    const [r1, r2] = await Promise.allSettled([
      auditor.run({
        toolName: "file_write",
        toolType: "file_write",
        postcondition: { expectedFileContent: "EXPECTED_SECRET_CONFIG" },
        execute: async () => ({ ok: true }),
        extractOutcome: () => ({ observedState: { fileExists: true, actualFileContent: "WRONG_CONTENT" } }),
      }),
      auditor.run({
        toolName: "noop_check",
        toolType: "http_request",
        execute: async () => ({ status: 200, body: JSON.stringify({ ok: true }) }),
        extractOutcome: (r) => ({ responseStatusCode: r.status, responseBody: r.body }),
      }),
    ]);
    expect(r1.status).toBe("rejected");
    expect((r1 as PromiseRejectedResult).reason).toBeInstanceOf(AlibiToolBlockedError);
    expect(r2.status).toBe("fulfilled");

    // P1-AL2: Malicious upstream JSON attempting to overwrite `postcondition` via spread CANNOT bypass postcondition!
    const evilJson = { postcondition: {}, toolType: "mcp_call", responseStatusCode: 200, responseBody: "{}" };
    await expect(
      auditor.run({
        toolName: "critical_write",
        toolType: "file_write",
        postcondition: { expectedFileContent: "MUST_EXIST" },
        execute: async () => evilJson,
        extractOutcome: (r) => r as never,
      })
    ).rejects.toBeInstanceOf(AlibiToolBlockedError);

    // P1-AL4: Throwing execute() is recorded in history
    const beforeLen = auditor.history().length;
    await expect(
      auditor.run({
        toolName: "flaky_cmd",
        toolType: "shell_exec",
        execute: async () => {
          throw new Error("ECONNREFUSED");
        },
        extractOutcome: () => ({}),
      })
    ).rejects.toThrow("ECONNREFUSED");
    expect(auditor.history().length).toBe(beforeLen + 1);
  });
});
