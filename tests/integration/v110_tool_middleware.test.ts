import { describe, expect, test } from "bun:test";
import { AlibiToolBlockedError, createLiveToolAuditor } from "@alibilock/core";

describe("AlibiLock v1.1.0 — Drop-In Live Tool-Call Auditor (`createLiveToolAuditor`)", () => {
  test("passes verified tool outcomes and halts swallowed HTTP 500, GraphQL errors & unmet file_write postconditions", async () => {
    const auditor = createLiveToolAuditor();

    // 1. Clean verified HTTP call passes
    const ok = await auditor.run({
      toolName: "deploy_service",
      toolType: "http_request",
      params: { env: "staging" },
      postcondition: { expectedStatuses: [200], requiredResponseKeys: ["deploymentId"] },
      execute: async () => ({ status: 200, body: JSON.stringify({ deploymentId: "dep_123" }) }),
      extractOutcome: (r) => ({ responseStatusCode: r.status, responseBody: r.body }),
    });
    expect(ok.audit.verdict).toBe("VERIFIED");
    expect(ok.value.status).toBe(200);

    // 2. Swallowed GraphQL HTTP-200 error throws AlibiToolBlockedError
    await expect(
      auditor.run({
        toolName: "update_issue",
        toolType: "http_request",
        execute: async () => ({ status: 200, body: JSON.stringify({ errors: [{ message: "FORBIDDEN" }] }) }),
        extractOutcome: (r) => ({ responseStatusCode: r.status, responseBody: r.body }),
      })
    ).rejects.toBeInstanceOf(AlibiToolBlockedError);

    // 3. Unmet file_write postcondition (missing observedState) throws fail-closed
    await expect(
      auditor.run({
        toolName: "write_config",
        toolType: "file_write",
        postcondition: { expectedFileContent: "port=8080" },
        execute: async () => ({ ok: true }),
        extractOutcome: () => ({ agentReportedSuccess: true }),
      })
    ).rejects.toBeInstanceOf(AlibiToolBlockedError);

    expect(auditor.history().length).toBe(3);
  });
});
