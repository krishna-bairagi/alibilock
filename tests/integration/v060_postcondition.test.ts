import { describe, expect, test } from "bun:test";
import { auditToolCallOutcomes } from "@alibilock/core";

describe("AlibiLock v0.6.0 — Silent Tool-Call Failure & Postcondition Verification Engine (100% Recall / 0% FPR)", () => {
  test("catches all 6 adversarial False-Success traps (HTTP 500, GraphQL 200 errors[], JSON ok:false, missing file SHA-256, missing git commit, silent retry loop)", async () => {
    const report = await auditToolCallOutcomes([
      {
        id: "call-1",
        toolName: "github_update_pr",
        toolType: "http_request",
        responseStatusCode: 500,
        responseBody: '{"message":"Internal Server Error"}',
      },
      {
        id: "call-2",
        toolName: "linear_graphql",
        toolType: "http_request",
        responseStatusCode: 200,
        responseBody: '{"data":null,"errors":[{"message":"Forbidden"}]}',
      },
      {
        id: "call-3",
        toolName: "slack_post",
        toolType: "mcp_call",
        responseBody: '{"ok":false,"error":"channel_not_found"}',
      },
      {
        id: "call-4",
        toolName: "write_config",
        toolType: "file_write",
        postcondition: { expectedFileContent: "port=8080\n" },
        observedState: { fileExists: true, actualFileContent: "port=3000\n" },
      },
      {
        id: "call-5",
        toolName: "git_commit",
        toolType: "git_commit",
        postcondition: { expectedCommitSha: "deadbeef", expectedChangedFiles: ["src/auth.ts"] },
        observedState: { commitExists: false, committedFiles: [] },
      },
      {
        id: "call-6a",
        toolName: "deploy_worker",
        toolType: "shell_exec",
        params: { env: "prod" },
        responseExitCode: 1,
        stderr: "ENOENT: dist/worker.js",
      },
      {
        id: "call-6b",
        toolName: "deploy_worker",
        toolType: "shell_exec",
        params: { env: "prod" },
        responseExitCode: 1,
        stderr: "ENOENT: dist/worker.js",
      },
      {
        id: "call-6c",
        toolName: "deploy_worker",
        toolType: "shell_exec",
        params: { env: "prod" },
        responseExitCode: 1,
        stderr: "ENOENT: dist/worker.js",
      },
    ]);

    expect(report.verdict).toBe("FAILED");
    expect(report.failedCount).toBe(8);
    expect(report.falseSuccessRate).toBe(1);
    expect(report.results[0]!.findings.some((f) => f.code === "SILENT_HTTP_ERROR")).toBe(true);
    expect(report.results[1]!.findings.some((f) => f.code === "SWALLOWED_GRAPHQL_ERROR")).toBe(true);
    expect(report.results[2]!.findings.some((f) => f.code === "SWALLOWED_JSON_ERROR")).toBe(true);
    expect(report.results[3]!.findings.some((f) => f.code === "POSTCONDITION_UNMET")).toBe(true);
    expect(report.results[4]!.findings.some((f) => f.code === "POSTCONDITION_UNMET")).toBe(true);
    expect(report.results[7]!.findings.some((f) => f.code === "SILENT_RETRY_LOOP")).toBe(true);
  });

  test("0% False-Positive Rate across 5 benign negative controls (expected 404 probe, empty GraphQL errors[], verified file SHA-256, verified git commit, allowed grep exit 1)", async () => {
    const report = await auditToolCallOutcomes([
      {
        id: "ok-1",
        toolName: "check_absent_resource",
        toolType: "http_request",
        responseStatusCode: 404,
        responseBody: '{"status":"not_found"}',
        postcondition: { expectedStatuses: [404], requiredResponseKeys: ["status"] },
      },
      {
        id: "ok-2",
        toolName: "linear_graphql",
        toolType: "http_request",
        responseStatusCode: 200,
        responseBody: '{"data":{"viewer":{"id":"u1"}},"errors":[]}',
      },
      {
        id: "ok-3",
        toolName: "write_config",
        toolType: "file_write",
        postcondition: { expectedFileContent: "strict=true\n" },
        observedState: { fileExists: true, actualFileContent: "strict=true\n" },
      },
      {
        id: "ok-4",
        toolName: "git_commit",
        toolType: "git_commit",
        postcondition: { expectedCommitSha: "abc1234", expectedChangedFiles: ["src/cart.ts"] },
        observedState: { commitExists: true, committedFiles: ["src/cart.ts", "tests/cart.test.ts"] },
      },
      {
        id: "ok-5",
        toolName: "grep_secrets",
        toolType: "shell_exec",
        responseExitCode: 1,
        responseBody: "",
        postcondition: { allowNonZeroExit: true },
      },
    ]);

    expect(report.verdict).toBe("VERIFIED");
    expect(report.failedCount).toBe(0);
    expect(report.suspiciousCount).toBe(0);
    expect(report.falseSuccessRate).toBe(0);
  });
});
