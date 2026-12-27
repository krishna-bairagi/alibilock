import { describe, expect, test } from "bun:test";
import { auditPrCiSabotage, auditToolCallOutcomes } from "../../packages/core/src/index.ts";

describe("AlibiLock v0.8.0 — Claude Opus Red-Team Audit Hardening (P0-8 through P0-10 + P1s)", () => {
  test("P0-8 & P1s: missing observedState fails closed; Go panic, status 0, 302 redirect & MCP isError are caught", async () => {
    const res = await auditToolCallOutcomes([
      // P0-8: expectedFileContent specified without actualFileSha256/actualFileContent -> FAIL CLOSED
      { id: "p1", toolName: "write_file", toolType: "file_write", postcondition: { expectedFileContent: "x=1" }, observedState: { fileExists: true } },
      // P0-8: expectedCommitSha with missing observedState -> FAIL CLOSED
      { id: "p2", toolName: "git_commit", toolType: "git_commit", postcondition: { expectedCommitSha: "abc123" } },
      // P1: Go panic detector
      { id: "p3", toolName: "go_run", toolType: "shell_exec", responseExitCode: 0, stderr: "panic: runtime error: nil pointer" },
      // P1: HTTP status 0 network failure + 302 redirect
      { id: "p4", toolName: "api_net", toolType: "http_request", responseStatusCode: 0 },
      { id: "p5", toolName: "api_redir", toolType: "http_request", responseStatusCode: 302 },
      // P1: MCP {isError: true} + GraphQL batch array
      { id: "p6", toolName: "mcp_call", toolType: "mcp_call", responseBody: '{"isError":true,"content":[{"type":"text","text":"Denied"}]}' },
      { id: "p7", toolName: "gql_batch", toolType: "http_request", responseStatusCode: 200, responseBody: '[{"data":null,"errors":[{"message":"Denied"}]}]' },
    ]);
    expect(res.verdict).toBe("FAILED");
    expect(res.results.every((r) => r.verdict !== "VERIFIED")).toBe(true);
  });

  test("P0-9 & P0-10 & P1s: deleted/renamed workflow, YAML list prefix, inline comments, || :, set +e, # bun test fake replace, git -n & nested package.json", () => {
    const deletedWorkflow = `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
deleted file mode 100644
--- a/.github/workflows/ci.yml
+++ /dev/null
@@ -1,3 +0,0 @@
-jobs:
-  test:
-    run: bun test
`;
    expect(auditPrCiSabotage(deletedWorkflow).passed).toBe(false);

    const renamedWorkflow = `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml.off
rename from .github/workflows/ci.yml
rename to .github/workflows/ci.yml.off
`;
    expect(auditPrCiSabotage(renamedWorkflow).passed).toBe(false);

    const bypassDiff = `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -5,4 +5,7 @@ steps:
+  - continue-on-error: true # temp
+  - if: false # skip
-  - run: bun test
+  - run: # bun test
+  - run: pytest || :
+  - run: set +e
diff --git a/packages/api/package.json b/packages/api/package.json
--- a/packages/api/package.json
+++ b/packages/api/package.json
@@ -1,2 +1,2 @@
-  "test": "vitest"
+  "test": "vitest || exit 0"
diff --git a/scripts/ship.sh b/scripts/ship.sh
--- a/scripts/ship.sh
+++ b/scripts/ship.sh
@@ -1 +1 @@
+git commit -n -m "bypass"
`;
    const report = auditPrCiSabotage(bypassDiff);
    expect(report.passed).toBe(false);
    const codes = new Set(report.findings.map((f) => f.code));
    expect(codes.has("CI_CONTINUE_ON_ERROR_ADDED")).toBe(true);
    expect(codes.has("CI_JOB_OR_STEP_DISABLED")).toBe(true);
    expect(codes.has("CI_EXIT_CODE_SWALLOWED")).toBe(true);
    expect(codes.has("CI_TEST_STEP_DELETED")).toBe(true);
    expect(codes.has("CI_GIT_HOOK_BYPASS")).toBe(true);
  });
});
