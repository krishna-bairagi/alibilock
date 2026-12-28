import { describe, expect, test } from "bun:test";
import { auditWorkflowPermissions } from "@alibilock/core";

describe("AlibiLock v1.9.0 — 4th Red-Team Audit Regressions on Workflow Auditor (P0-AL-1..5, P1-AL-1..2)", () => {
  test("closes P0-AL-1..5 & P1-AL-1..2: trailing on:{pull_request_target}, refs/pull/merge, format/bracket expr, run:|+, flow uses, fake docker sha, and safe - run:| + env:", () => {
    // P0-AL-1 & P0-AL-2: `on: {pull_request_target: ...}` AFTER `jobs:` + `refs/pull/${{ ... }}/merge`
    const trailingPrt = [
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
      "        with:",
      "          ref: refs/pull/${{ github.event.pull_request.number }}/merge",
      "on: {pull_request_target: {types: [opened]}}",
    ].join("\n");
    const r1 = auditWorkflowPermissions([{ filename: "ci.yml", content: trailingPrt }]);
    expect(r1.passed).toBe(false);
    expect(r1.findings.some((f) => f.code === "GHA_PULL_REQUEST_TARGET_CHECKOUT")).toBe(true);

    // P0-AL-3 & P0-AL-4: `run: |+` block scalar + wrapped `format('{0}', github.event['issue']['title'])`
    const blockInject = [
      "on: [issues]",
      "jobs:",
      "  x:",
      "    steps:",
      "      - name: pwn",
      "        run: |+",
      "          echo \"${{ format('{0}', github.event['issue']['title']) }}\"",
    ].join("\n");
    const r2 = auditWorkflowPermissions([{ filename: "issues.yml", content: blockInject }]);
    expect(r2.passed).toBe(false);
    expect(r2.findings.some((f) => f.code === "GHA_EXPRESSION_INJECTION")).toBe(true);

    // P0-AL-5: Flow mapping `- { uses: docker://evil.io/x@sha256:notarealhash }`
    const fakeDocker = [
      "on: [push]",
      "jobs:",
      "  x:",
      "    steps:",
      "      - { uses: docker://evil.io/x@sha256:notarealhash }",
    ].join("\n");
    const r3 = auditWorkflowPermissions([{ filename: "docker.yml", content: fakeDocker }]);
    expect(r3.passed).toBe(false);
    expect(r3.findings.some((f) => f.code === "GHA_UNPINNED_THIRD_PARTY_ACTION")).toBe(true);

    // P1-AL-1 & P1-AL-2: Safe `- run: |` followed by sibling `env:` + `uses:` mentioned inside heredoc MUST pass (0% FPR!)
    const safeEnvPattern = [
      "name: Never use pull_request_target",
      "on: [issues]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  safe:",
      "    steps:",
      "      - run: |",
      '          echo "$TITLE"',
      "          echo 'uses: fake/example@v1'",
      "        env:",
      "          TITLE: ${{ github.event.issue.title }}",
    ].join("\n");
    const rClean = auditWorkflowPermissions([{ filename: "safe.yml", content: safeEnvPattern }]);
    expect(rClean.passed).toBe(true);
  });
});
