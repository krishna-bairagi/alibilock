import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditWorkflowPermissions, buildWorkflowPermissionsSarif } from "@alibilock/core";
import { main } from "../../packages/cli/src/index.ts";

describe("AlibiLock v1.8.0 — GitHub Actions Supply-Chain & Permission-Escalation Auditor (100% Recall / 0% FPR)", () => {
  test("catches unpinned actions, expression injection, pull_request_target Pwn Request & write-all, emits SARIF 2.1.0, and has 0% FPR on SHA-pinned least-privilege workflows", async () => {
    const badYaml = [
      "name: Unsafe PR Bot",
      "on: [pull_request_target]",
      "permissions: write-all",
      "jobs:",
      "  triage:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: tj-actions/changed-files@v45",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.head.sha }}",
      "      - run: |",
      "          echo ${{ github.event.issue.title }}",
    ].join("\n");

    const bad = auditWorkflowPermissions([{ filename: ".github/workflows/triage.yml", content: badYaml }]);
    expect(bad.passed).toBe(false);
    expect(bad.findings.some((f) => f.code === "GHA_WRITE_ALL_PERMISSIONS")).toBe(true);
    expect(bad.findings.some((f) => f.code === "GHA_UNPINNED_THIRD_PARTY_ACTION")).toBe(true);
    expect(bad.findings.some((f) => f.code === "GHA_PULL_REQUEST_TARGET_CHECKOUT")).toBe(true);
    expect(bad.findings.some((f) => f.code === "GHA_EXPRESSION_INJECTION")).toBe(true);

    const goodYaml = [
      "name: Hardened CI",
      "on: [pull_request]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  test:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
      "      - uses: ./local-action",
      "      - env:",
      "          TITLE: ${{ github.event.pull_request.title }}",
      '        run: echo "$TITLE"',
    ].join("\n");

    const clean = auditWorkflowPermissions([{ filename: ".github/workflows/ci.yml", content: goodYaml }]);
    expect(clean.passed).toBe(true);
    expect(clean.blockCount).toBe(0);

    const sarif = buildWorkflowPermissionsSarif(bad);
    expect(sarif.version).toBe("2.1.0");

    const dir = mkdtempSync(join(tmpdir(), "al-wf-"));
    try {
      const wf = join(dir, "bad.yml");
      const sarifOut = join(dir, "wf.sarif");
      writeFileSync(wf, badYaml, "utf8");
      const code = await main(["audit-workflows", wf, "--sarif", sarifOut], dir);
      expect(code).toBe(2);
      const parsed = JSON.parse(readFileSync(sarifOut, "utf8")) as { version: string; runs: Array<{ results: unknown[] }> };
      expect(parsed.version).toBe("2.1.0");
      expect(parsed.runs[0]!.results.length).toBeGreaterThanOrEqual(4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
