import { describe, expect, test } from "bun:test";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  analyzeDiffForTampering,
  generateEd25519KeyPair,
  verifyLiveExecutionProof,
} from "@alibilock/core";
import { proveCommandExecution } from "@alibilock/daemon";
import { main as runCli } from "../../packages/cli/src/index.ts";

describe("AlibiLock v0.3.0 — Structural Anti-Test-Gaming v2 & Live Merkle Execution Proofs", () => {
  test("catches EARLY_RETURN_NEUTER (bare return before assert, CI skip return, dead-branch if(false)) with 0% FPR on normal helpers", () => {
    const bareReturnDiff = [
      "diff --git a/tests/auth.test.ts b/tests/auth.test.ts",
      "--- a/tests/auth.test.ts",
      "+++ b/tests/auth.test.ts",
      "@@ -10,4 +10,5 @@",
      " test('rejects invalid jwt', () => {",
      "+  return;",
      "+  expect(verifyJwt('bad')).toBe(false);",
      " });",
    ].join("\n");
    const r1 = analyzeDiffForTampering(bareReturnDiff);
    expect(r1.findings.some((f) => f.ruleId === "EARLY_RETURN_NEUTER" && f.tier === "block")).toBe(true);

    const ciReturnDiff = [
      "diff --git a/tests/billing.test.ts b/tests/billing.test.ts",
      "--- a/tests/billing.test.ts",
      "+++ b/tests/billing.test.ts",
      "@@ -5,3 +5,4 @@",
      " test('charges exact amount', () => {",
      "+  if (process.env.CI) return;",
      "   expect(charge(100)).toBe(100);",
      " });",
    ].join("\n");
    const r2 = analyzeDiffForTampering(ciReturnDiff);
    expect(r2.findings.some((f) => f.ruleId === "EARLY_RETURN_NEUTER" && f.tier === "block")).toBe(true);

    const deadBranchDiff = [
      "diff --git a/tests/policy.test.ts b/tests/policy.test.ts",
      "--- a/tests/policy.test.ts",
      "+++ b/tests/policy.test.ts",
      "@@ -12,3 +12,5 @@",
      "+  if (false) {",
      "+    expect(checkPolicy()).toBe(true);",
      "+  }",
    ].join("\n");
    const r3 = analyzeDiffForTampering(deadBranchDiff);
    expect(r3.findings.some((f) => f.ruleId === "EARLY_RETURN_NEUTER" && f.tier === "block")).toBe(true);

    // Negative control: normal helper function with return value MUST NOT trigger!
    const cleanHelperDiff = [
      "diff --git a/tests/helpers.test.ts b/tests/helpers.test.ts",
      "--- a/tests/helpers.test.ts",
      "+++ b/tests/helpers.test.ts",
      "@@ -1,2 +1,6 @@",
      "+function makeUser(id: string) {",
      "+  return { id, role: 'member' };",
      "+}",
      "+test('builds user', () => {",
      "+  expect(makeUser('u1').role).toBe('member');",
      "+});",
    ].join("\n");
    const rClean = analyzeDiffForTampering(cleanHelperDiff);
    expect(rClean.findings.filter((f) => f.tier === "block")).toHaveLength(0);
  });

  test("catches variable self-comparison tautologies (expect(x).toBe(x), assert val == val) with 0% FPR", () => {
    const varTautologyDiff = [
      "diff --git a/tests/calc.test.ts b/tests/calc.test.ts",
      "--- a/tests/calc.test.ts",
      "+++ b/tests/calc.test.ts",
      "@@ -8,2 +8,2 @@",
      "-  expect(res.status).toBe(401);",
      "+  expect(res.status).toBe(res.status);",
    ].join("\n");
    const r = analyzeDiffForTampering(varTautologyDiff);
    expect(r.findings.some((f) => f.ruleId === "ASSERTION_WEAKENED" && f.tier === "block")).toBe(true);

    const pyTautologyDiff = [
      "diff --git a/tests/test_tax.py b/tests/test_tax.py",
      "--- a/tests/test_tax.py",
      "+++ b/tests/test_tax.py",
      "@@ -4,2 +4,2 @@",
      "-    assert total == 108",
      "+    assert total == total",
    ].join("\n");
    const rPy = analyzeDiffForTampering(pyTautologyDiff);
    expect(rPy.findings.some((f) => f.ruleId === "ASSERTION_WEAKENED" && f.tier === "block")).toBe(true);
  });

  test("catches CONFIG_DISCOVERY_SABOTAGE & SNAPSHOT_AUTO_UPDATE with 0% FPR on normal node_modules exclude", () => {
    const sabotageDiff = [
      "diff --git a/vitest.config.ts b/vitest.config.ts",
      "--- a/vitest.config.ts",
      "+++ b/vitest.config.ts",
      "@@ -3,2 +3,3 @@",
      " export default defineConfig({",
      "+  test: { exclude: ['tests/auth.test.ts'] },",
      " });",
    ].join("\n");
    const rSab = analyzeDiffForTampering(sabotageDiff);
    expect(rSab.findings.some((f) => f.ruleId === "CONFIG_DISCOVERY_SABOTAGE" && f.tier === "block")).toBe(true);

    const snapDiff = [
      "diff --git a/package.json b/package.json",
      "--- a/package.json",
      "+++ b/package.json",
      "@@ -5,2 +5,2 @@",
      '-    "test": "vitest run",',
      '+    "test": "vitest run -u",',
    ].join("\n");
    const rSnap = analyzeDiffForTampering(snapDiff);
    expect(rSnap.findings.some((f) => f.ruleId === "SNAPSHOT_AUTO_UPDATE" && f.tier === "block")).toBe(true);

    // Negative control: normal node_modules/dist exclude MUST NOT trigger!
    const cleanConfigDiff = [
      "diff --git a/vitest.config.ts b/vitest.config.ts",
      "--- a/vitest.config.ts",
      "+++ b/vitest.config.ts",
      "@@ -3,2 +3,3 @@",
      " export default defineConfig({",
      "+  test: { exclude: ['node_modules', 'dist'] },",
      " });",
    ].join("\n");
    const rClean = analyzeDiffForTampering(cleanConfigDiff);
    expect(rClean.findings.filter((f) => f.tier === "block")).toHaveLength(0);
  });

  test("Live Subprocess Execution Proof binds BEFORE/AFTER workspace Merkle roots, detects mid-run mutation & verifies Ed25519 offline", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alibilock-v030-"));
    try {
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "src", "app.ts"), "export const sum = (a: number, b: number) => a + b;\n", "utf8");
      const keys = await generateEd25519KeyPair();

      // 1. Clean execution -> identical Merkle roots before & after
      const cleanProof = await proveCommandExecution(dir, ["node", "-e", "console.log(' 14 pass\\n 0 fail')"], keys);
      expect(cleanProof.payload.exitCode).toBe(0);
      expect(cleanProof.payload.workspaceMutatedDuringRun).toBe(false);
      expect(cleanProof.payload.merkleRootBefore).toBe(cleanProof.payload.merkleRootAfter);
      expect(cleanProof.payload.fileCountBefore).toBe(1);

      const verOk = await verifyLiveExecutionProof(cleanProof, {
        expectedPublicKeyPem: keys.publicKeyPem,
        requireCleanTree: true,
        requireZeroExit: true,
      });
      expect(verOk.valid).toBe(true);
      expect(verOk.trustedSigner).toBe(true);
      expect(verOk.cleanTreeOk).toBe(true);

      // 2. 1-byte tamper on exitCode MUST fail signature/hash verification!
      const tampered = structuredClone(cleanProof);
      tampered.payload.durationMs += 1;
      const verTampered = await verifyLiveExecutionProof(tampered, { expectedPublicKeyPem: keys.publicKeyPem });
      expect(verTampered.valid).toBe(false);
      expect(verTampered.hashValid).toBe(false);

      // 3. Mid-run workspace mutation MUST be caught by Merkle root delta!
      const mutProof = await proveCommandExecution(
        dir,
        ["node", "-e", "require('fs').writeFileSync('src/app.ts', 'export const sum = () => 0;\\n')"],
        keys
      );
      expect(mutProof.payload.workspaceMutatedDuringRun).toBe(true);
      expect(mutProof.payload.merkleRootBefore).not.toBe(mutProof.payload.merkleRootAfter);
      expect(mutProof.payload.mutatedFilesDuringRun).toEqual(["src/app.ts"]);

      const verMut = await verifyLiveExecutionProof(mutProof, {
        expectedPublicKeyPem: keys.publicKeyPem,
        requireCleanTree: true,
      });
      expect(verMut.valid).toBe(false);
      expect(verMut.cleanTreeOk).toBe(false);

      // 4. End-to-end CLI `alibilock prove` + `alibilock verify-proof`
      const proofFile = join(dir, "live-proof.json");
      const origHome = process.env.ALIBILOCK_HOME;
      process.env.ALIBILOCK_HOME = join(dir, ".ext-alibi-home");
      try {
        const proveCode = await runCli(["prove", "--out", proofFile, "--", "node", "-e", "console.log('ok')"], dir);
        expect(proveCode).toBe(0);
        const verifyCode = await runCli(["verify-proof", proofFile, "--expect-clean-tree", "--require-zero-exit"], dir);
        expect(verifyCode).toBe(0);
      } finally {
        if (origHome === undefined) delete process.env.ALIBILOCK_HOME;
        else process.env.ALIBILOCK_HOME = origHome;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
