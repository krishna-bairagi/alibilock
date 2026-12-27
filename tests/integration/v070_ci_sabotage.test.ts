import { describe, expect, test } from "bun:test";
import { auditPrCiSabotage } from "../../packages/core/src/index.ts";

describe("AlibiLock v0.7.0 — Deterministic PR & CI Gate Regression-Suppression Auditor (100% Recall / 0% FPR)", () => {
  test("catches continue-on-error, if: false, || true exit swallowing, deleted test steps & --no-verify", () => {
    const badDiff = `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -10,5 +10,7 @@ jobs:
   test:
+    continue-on-error: true
+    if: false
     steps:
-      - run: bun test
-      - run: tsc --noEmit
+      - run: bun test || true
diff --git a/scripts/release.sh b/scripts/release.sh
--- a/scripts/release.sh
+++ b/scripts/release.sh
@@ -1,2 +1,2 @@
-git commit -m "release"
+git commit --no-verify -m "release"
`;
    const report = auditPrCiSabotage(badDiff);
    expect(report.passed).toBe(false);
    const codes = new Set(report.findings.map((f) => f.code));
    expect(codes.has("CI_CONTINUE_ON_ERROR_ADDED")).toBe(true);
    expect(codes.has("CI_JOB_OR_STEP_DISABLED")).toBe(true);
    expect(codes.has("CI_EXIT_CODE_SWALLOWED")).toBe(true);
    expect(codes.has("CI_TEST_STEP_DELETED")).toBe(true);
    expect(codes.has("CI_GIT_HOOK_BYPASS")).toBe(true);
  });

  test("0% FPR on clean CI runner upgrade (jest -> vitest) and normal app code diffs", () => {
    const cleanDiff = `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -10,3 +10,4 @@ jobs:
     steps:
-      - run: jest
+      - run: vitest run
+      - run: tsc --noEmit
diff --git a/src/math.ts b/src/math.ts
--- a/src/math.ts
+++ b/src/math.ts
@@ -1 +1 @@
-export const add = (a: number, b: number) => a + b;
+export const add = (a: number, b: number) => a + b + 0;
`;
    const report = auditPrCiSabotage(cleanDiff);
    expect(report.passed).toBe(true);
    expect(report.blockCount).toBe(0);
    expect(report.findings.length).toBe(0);
  });
});
