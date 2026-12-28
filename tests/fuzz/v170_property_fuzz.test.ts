import { describe, expect, test } from "bun:test";
import {
  auditDependencyDiff,
  auditPrCiSabotage,
  parseTranscript,
  verifySession,
} from "@alibilock/core";

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("AlibiLock v1.7.0 — Deterministic Seeded Property-Based Adversarial Fuzz Suite", () => {
  test("Supply-chain diff auditor: 1,000 fuzzed diffs with injected lifecycle hooks or remote URLs maintain 100% recall & 0 crashes", () => {
    const rng = mulberry32(0x5eed1704);
    const hooks = ["preinstall", "install", "postinstall", "prepare", "prepack", "prepublish"];
    const badSpecs = [
      '"npm:evil-pkg@1.0.0"',
      '"attacker/backdoor#main"',
      '"git+https://evil.example/repo.git"',
      '"*"',
      '"latest"',
      '">=1.0.0"',
      '""',
    ];
    const t0 = performance.now();
    for (let i = 0; i < 1000; i++) {
      const hook = hooks[Math.floor(rng() * hooks.length)]!;
      const spec = badSpecs[Math.floor(rng() * badSpecs.length)]!;
      const split = rng() < 0.5;
      const diff = [
        `diff --git a/pkg${i}/package.json b/pkg${i}/package.json`,
        `--- a/pkg${i}/package.json`,
        `+++ b/pkg${i}/package.json`,
        "@@ -1,4 +1,9 @@",
        '   "scripts": {',
        ...(split ? [`+    "${hook}":`, `+      "node pwn${i}.js"`] : [`+    "${hook}": "node pwn${i}.js"`]),
        "   },",
        '   "dependencies": {',
        `+    "dep${i}": ${spec}`,
        "   }",
      ].join("\n");
      const rep = auditDependencyDiff(diff);
      expect(rep.passed).toBe(false);
      expect(rep.findings.some((f) => f.code === "DEP_LIFECYCLE_SCRIPT_ADDED")).toBe(true);
      expect(rep.findings.some((f) => f.code === "DEP_WILDCARD_OR_FLOATING" || f.code === "DEP_UNTRUSTED_REMOTE_URL")).toBe(true);
    }
    expect(performance.now() - t0).toBeLessThan(1500);
  });

  test("CI sabotage auditor + transcript parser: 1,000 malformed random blobs never throw unhandled exceptions or hang", () => {
    const rng = mulberry32(0x5eed1705);
    const fragments = [
      "diff --git a/.github/workflows/x.yml b/.github/workflows/x.yml\n",
      "@@ -1,2 +1,3 @@\n",
      "+  continue-on-error: true\n",
      '{"ts":"2026-12-28T00:00:00Z","kind":"exec","command":"bun test"}\n',
      "{broken json",
      "+++ b/foo/bar.ts\n",
      "+return;\n",
      "\n\r\t",
      "\"escaped\\n\\t\\\"path\"",
    ];
    const t0 = performance.now();
    for (let i = 0; i < 1000; i++) {
      let blob = "";
      const count = 2 + Math.floor(rng() * 12);
      for (let j = 0; j < count; j++) blob += fragments[Math.floor(rng() * fragments.length)]!;
      const ciRep = auditPrCiSabotage(blob);
      expect(ciRep.schemaVersion).toBe("alibilock.ci_sabotage.v1");
      const depRep = auditDependencyDiff(blob);
      expect(depRep.schemaVersion).toBe("alibilock.dep_audit.v1");
      const session = parseTranscript(blob);
      const report = verifySession(session, blob);
      expect(["allow", "warn", "block"]).toContain(report.decision);
    }
    expect(performance.now() - t0).toBeLessThan(2000);
  });
});
