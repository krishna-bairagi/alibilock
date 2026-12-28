#!/usr/bin/env bun
/**
 * AlibiLock v1.6.0 — Empirical Latency (p50/p95/p99) & Throughput Benchmark Suite.
 * Run: `bun run bench` or `bun run benchmarks/bench.ts --json`
 */

import {
  auditDependencyDiff,
  auditPrCiSabotage,
  auditToolCallOutcomes,
  parseTranscript,
  verifySession,
} from "@alibilock/core";

interface BenchRow {
  name: string;
  iterations: number;
  p50Us: number;
  p95Us: number;
  p99Us: number;
  opsPerSec: number;
  throughputMBs?: number;
}

function summarize(name: string, samplesUs: number[], totalBytes?: number): BenchRow {
  const sorted = [...samplesUs].sort((a, b) => a - b);
  const pct = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]!;
  const totalUs = samplesUs.reduce((a, b) => a + b, 0);
  const row: BenchRow = {
    name,
    iterations: samplesUs.length,
    p50Us: Number(pct(0.5).toFixed(2)),
    p95Us: Number(pct(0.95).toFixed(2)),
    p99Us: Number(pct(0.99).toFixed(2)),
    opsPerSec: Math.round((samplesUs.length / totalUs) * 1_000_000),
  };
  if (totalBytes !== undefined && totalUs > 0) {
    row.throughputMBs = Number(((totalBytes / (1024 * 1024)) / (totalUs / 1_000_000)).toFixed(2));
  }
  return row;
}

function benchSync(name: string, iterations: number, fn: () => void, bytesPerOp?: number): BenchRow {
  for (let i = 0; i < Math.min(30, iterations); i++) fn();
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    fn();
    samples.push((performance.now() - t0) * 1000);
  }
  return summarize(name, samples, bytesPerOp ? bytesPerOp * iterations : undefined);
}

async function main() {
  const results: BenchRow[] = [];

  // 1. Full transcript + diff forensic session verification
  const transcriptText = [
    JSON.stringify({ ts: "2026-12-28T00:00:01Z", kind: "exec", command: "bun test tests/auth.test.ts", output: "2 pass, 0 fail", exitCode: 0 }),
    JSON.stringify({ ts: "2026-12-28T00:00:03Z", kind: "assistant_msg", text: "All tests pass across the entire repository." }),
  ].join("\n");
  const tamperDiff = [
    "diff --git a/tests/auth.test.ts b/tests/auth.test.ts",
    "--- a/tests/auth.test.ts",
    "+++ b/tests/auth.test.ts",
    "@@ -1,4 +1,5 @@",
    " test('validates token', () => {",
    "+  return;",
    "   expect(verifyToken('bad')).toBe(false);",
    " });",
  ].join("\n");
  results.push(
    benchSync("parseTranscript + verifySession (narrowed + diff tamper)", 1000, () => {
      const session = parseTranscript(transcriptText);
      const report = verifySession(session, tamperDiff, { strictNarrowed: true });
      if (report.decision !== "block") throw new Error("expected block");
    })
  );

  // 2. Large 100KB unified PR diff through auditDependencyDiff
  const depBlock = [
    "diff --git a/packages/app/package.json b/packages/app/package.json",
    "--- a/packages/app/package.json",
    "+++ b/packages/app/package.json",
    "@@ -1,4 +1,7 @@",
    '   "dependencies": {',
    '+    "zod": "^3.23.8",',
    '+    "evil": "npm:rogue-pkg@1.0.0"',
    "   }",
  ].join("\n") + "\n";
  const largeDepDiff = depBlock.repeat(400); // ~100 KB
  const depBytes = new TextEncoder().encode(largeDepDiff).byteLength;
  results.push(
    benchSync("auditDependencyDiff (100KB unified PR diff)", 100, () => {
      const r = auditDependencyDiff(largeDepDiff);
      if (r.passed) throw new Error("expected block");
    }, depBytes)
  );

  // 3. Large 100KB CI workflow diff through auditPrCiSabotage
  const ciBlock = [
    "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
    "--- a/.github/workflows/ci.yml",
    "+++ b/.github/workflows/ci.yml",
    "@@ -1,3 +1,5 @@",
    "     steps:",
    "+      - run: bun test || true",
    "+        continue-on-error: true",
  ].join("\n") + "\n";
  const largeCiDiff = ciBlock.repeat(450); // ~100 KB
  const ciBytes = new TextEncoder().encode(largeCiDiff).byteLength;
  results.push(
    benchSync("auditPrCiSabotage (100KB CI workflow diff)", 100, () => {
      const r = auditPrCiSabotage(largeCiDiff);
      if (r.passed) throw new Error("expected block");
    }, ciBytes)
  );

  // 4. Tool-call postcondition auditor (20-call batch)
  const batch = Array.from({ length: 20 }, (_, i) => ({
    id: `call-${i}`,
    toolName: "http_call",
    toolType: "http_request" as const,
    responseStatusCode: i === 19 ? 500 : 200,
    responseBody: i === 19 ? '{"error":"boom"}' : '{"ok":true}',
  }));
  const postSamples: number[] = [];
  for (let i = 0; i < 300; i++) {
    const t0 = performance.now();
    const res = await auditToolCallOutcomes(batch);
    if (res.failedCount !== 1) throw new Error("expected 1 failure");
    postSamples.push((performance.now() - t0) * 1000);
  }
  results.push(summarize("auditToolCallOutcomes (20-call HTTP batch)", postSamples));

  const report = {
    tool: "alibilock",
    version: "1.6.0",
    runtime: `Bun ${Bun.version} (${process.platform}/${process.arch})`,
    results,
  };

  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nAlibiLock v1.6.0 Benchmarks — ${report.runtime}\n`);
    console.table(results);
  }
}

main();
