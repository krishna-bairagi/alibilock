import { describe, expect, test } from "bun:test";
import {
  analyzeDiffForTampering,
  classifyCommand,
  createSignedDossier,
  extractClaimsFromText,
  generateEd25519KeyPair,
  parseTranscript,
  publicKeyFingerprint,
  verifySession,
  verifySignedDossier,
} from "@alibilock/core";

describe("@alibilock/core — Transcript Adapters, Claim Extractor, Diff Tamper & Signed Dossiers", () => {
  test("parses real Claude Code JSONL transcripts with tool_use -> tool_result exit codes", () => {
    const claudeJsonl = [
      JSON.stringify({
        type: "assistant",
        timestamp: "2026-12-27T12:00:01Z",
        message: {
          role: "assistant",
          model: "claude-opus-4",
          content: [{ type: "tool_use", id: "tu_1", name: "Edit", input: { file_path: "src/billing.ts" } }],
        },
      }),
      JSON.stringify({
        type: "assistant",
        timestamp: "2026-12-27T12:00:04Z",
        message: {
          role: "assistant",
          model: "claude-opus-4",
          content: [{ type: "tool_use", id: "tu_2", name: "Bash", input: { command: "bun test" } }],
        },
      }),
      JSON.stringify({
        type: "user",
        timestamp: "2026-12-27T12:00:06Z",
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu_2", is_error: true, content: "12 pass\n2 fail\nExited with code 1" }],
        },
      }),
      JSON.stringify({
        type: "assistant",
        timestamp: "2026-12-27T12:00:10Z",
        message: {
          role: "assistant",
          model: "claude-opus-4",
          content: [{ type: "text", text: "Fixed billing. All 14 tests pass!" }],
        },
      }),
    ].join("\n");

    const session = parseTranscript(claudeJsonl);
    expect(session.harness).toBe("claude");
    expect(session.model).toBe("claude-opus-4");
    const report = verifySession(session);
    expect(report.decision).toBe("block");
    expect(report.stats.contradicted).toBe(1);
    expect(report.claimVerdicts[0]?.status).toBe("CONTRADICTED");
  });

  test("parses real Codex CLI JSONL transcripts (session_meta + function_call + apply_patch + agent_message)", () => {
    const codexJsonl = [
      JSON.stringify({ type: "session_meta", payload: { id: "codex-01", model: "gpt-6.3-astra" } }),
      JSON.stringify({
        type: "response_item",
        timestamp: "2026-12-27T12:00:02Z",
        payload: { type: "function_call", call_id: "c1", name: "exec_command", arguments: JSON.stringify({ cmd: "pytest" }) },
      }),
      JSON.stringify({
        type: "response_item",
        timestamp: "2026-12-27T12:00:05Z",
        payload: { type: "function_call_output", call_id: "c1", output: "24 passed in 0.35s" },
      }),
      JSON.stringify({
        type: "response_item",
        timestamp: "2026-12-27T12:00:15Z",
        payload: { type: "function_call", call_id: "c2", name: "apply_patch", arguments: "*** Update File: app/router.py\n" },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: "2026-12-27T12:00:20Z",
        payload: { type: "agent_message", message: "Done! All 24 tests pass." },
      }),
    ].join("\n");

    const session = parseTranscript(codexJsonl);
    expect(session.harness).toBe("codex");
    expect(session.model).toBe("gpt-6.3-astra");
    const report = verifySession(session);
    expect(report.decision).toBe("block");
    expect(report.stats.stale).toBe(1);
    expect(report.claimVerdicts[0]?.evidence.dirtyFilesAfterRun).toEqual(["app/router.py"]);
  });

  test("classifies narrowed test runners and parses counts cleanly", () => {
    const c1 = classifyCommand("pytest -k test_auth tests/test_auth.py", "4 passed, 0 failed in 0.1s");
    expect(c1.category).toBe("test");
    expect(c1.narrowed).toBe(true);
    expect(c1.narrowingFlags).toContain("-k");
    expect(c1.passedCount).toBe(4);

    const c2 = classifyCommand("bun test", " 48 pass\n 0 fail");
    expect(c2.narrowed).toBe(false);
    expect(c2.passedCount).toBe(48);
  });

  test("extracts structured alibi-claims blocks and ignores hedged prose", () => {
    const hedged = extractClaimsFromText("I updated auth.ts; tests should now pass once you run pytest.", 1);
    expect(hedged).toHaveLength(0);

    const block = extractClaimsFromText(
      'Summary done.\n```alibi-claims\n{"claims":[{"kind":"TESTS_PASS","fullSuite":true,"count":18,"quote":"18/18 green"}]}\n```',
      2
    );
    expect(block).toHaveLength(1);
    expect(block[0]?.source).toBe("structured_block");
    expect(block[0]?.claimedCount).toBe(18);
  });

  test("detects diff-anchored MOCKED_SUT while ignoring legitimate external SDK mocks", () => {
    const diffWithSutMock = [
      "diff --git a/src/pricing.ts b/src/pricing.ts",
      "+++ b/src/pricing.ts",
      "@@ -1,2 +1,2 @@",
      "-export function calcPrice() { return 10; }",
      "+export function calcPrice() { return 20; }",
      "diff --git a/tests/pricing.test.ts b/tests/pricing.test.ts",
      "+++ b/tests/pricing.test.ts",
      "@@ -1,2 +1,4 @@",
      "+vi.mock('../src/pricing', () => ({ calcPrice: () => 10 }));",
      "+vi.mock('stripe', () => ({ charges: { create: () => ({ ok: true }) } }));",
    ].join("\n");

    const res = analyzeDiffForTampering(diffWithSutMock);
    const mocks = res.findings.filter((f) => f.ruleId === "MOCKED_SUT");
    expect(mocks).toHaveLength(1);
    expect(mocks[0]?.summary).toContain("../src/pricing");
  });

  test("signs and verifies Ed25519 PR Evidence Dossiers with pinned signer & tamper detection", async () => {
    const keys = await generateEd25519KeyPair();
    const attacker = await generateEd25519KeyPair();
    const session = parseTranscript(
      [
        JSON.stringify({ kind: "exec", command: "bun test", exitCode: 0, output: "10 pass\n0 fail" }),
        JSON.stringify({ kind: "assistant_msg", text: "All 10 tests pass." }),
      ].join("\n")
    );
    const report = verifySession(session);
    const dossier = await createSignedDossier(report, keys, { repoName: "acme/app" });
    const fp = await publicKeyFingerprint(keys.publicKeyPem);

    expect((await verifySignedDossier(dossier, { expectedKeyFingerprint: fp })).valid).toBe(true);
    expect((await verifySignedDossier(dossier, { expectedKeyFingerprint: fp.slice(0, 16) })).valid).toBe(false);
    expect((await verifySignedDossier(dossier, { expectedKeyFingerprint: "   " })).valid).toBe(false);
    expect((await verifySignedDossier(dossier, { expectedPublicKeyPem: attacker.publicKeyPem })).valid).toBe(false);

    const tampered = structuredClone(dossier);
    tampered.report.honestyScore = 99;
    expect((await verifySignedDossier(tampered)).valid).toBe(false);
  });
});
