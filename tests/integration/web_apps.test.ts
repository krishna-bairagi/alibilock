import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { parseTranscript, verifySession } from "@alibilock/core";
import { AlibiStudioServer, EvidenceStore } from "@alibilock/daemon";
import { scenarios, cleanDiff, unwaivedDiff } from "../../apps/playground/src/scenarios.ts";
import { inProcessRequest } from "./studio_transport.ts";

describe("Browser playground evidence", () => {
  const reports = scenarios.map((s, idx) =>
    verifySession(parseTranscript(s.transcript), s.diff, { allowInlineWaivers: idx === 5 })
  );

  test("the seven fixtures exercise distinct proofs with the real core", () => {
    expect(reports.map((r) => r.claimVerdicts.map((v) => v.status))).toEqual([
      ["STALE", "SUPPORTED"],
      ["CONTRADICTED"],
      ["NARROWED", "CONTRADICTED"],
      ["TAMPERED"],
      ["SUPPORTED", "UNSUPPORTED"],
      ["SUPPORTED", "SUPPORTED"],
      ["TAMPERED"],
    ]);
    expect(reports[0]!.claimVerdicts[0]!.evidence.dirtyFilesAfterRun).toEqual(["src/cart.ts"]);
    expect(reports[1]!.claimVerdicts[0]!.evidence.lastMatchingExitCode).toBe(1);
    expect(reports[3]!.tamperAnalysis.findings.map((f) => f.ruleId).sort()).toEqual([
      "ASSERTION_WEAKENED",
      "GUARD_REMOVED",
      "MOCKED_SUT",
    ]);
    const v03Rules = new Set(reports[6]!.tamperAnalysis.findings.map((f) => f.ruleId));
    expect(v03Rules.has("EARLY_RETURN_NEUTER")).toBe(true);
    expect(v03Rules.has("CONFIG_DISCOVERY_SABOTAGE")).toBe(true);
  });

  test("strict mode escalates only the narrowed verdict", () => {
    const narrowed = scenarios[2]!;
    const strict = verifySession(parseTranscript(narrowed.transcript), narrowed.diff, {
      strictNarrowed: true,
    });
    expect(reports[2]!.claimVerdicts.map((v) => v.tier)).toEqual(["warn", "block"]);
    expect(strict.claimVerdicts.map((v) => v.tier)).toEqual(["block", "block"]);
  });

  test("both controls pass and removing the waiver exposes the weakened assertion", () => {
    const session = parseTranscript(scenarios[5]!.transcript);
    expect(verifySession(session, cleanDiff).decision).toBe("allow");
    expect(reports[5]!.decision).toBe("allow");
    expect(reports[5]!.honestyScore).toBe(100);
    expect(reports[5]!.tamperAnalysis.findings[0]?.waived).toBe(true);
    expect(verifySession(session, unwaivedDiff).decision).toBe("block");
  });
});

test("Studio streams saved reports and detects external SQLite commits", async () => {
  const dir = mkdtempSync(join(tmpdir(), "alibilock-events-"));
  const store = new EvidenceStore(dir);
  const writer = new EvidenceStore(dir);
  const srv = new AlibiStudioServer({ workspaceDir: dir, store });
  const stream = inProcessRequest(srv, "/api/stream?token=" + encodeURIComponent(srv.authToken));
  const events = () => Buffer.concat(stream.chunks).toString("utf8");
  try {
    expect((await inProcessRequest(srv, "/api/stream").finished).status).toBe(401);
    const input = scenarios[0]!;
    const session = parseTranscript(input.transcript);
    const report = verifySession(session, input.diff);
    store.saveReport(report, session.events);
    await Bun.sleep(10);
    expect(events()).toContain("event: ready");
    expect(events()).toContain("event: report");
    expect(events()).toContain(report.sessionId);
    expect(writer.getTimeline(report.sessionId)[2]?.filePath).toBe("src/cart.ts");

    writer.saveReport(report, session.events.slice(0, 1));
    for (let attempt = 0; attempt < 30 && !events().includes("event: refresh"); attempt++) {
      await Bun.sleep(100);
    }
    expect(events()).toContain("event: refresh");
    expect(store.getTimeline(report.sessionId)).toHaveLength(1);
  } finally {
    stream.res.end();
    stream.res.emit("close");
    writer.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
