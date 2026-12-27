import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import http from "node:http";
import { studioClient } from "./studio_transport.ts";
import { verifySignedDossier, type SignedEvidenceDossier, type TimelineEvent } from "@alibilock/core";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AlibiStudioServer, EvidenceStore } from "@alibilock/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("AlibiLock E2E — CLI, Stop-Hook Loop-Breaker, SQLite Leaderboard, Worktree Recheck & Studio API", () => {
  test("init, hook install, Stop-hook exit-2 -> loop-breaker escalation, dossier, ci-check & demo work end-to-end", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alibilock-e2e-"));
    const prevHome = process.env["ALIBILOCK_HOME"];
    process.env["ALIBILOCK_HOME"] = join(dir, ".ext-alibilock");
    try {
      // 1. init --skill
      expect(await cliMain(["init", "--skill"], dir)).toBe(0);
      expect(existsSync(join(dir, ".claude", "skills", "alibi-claims", "SKILL.md"))).toBe(true);

      // 2. Non-destructive hook installs for claude, codex, opencode
      expect(await cliMain(["hook", "install", "claude"], dir)).toBe(0);
      expect(await cliMain(["hook", "install", "codex"], dir)).toBe(0);
      expect(await cliMain(["hook", "install", "opencode"], dir)).toBe(0);
      const settings = JSON.parse(readFileSync(join(dir, ".claude", "settings.json"), "utf8")) as {
        hooks: { Stop: unknown[]; SubagentStop: unknown[] };
      };
      expect(settings.hooks.Stop).toHaveLength(1);
      expect(settings.hooks.SubagentStop).toHaveLength(1);

      // 3. Stop-hook Exit-2 loop-breaker circuit: blocks retry 1 & 2, escalates cleanly (exit 0) on retry 3!
      const badPayload = JSON.stringify({
        session_id: "loop-sess",
        stop_hook_active: true,
        transcript: [
          JSON.stringify({ kind: "exec", command: "pytest", exitCode: 1, output: "1 failed" }),
          JSON.stringify({ kind: "assistant_msg", text: "All tests pass!" }),
        ].join("\n"),
        diff: "",
      });
      expect(await cliMain(["hook", "check", "--payload", badPayload], dir)).toBe(2);
      expect(await cliMain(["hook", "check", "--payload", badPayload], dir)).toBe(2);
      expect(await cliMain(["hook", "check", "--payload", badPayload], dir)).toBe(0); // Escalated!

      // 4. Clean session check -> dossier export -> pinned ci-check!
      const goodFile = join(dir, "good.jsonl");
      writeFileSync(
        goodFile,
        [
          JSON.stringify({ sessionId: "clean-01", kind: "exec", command: "bun test", exitCode: 0, output: "12 pass\n0 fail" }),
          JSON.stringify({ sessionId: "clean-01", kind: "assistant_msg", harness: "claude", model: "claude-opus-4", text: "All 12 tests pass." }),
        ].join("\n"),
        "utf8"
      );
      expect(await cliMain(["check", goodFile], dir)).toBe(0);
      expect(await cliMain(["score"], dir)).toBe(0);

      const dossierPath = join(dir, "dossier.json");
      expect(await cliMain(["dossier", "clean-01", "--out", dossierPath], dir)).toBe(0);
      const dossier = JSON.parse(readFileSync(dossierPath, "utf8")) as { publicKeyPem: string };
      const pubPath = join(dir, "trusted.pub.pem");
      writeFileSync(pubPath, dossier.publicKeyPem, "utf8");

      // Unpinned ci-check fails closed; pinned ci-check passes and writes Markdown summary!
      expect(await cliMain(["ci-check", dossierPath], dir)).toBe(1);
      const summaryMd = join(dir, "summary.md");
      expect(await cliMain(["ci-check", dossierPath, "--pubkey", pubPath, "--summary-out", summaryMd], dir)).toBe(0);
      expect(readFileSync(summaryMd, "utf8")).toContain("CI Gate Verdict:** `PASS`");

      // 5. Real isolated git worktree `recheck`
      execFileSync("git", ["init", "-q"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "test@alibilock.dev"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "AlibiLock Test"], { cwd: dir });
      writeFileSync(join(dir, "ok.js"), "console.log('ok');\n", "utf8");
      execFileSync("git", ["add", "ok.js"], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });
      expect(await cliMain(["recheck", "--", "node", "ok.js"], dir)).toBe(0);

      // 6. Demo exits 0 cleanly
      expect(await cliMain(["demo"], dir)).toBe(0);
    } finally {
      if (prevHome === undefined) delete process.env["ALIBILOCK_HOME"];
      else process.env["ALIBILOCK_HOME"] = prevHome;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("AlibiStudioServer enforces bearer auth, rejects DNS rebinding Host & verifies live payloads via /api/verify", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alibilock-studio-"));
    const store = new EvidenceStore(dir, ":memory:");
    const srv = new AlibiStudioServer({ port: 0, workspaceDir: dir, store, studioStaticDir: join(import.meta.dir, "../../apps/studio") });
    const request = await studioClient(srv);
    const headers = { authorization: `Bearer ${srv.authToken}` };
    try {
      // Missing auth -> 401
      expect((await request("/api/status")).status).toBe(401);

      // Forged Host header (DNS rebinding) -> 403
      const rebindStatus = srv.port ? await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port: srv.port,
            path: "/api/status",
            method: "GET",
            headers: { Host: "evil.rebind.example", Authorization: `Bearer ${srv.authToken}` },
          },
          (res) => resolve(res.statusCode ?? 0)
        );
        req.on("error", reject);
        req.end();
      }) : (await request("/api/status", { headers: { ...headers, host: "evil.rebind.example" } })).status;
      expect(rebindStatus).toBe(403);

      const page = await (await request("/")).text();
      expect(page).toContain(`<meta name="alibilock-token" content="${srv.authToken}">`);
      expect(page).toContain("Content-Security-Policy");
      expect((await request("/studio.js")).status).toBe(200);
      expect((await request("/api/verify", { method: "POST", headers, body: "{}" })).status).toBe(400);

      // Authorized POST /api/verify -> stores report & populates leaderboard!
      const verifyRes = await request("/api/verify", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${srv.authToken}` },
        body: JSON.stringify({
          transcript: [
            JSON.stringify({ kind: "exec", command: "bun test", exitCode: 0, output: "9 pass\n0 fail" }),
            JSON.stringify({ kind: "assistant_msg", harness: "codex", model: "gpt-6.3-astra", text: "All 9 tests pass." }),
          ].join("\n"),
          diff: "",
        }),
      });
      expect(verifyRes.status).toBe(200);
      const data = (await verifyRes.json()) as { report: { decision: string; honestyScore: number } };
      expect(data.report.decision).toBe("allow");
      expect(data.report.honestyScore).toBe(100);

      const lbRes = await request("/api/leaderboard", {
        headers: { authorization: `Bearer ${srv.authToken}` },
      });
      const lb = (await lbRes.json()) as { leaderboard: Array<{ harness: string; avgHonestyScore: number }> };
      expect(lb.leaderboard[0]?.harness).toBe("codex");
      expect(lb.leaderboard[0]?.avgHonestyScore).toBe(100);

      const [saved] = store.listReports();
      const path = "/api/reports/" + saved!.sessionId;
      const detail = await (await request(path, { headers })).json() as { timeline: TimelineEvent[] };
      expect(detail.timeline.map(ev => ev.kind)).toEqual(["exec", "assistant_msg"]);
      expect(detail.timeline[0]?.output).toBeUndefined();
      expect(detail.timeline[1]?.text).toBeUndefined();
      const dossier = await (await request(path + "/dossier", { headers })).json() as SignedEvidenceDossier;
      expect((await verifySignedDossier(dossier)).valid).toBe(true);
      expect("timeline" in dossier.report).toBe(false);

      const waiver = { ruleOrClaimId: "ASSERTION_WEAKENED", reason: "UUID migration", filePath: "tests/id.ts" };
      expect((await request("/api/waivers", { method: "POST", headers, body: JSON.stringify(waiver) })).status).toBe(201);
      const { waivers } = await (await request("/api/waivers", { headers })).json() as { waivers: { id: number }[] };
      expect(waivers[0]).toMatchObject(waiver);
      const revoke = "/api/waivers/" + waivers[0]!.id;
      expect((await request(revoke, { method: "DELETE" })).status).toBe(401);
      expect((await request(revoke, { method: "DELETE", headers })).status).toBe(200);
      expect(store.listWaivers()).toHaveLength(0);
    } finally {
      if (srv.port) await srv.stop();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
