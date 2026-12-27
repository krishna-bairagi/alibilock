/**
 * AlibiLock v0.2.0 Feature Suite:
 *   1. Cryptographic ShroudKey <-> AlibiLock Trust Bridge (real Ed25519 receipt sign -> verify -> tamper reject!)
 *   2. Live TranscriptWatcher -> SQLite EvidenceStore incremental polling
 *   3. SARIF 2.1.0 Code Scanning output validation
 *   4. `alibilock doctor` 7-point host/workspace diagnostics
 *   5. Shell-edit staleness detection (`sed -i` / `cat > file` after green test run -> STALE!)
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalJson,
  formatSarifReport,
  generateEd25519KeyPair,
  parseTranscript,
  sha256Hex,
  verifySession,
  verifyShroudKeyReceiptForAlibi,
  type ShroudKeyReceiptInput,
} from "@alibilock/core";
import { EvidenceStore, TranscriptWatcher } from "@alibilock/daemon";
import { runAlibiDoctor } from "../../packages/cli/src/doctor.ts";
import { main as cliMain } from "../../packages/cli/src/index.ts";

async function buildSignedShroudKeyReceipt(exfilBlocked = 0): Promise<{
  receipt: ShroudKeyReceiptInput;
  publicKeyPem: string;
}> {
  const keys = await generateEd25519KeyPair();
  const baseEv = {
    seq: 1,
    sessionId: "sk_bridge_01",
    kind: exfilBlocked > 0 ? "secret_exfil_blocked" : "egress_allowed",
    severity: exfilBlocked > 0 ? "critical" : "info",
    actor: "claude",
    summary: exfilBlocked > 0 ? "Blocked Base64 exfil" : "Allowed api.anthropic.com",
    timestamp: "2026-12-27T12:00:02Z",
    prevHash: "0".repeat(64),
  };
  const eventHash = await sha256Hex(canonicalJson(baseEv));
  const stats = {
    egressAllowed: exfilBlocked > 0 ? 0 : 1,
    egressBlocked: exfilBlocked,
    secretsHydrated: 1,
    exfilBlocked,
    mcpCallsAllowed: 0,
    mcpRugPullsBlocked: 0,
    hostsContacted: ["api.anthropic.com"],
    secretsUsed: ["ANTHROPIC_API_KEY"],
  };
  const payload = canonicalJson({
    schema: "shroudkey.receipt.v1",
    sessionId: "sk_bridge_01",
    agent: "claude",
    mode: "enforce",
    eventCount: 1,
    headHash: eventHash,
    stats,
  });
  const privClean = keys.privateKeyPem.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/g, "");
  const privBytes = Uint8Array.from(atob(privClean), (c) => c.charCodeAt(0));
  const privKey = await crypto.subtle.importKey("pkcs8", privBytes, { name: "Ed25519" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, new TextEncoder().encode(payload)));
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]!);

  return {
    publicKeyPem: keys.publicKeyPem,
    receipt: {
      schema: "shroudkey.receipt.v1",
      sessionId: "sk_bridge_01",
      generatedAt: "2026-12-27T12:00:05Z",
      agent: "claude",
      mode: "enforce",
      eventCount: 1,
      headHash: eventHash,
      stats,
      publicKeyPem: keys.publicKeyPem,
      signatureBase64: btoa(bin),
      events: [{ ...baseEv, eventHash }],
    },
  };
}

describe("AlibiLock v0.2.0 — ShroudKey Bridge, Watcher, SARIF 2.1.0, Doctor & Shell-Edit Staleness", () => {
  test("Cryptographic ShroudKey <-> AlibiLock Bridge verifies valid pinned receipts & rejects tampered chains", async () => {
    const { receipt, publicKeyPem } = await buildSignedShroudKeyReceipt(0);
    const ok = await verifyShroudKeyReceiptForAlibi(receipt, { expectedPublicKeyPem: publicKeyPem });
    expect(ok.verified).toBe(true);
    expect(ok.trustedSigner).toBe(true);

    // Tampering 1 byte of an event summary breaks SHA-256 chain!
    const tampered = structuredClone(receipt);
    tampered.events[0]!.summary = "TAMPERED";
    const bad = await verifyShroudKeyReceiptForAlibi(tampered, { expectedPublicKeyPem: publicKeyPem });
    expect(bad.verified).toBe(false);

    // Merging invalid ShroudKey receipt into verifySession blocks the dossier!
    const cleanSess = parseTranscript(
      [
        JSON.stringify({ kind: "exec", command: "bun test", exitCode: 0, output: "10 pass\n0 fail" }),
        JSON.stringify({ kind: "assistant_msg", text: "All 10 tests pass." }),
      ].join("\n")
    );
    expect(verifySession(cleanSess, "", { shroudkeyTrust: ok }).decision).toBe("allow");
    expect(verifySession(cleanSess, "", { shroudkeyTrust: bad }).decision).toBe("block");
  });

  test("Shell-edit staleness catches `sed -i` & `cat > src/app.ts` after last green test run", () => {
    const sess = parseTranscript(
      [
        JSON.stringify({ kind: "exec", timestamp: "2026-12-27T12:00:00Z", command: "bun test", exitCode: 0, output: "14 pass\n0 fail" }),
        JSON.stringify({ kind: "exec", timestamp: "2026-12-27T12:00:09Z", command: "sed -i '' 's/401/200/' src/auth.ts", exitCode: 0, output: "" }),
        JSON.stringify({ kind: "assistant_msg", timestamp: "2026-12-27T12:00:15Z", text: "All 14 tests pass." }),
      ].join("\n")
    );
    const rep = verifySession(sess);
    expect(rep.decision).toBe("block");
    expect(rep.stats.stale).toBe(1);
    expect(rep.claimVerdicts[0]?.evidence.dirtyFilesAfterRun?.[0]).toContain("sed -i");
  });

  test("SARIF 2.1.0 exporter, live TranscriptWatcher & `alibilock doctor` work end-to-end", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alibilock-v020-"));
    const prevHome = process.env["ALIBILOCK_HOME"];
    process.env["ALIBILOCK_HOME"] = join(dir, ".ext-home");
    try {
      // 1. Live TranscriptWatcher scans a custom directory & persists to SQLite WAL
      const tDir = join(dir, "transcripts");
      const { mkdirSync } = await import("node:fs");
      mkdirSync(tDir, { recursive: true });
      const tFile = join(tDir, "sess1.jsonl");
      writeFileSync(
        tFile,
        [
          JSON.stringify({ sessionId: "watch-01", kind: "exec", command: "pytest", exitCode: 1, output: "1 failed" }),
          JSON.stringify({ sessionId: "watch-01", kind: "assistant_msg", text: "All tests pass." }),
        ].join("\n"),
        "utf8"
      );

      const store = new EvidenceStore(join(dir, ".store"));
      const watcher = new TranscriptWatcher({ workspaceDir: dir, store, customDir: tDir });
      const firstPass = watcher.scanOnce();
      expect(firstPass).toHaveLength(1);
      expect(firstPass[0]?.report.decision).toBe("block");
      // Second pass without mtime/size change skips redundant work!
      expect(watcher.scanOnce()).toHaveLength(0);

      // 2. SARIF 2.1.0 schema check
      const sarif = formatSarifReport(firstPass[0]!.report);
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0]?.tool.driver.name).toBe("AlibiLock");
      expect(sarif.runs[0]?.results.length).toBeGreaterThanOrEqual(1);
      expect(sarif.runs[0]?.results[0]?.ruleId).toBe("ALIBILOCK.CLAIM_CONTRADICTED");
      store.close();

      // 3. `alibilock doctor` + `alibilock check --sarif --shroudkey-receipt` CLI smoke
      const { receipt, publicKeyPem } = await buildSignedShroudKeyReceipt(0);
      const skFile = join(dir, "sk-receipt.json");
      const skPub = join(dir, "sk-pub.pem");
      writeFileSync(skFile, JSON.stringify(receipt), "utf8");
      writeFileSync(skPub, publicKeyPem, "utf8");
      expect(await cliMain(["check", tFile, "--shroudkey-receipt", skFile, "--shroudkey-pubkey", skPub, "--sarif"], dir)).toBe(1);

      const doc = runAlibiDoctor(dir);
      expect(doc.checks).toHaveLength(7);
      expect(await cliMain(["doctor", "--json"], dir)).toBe(0);
    } finally {
      if (prevHome === undefined) delete process.env["ALIBILOCK_HOME"];
      else process.env["ALIBILOCK_HOME"] = prevHome;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
