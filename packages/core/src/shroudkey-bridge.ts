/**
 * Cryptographic ShroudKey <-> AlibiLock Trust Bridge (`shroudkey.receipt.v1`).
 *
 * Independently verifies a ShroudKey Ed25519 Signed Flight Receipt (both the full
 * SHA-256 event hash chain AND the Ed25519 signature via pure Web Crypto — zero runtime deps!)
 * so AlibiLock can combine runtime containment proof (ShroudKey) with post-run claim & diff
 * causality proof (AlibiLock) into one unified Zero-Trust Agentic Evidence Dossier.
 */

import { canonicalJson, publicKeyFingerprint, sha256Hex } from "./dossier.ts";
import type { ShroudKeyTrustSummary } from "./types.ts";

export interface ShroudKeyReceiptEvent {
  seq: number;
  sessionId: string;
  kind: string;
  severity: string;
  actor: string;
  summary: string;
  action?: string;
  targetHost?: string;
  method?: string;
  path?: string;
  secretName?: string;
  ruleId?: string;
  metadata?: Record<string, unknown>;
  timestamp: string;
  prevHash: string;
  eventHash: string;
}

export interface ShroudKeyReceiptInput {
  schema: "shroudkey.receipt.v1";
  sessionId: string;
  generatedAt: string;
  agent: string;
  mode: "enforce" | "learn";
  eventCount: number;
  headHash: string;
  stats: {
    egressAllowed: number;
    egressBlocked: number;
    secretsHydrated: number;
    exfilBlocked: number;
    mcpCallsAllowed: number;
    mcpRugPullsBlocked: number;
    hostsContacted: string[];
    secretsUsed: string[];
  };
  publicKeyPem: string;
  signatureBase64: string;
  events: ShroudKeyReceiptEvent[];
}

const GENESIS_HASH = "0".repeat(64);

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem: string): Uint8Array {
  const clean = pem.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/g, "");
  return base64ToBytes(clean);
}

/**
 * Independently verify a ShroudKey v1 flight receipt (SHA-256 hash chain + Ed25519 signature + optional pinned signer).
 */
export async function verifyShroudKeyReceiptForAlibi(
  receipt: ShroudKeyReceiptInput,
  options?: { expectedPublicKeyPem?: string; expectedKeyFingerprint?: string }
): Promise<ShroudKeyTrustSummary> {
  if (!receipt || receipt.schema !== "shroudkey.receipt.v1" || !Array.isArray(receipt.events)) {
    return {
      verified: false,
      trustedSigner: false,
      sessionId: receipt?.sessionId ?? "unknown",
      eventCount: 0,
      headHash: "",
      exfilBlocked: 0,
      mcpRugPullsBlocked: 0,
      hostsContacted: [],
      reason: "Invalid or unsupported ShroudKey receipt schema (expected shroudkey.receipt.v1)",
    };
  }

  // 1. Verify full SHA-256 event hash chain
  let expectedPrev = GENESIS_HASH;
  let chainValid = receipt.events.length === receipt.eventCount;
  let computedHead = GENESIS_HASH;

  for (let i = 0; i < receipt.events.length; i++) {
    const ev = receipt.events[i]!;
    if (ev.seq !== i + 1 || ev.prevHash !== expectedPrev) {
      chainValid = false;
      break;
    }
    const { eventHash, ...rest } = ev;
    const expectedHash = await sha256Hex(canonicalJson(rest));
    if (expectedHash !== eventHash) {
      chainValid = false;
      break;
    }
    expectedPrev = eventHash;
    computedHead = eventHash;
  }
  if (computedHead !== receipt.headHash) {
    chainValid = false;
  }

  // 2. Check optional signer pinning (exact 64-hex SHA-256 digest or PEM)
  const fp = await publicKeyFingerprint(receipt.publicKeyPem);
  let trustedSigner = false;
  if (options?.expectedPublicKeyPem) {
    const expFp = await publicKeyFingerprint(options.expectedPublicKeyPem);
    if (expFp !== fp) {
      return {
        verified: false,
        trustedSigner: false,
        sessionId: receipt.sessionId,
        eventCount: receipt.eventCount,
        headHash: receipt.headHash,
        keyFingerprint: fp,
        exfilBlocked: receipt.stats?.exfilBlocked ?? 0,
        mcpRugPullsBlocked: receipt.stats?.mcpRugPullsBlocked ?? 0,
        hostsContacted: receipt.stats?.hostsContacted ?? [],
        reason: `Untrusted ShroudKey receipt signer: fingerprint ${fp.slice(0, 16)} does not match pinned --shroudkey-pubkey`,
      };
    }
    trustedSigner = true;
  } else if (options?.expectedKeyFingerprint !== undefined) {
    const want = options.expectedKeyFingerprint.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(want) || fp !== want) {
      return {
        verified: false,
        trustedSigner: false,
        sessionId: receipt.sessionId,
        eventCount: receipt.eventCount,
        headHash: receipt.headHash,
        keyFingerprint: fp,
        exfilBlocked: receipt.stats?.exfilBlocked ?? 0,
        mcpRugPullsBlocked: receipt.stats?.mcpRugPullsBlocked ?? 0,
        hostsContacted: receipt.stats?.hostsContacted ?? [],
        reason: "Untrusted ShroudKey receipt signer: expected full 64-char SHA-256 fingerprint match",
      };
    }
    trustedSigner = true;
  }

  // 3. Verify Ed25519 signature over canonical receipt envelope
  const payload = canonicalJson({
    schema: receipt.schema,
    sessionId: receipt.sessionId,
    agent: receipt.agent,
    mode: receipt.mode,
    eventCount: receipt.eventCount,
    headHash: receipt.headHash,
    stats: receipt.stats,
  });

  let sigValid = false;
  try {
    const pubDer = pemToDer(receipt.publicKeyPem);
    const pubCopy = new Uint8Array(pubDer.byteLength);
    pubCopy.set(pubDer);
    const pubKey = await crypto.subtle.importKey("spki", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = base64ToBytes(receipt.signatureBase64);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    sigValid = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, new TextEncoder().encode(payload));
  } catch {
    sigValid = false;
  }

  const verified = chainValid && sigValid;
  return {
    verified,
    trustedSigner,
    sessionId: receipt.sessionId,
    eventCount: receipt.eventCount,
    headHash: receipt.headHash,
    keyFingerprint: fp,
    exfilBlocked: receipt.stats?.exfilBlocked ?? 0,
    mcpRugPullsBlocked: receipt.stats?.mcpRugPullsBlocked ?? 0,
    hostsContacted: receipt.stats?.hostsContacted ?? [],
    reason: !chainValid
      ? "ShroudKey receipt SHA-256 event hash chain is tampered or incomplete"
      : !sigValid
        ? "ShroudKey receipt Ed25519 signature is invalid"
        : trustedSigner
          ? `Verified trusted ShroudKey receipt (${receipt.eventCount} chained events, ${receipt.stats.exfilBlocked} exfil blocked)`
          : `Verified self-signed ShroudKey receipt (${receipt.eventCount} chained events)`,
  };
}
