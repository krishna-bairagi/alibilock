/**
 * Cryptographic Ed25519 Live Execution Proof Receipt & Working-Tree Merkle Root.
 * Pure Web Crypto — runs identically in Bun, Node 22/24, and Browser!
 *
 * Binds exact command execution (`command`, `exitCode`, `stdoutSha256`, `stderrSha256`,
 * `parsedCmd`) to deterministic working-tree Merkle roots BEFORE and AFTER execution,
 * proving mathematically that tests ran against the exact tree without mid-run tampering.
 */

import { canonicalJson, publicKeyFingerprint, sha256Hex } from "./dossier.ts";
import type {
  Ed25519KeyPairPem,
  LiveExecutionProofPayload,
  LiveProofVerificationResult,
  SignedLiveExecutionProof,
  WorkspaceMerkleEntry,
} from "./types.ts";

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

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
 * Deterministic SHA-256 Merkle root over sorted `(path, sha256, bytes)` entries.
 * Empty workspace deterministically hashes to SHA-256("alibilock.merkle.empty.v1").
 */
export async function computeMerkleRootFromEntries(entries: WorkspaceMerkleEntry[]): Promise<string> {
  const sorted = [...entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  if (sorted.length === 0) {
    return sha256Hex("alibilock.merkle.empty.v1");
  }
  let level: string[] = [];
  for (const e of sorted) {
    level.push(await sha256Hex(`leaf:${e.path}\0${e.sha256}\0${e.bytes}`));
  }
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(await sha256Hex(`node:${left}:${right}`));
    }
    level = next;
  }
  return level[0]!;
}

/** Compute sorted list of paths whose hash or existence changed between before & after snapshots. */
export function diffMerkleEntries(
  before: WorkspaceMerkleEntry[],
  after: WorkspaceMerkleEntry[]
): string[] {
  const bMap = new Map(before.map((e) => [e.path, e.sha256]));
  const aMap = new Map(after.map((e) => [e.path, e.sha256]));
  const changed = new Set<string>();
  for (const [p, h] of bMap) {
    if (aMap.get(p) !== h) changed.add(p);
  }
  for (const [p, h] of aMap) {
    if (bMap.get(p) !== h) changed.add(p);
  }
  return Array.from(changed).sort();
}

export async function signLiveExecutionProof(
  payload: LiveExecutionProofPayload,
  keys: Ed25519KeyPairPem
): Promise<SignedLiveExecutionProof> {
  const payloadSha256 = await sha256Hex(canonicalJson(payload));
  const signingEnvelope = canonicalJson({
    domain: "alibilock.live_proof.v1",
    payloadSha256,
  });

  const privDer = pemToDer(keys.privateKeyPem);
  const privCopy = new Uint8Array(privDer.byteLength);
  privCopy.set(privDer);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, privKey, new TextEncoder().encode(signingEnvelope));

  return {
    schema: "alibilock.live_proof.v1",
    payload,
    payloadSha256,
    publicKeyPem: keys.publicKeyPem,
    signatureBase64: bytesToBase64(new Uint8Array(sig)),
  };
}

export async function verifyLiveExecutionProof(
  proof: SignedLiveExecutionProof,
  options?: {
    expectedPublicKeyPem?: string;
    expectedKeyFingerprint?: string;
    expectedCommitSha?: string;
    expectedMerkleRoot?: string;
    requireCleanTree?: boolean;
    requireZeroExit?: boolean;
  }
): Promise<LiveProofVerificationResult> {
  const computedHash = await sha256Hex(canonicalJson(proof.payload));
  const hashValid = computedHash === proof.payloadSha256;
  const keyFingerprint = await publicKeyFingerprint(proof.publicKeyPem);

  let trustedSigner = false;
  if (options?.expectedPublicKeyPem) {
    const expFp = await publicKeyFingerprint(options.expectedPublicKeyPem);
    if (expFp !== keyFingerprint) {
      return {
        valid: false,
        hashValid,
        signatureValid: false,
        trustedSigner: false,
        cleanTreeOk: false,
        commitOk: false,
        exitCodeOk: false,
        keyFingerprint,
        reason: `Untrusted proof signer: fingerprint ${keyFingerprint.slice(0, 16)} does not match pinned --pubkey`,
      };
    }
    trustedSigner = true;
  } else if (options?.expectedKeyFingerprint !== undefined) {
    const want = options.expectedKeyFingerprint.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(want) || keyFingerprint !== want) {
      return {
        valid: false,
        hashValid,
        signatureValid: false,
        trustedSigner: false,
        cleanTreeOk: false,
        commitOk: false,
        exitCodeOk: false,
        keyFingerprint,
        reason: !/^[0-9a-f]{64}$/.test(want)
          ? "Invalid pinned fingerprint: expected full 64-character lowercase SHA-256 hex digest"
          : `Untrusted proof signer: fingerprint ${keyFingerprint.slice(0, 16)} does not match pinned digest`,
      };
    }
    trustedSigner = true;
  }

  const signingEnvelope = canonicalJson({
    domain: "alibilock.live_proof.v1",
    payloadSha256: proof.payloadSha256,
  });

  let signatureValid = false;
  try {
    const pubDer = pemToDer(proof.publicKeyPem);
    const pubCopy = new Uint8Array(pubDer.byteLength);
    pubCopy.set(pubDer);
    const pubKey = await crypto.subtle.importKey("spki", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = base64ToBytes(proof.signatureBase64);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    signatureValid = await crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      sigCopy,
      new TextEncoder().encode(signingEnvelope)
    );
  } catch {
    signatureValid = false;
  }

  const commitOk =
    !options?.expectedCommitSha || proof.payload.commitSha === options.expectedCommitSha;
  const merkleOk =
    !options?.expectedMerkleRoot || proof.payload.merkleRootAfter === options.expectedMerkleRoot;
  const cleanTreeOk =
    (!options?.requireCleanTree || !proof.payload.workspaceMutatedDuringRun) && merkleOk;
  const exitCodeOk = !options?.requireZeroExit || proof.payload.exitCode === 0;

  const valid = hashValid && signatureValid && commitOk && cleanTreeOk && exitCodeOk;
  const reason = !hashValid
    ? "Tampered live execution proof: payload SHA-256 hash mismatch"
    : !signatureValid
      ? "Invalid Ed25519 live proof signature"
      : !commitOk
        ? `Commit mismatch: proof commitSha (${proof.payload.commitSha ?? "none"}) !== expected (${options?.expectedCommitSha})`
        : !merkleOk
          ? `Workspace Merkle root mismatch: tree modified after proof capture (${proof.payload.merkleRootAfter.slice(0, 16)} !== ${options?.expectedMerkleRoot?.slice(0, 16)})`
          : !cleanTreeOk
            ? `Workspace mutated during test execution (${proof.payload.mutatedFilesDuringRun.join(", ")})`
            : !exitCodeOk
              ? `Command exited non-zero (exit=${proof.payload.exitCode})`
              : trustedSigner
                ? "Verified trusted Ed25519 live execution proof and intact workspace Merkle root"
                : "Verified self-signed Ed25519 live execution proof";

  return {
    valid,
    hashValid,
    signatureValid,
    trustedSigner,
    cleanTreeOk,
    commitOk,
    exitCodeOk,
    keyFingerprint,
    reason,
  };
}
