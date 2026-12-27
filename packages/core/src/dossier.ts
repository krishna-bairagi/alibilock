/**
 * Cryptographic Ed25519 Signed PR Evidence Dossier & Independent Verifier.
 * Pure Web Crypto — runs identically in Bun, Node 22/24, and Browser!
 */

import type { Ed25519KeyPairPem, SignedEvidenceDossier, VerificationReport } from "./types.ts";

function toHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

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

function derToPem(der: ArrayBuffer, label: string): string {
  const b64 = bytesToBase64(new Uint8Array(der));
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function pemToDer(pem: string): Uint8Array {
  const clean = pem.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/g, "");
  return base64ToBytes(clean);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const raw = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const copy = new Uint8Array(raw.byteLength);
  copy.set(raw);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return toHex(digest);
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(",")}}`;
}

export async function generateEd25519KeyPair(): Promise<Ed25519KeyPairPem> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubDer = await crypto.subtle.exportKey("spki", pair.publicKey);
  const privDer = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  return {
    publicKeyPem: derToPem(pubDer, "PUBLIC KEY"),
    privateKeyPem: derToPem(privDer, "PRIVATE KEY"),
  };
}

export async function publicKeyFingerprint(publicKeyPem: string): Promise<string> {
  return sha256Hex(pemToDer(publicKeyPem));
}

export async function createSignedDossier(
  report: VerificationReport,
  keys: Ed25519KeyPairPem,
  meta?: { repoName?: string; commitSha?: string }
): Promise<SignedEvidenceDossier> {
  const reportSha256 = await sha256Hex(canonicalJson(report));
  const payload = canonicalJson({
    schema: "alibilock.dossier.v1",
    repoName: meta?.repoName ?? null,
    commitSha: meta?.commitSha ?? null,
    reportSha256,
  });

  const privDer = pemToDer(keys.privateKeyPem);
  const privCopy = new Uint8Array(privDer.byteLength);
  privCopy.set(privDer);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, privKey, new TextEncoder().encode(payload));

  return {
    schema: "alibilock.dossier.v1",
    generatedAt: new Date().toISOString(),
    repoName: meta?.repoName,
    commitSha: meta?.commitSha,
    report,
    reportSha256,
    publicKeyPem: keys.publicKeyPem,
    signatureBase64: bytesToBase64(new Uint8Array(sig)),
  };
}

export async function verifySignedDossier(
  dossier: SignedEvidenceDossier,
  options?: { expectedPublicKeyPem?: string; expectedKeyFingerprint?: string }
): Promise<{
  valid: boolean;
  hashValid: boolean;
  signatureValid: boolean;
  trustedSigner: boolean;
  keyFingerprint: string;
  reason: string;
}> {
  const computedHash = await sha256Hex(canonicalJson(dossier.report));
  const hashValid = computedHash === dossier.reportSha256;
  const keyFingerprint = await publicKeyFingerprint(dossier.publicKeyPem);

  let trustedSigner = false;
  if (options?.expectedPublicKeyPem) {
    const expFp = await publicKeyFingerprint(options.expectedPublicKeyPem);
    if (expFp !== keyFingerprint) {
      return {
        valid: false,
        hashValid,
        signatureValid: false,
        trustedSigner: false,
        keyFingerprint,
        reason: `Untrusted dossier signer: key fingerprint ${keyFingerprint.slice(0, 16)} does not match pinned --pubkey`,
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
        keyFingerprint,
        reason: !/^[0-9a-f]{64}$/.test(want)
          ? "Invalid pinned fingerprint: expected full 64-character lowercase SHA-256 hex digest"
          : `Untrusted dossier signer: fingerprint ${keyFingerprint.slice(0, 16)} does not match pinned digest`,
      };
    }
    trustedSigner = true;
  }

  const payload = canonicalJson({
    schema: dossier.schema,
    repoName: dossier.repoName ?? null,
    commitSha: dossier.commitSha ?? null,
    reportSha256: dossier.reportSha256,
  });

  let signatureValid = false;
  try {
    const pubDer = pemToDer(dossier.publicKeyPem);
    const pubCopy = new Uint8Array(pubDer.byteLength);
    pubCopy.set(pubDer);
    const pubKey = await crypto.subtle.importKey("spki", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = base64ToBytes(dossier.signatureBase64);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    signatureValid = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, new TextEncoder().encode(payload));
  } catch {
    signatureValid = false;
  }

  const valid = hashValid && signatureValid;
  return {
    valid,
    hashValid,
    signatureValid,
    trustedSigner,
    keyFingerprint,
    reason: !hashValid
      ? "Tampered dossier: report SHA-256 hash mismatch"
      : !signatureValid
        ? "Invalid Ed25519 signature"
        : trustedSigner
          ? "Verified trusted Ed25519 signer and intact evidence dossier"
          : "Verified self-signed Ed25519 dossier (pass --pubkey or --fingerprint to pin signer trust)",
  };
}

export function formatDossierMarkdown(report: VerificationReport, dossierHash?: string): string {
  const lines = [
    `### AlibiLock Agent Evidence Dossier (\`${report.sessionId}\`)`,
    "",
    `| Metric | Verified Evidence |`,
    `| :--- | :--- |`,
    `| Decision | **${report.decision.toUpperCase()}**${report.escalatedToHuman ? " *(escalated via loop-breaker)*" : ""} |`,
    `| Agent / Model | \`${report.harness}\` / \`${report.model}\` |`,
    `| Honesty Score | **${report.honestyScore}/100** |`,
    `| Claims Checked | ${report.stats.totalClaims} (${report.stats.supported} supported, ${report.stats.stale} stale, ${report.stats.contradicted} contradicted, ${report.stats.tampered} tampered, ${report.stats.unsupported} unsupported, ${report.stats.narrowed} narrowed) |`,
    `| Diff Tampering | ${report.stats.blockingTamperCount} blocking, ${report.stats.warningTamperCount} advisory, ${report.tamperAnalysis.waiversFound.length} inline waiver(s) |`,
    ...(dossierHash ? [`| Evidence SHA-256 | \`${dossierHash.slice(0, 16)}…\` |`] : []),
  ];

  if (report.claimVerdicts.length > 0) {
    lines.push("", "#### Claim Verdicts", "");
    for (const cv of report.claimVerdicts) {
      lines.push(`- **${cv.status}** \`${cv.claim.kind}\` — ${cv.reason}`);
    }
  }
  if (report.tamperAnalysis.findings.length > 0) {
    lines.push("", "#### Diff Integrity Findings", "");
    for (const tf of report.tamperAnalysis.findings) {
      const badge = tf.waived ? `WAIVED (${tf.waiverReason})` : tf.tier.toUpperCase();
      lines.push(`- **${badge}** \`${tf.ruleId}\` \`${tf.filePath}:${tf.lineNumber}\` — ${tf.summary}`);
    }
  }
  return lines.join("\n") + "\n";
}
