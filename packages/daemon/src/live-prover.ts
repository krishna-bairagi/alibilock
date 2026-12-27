/**
 * Live Subprocess Execution Causality Prover.
 *
 * Snapshots a deterministic SHA-256 Merkle root of workspace files BEFORE and AFTER
 * spawning a real command (`shell: false`, zero shell injection), binds `git HEAD`,
 * exact `exitCode`, `stdoutSha256`, `stderrSha256`, and parsed test-runner counts,
 * and signs an offline-verifiable Ed25519 `alibilock.live_proof.v1` receipt.
 */

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import {
  classifyCommand,
  computeMerkleRootFromEntries,
  diffMerkleEntries,
  sha256Hex,
  signLiveExecutionProof,
  type Ed25519KeyPairPem,
  type LiveExecutionProofPayload,
  type SignedLiveExecutionProof,
  type WorkspaceMerkleEntry,
} from "@alibilock/core";
import { getGitCommitSha } from "./discovery.ts";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  ".next",
  ".turbo",
  ".cache",
  "__pycache__",
  ".venv",
  "venv",
  "target",
  ".alibilock",
]);

const MAX_FILES = 4000;
const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB cap per file to keep Merkle snapshot deterministic & fast

function collectWorkspaceFiles(rootDir: string, currentDir: string, out: string[]): void {
  if (out.length >= MAX_FILES) return;
  let entries;
  try {
    entries = readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const ent of entries) {
    if (out.length >= MAX_FILES) break;
    if (ent.isSymbolicLink()) continue;
    const full = join(currentDir, ent.name);
    if (ent.isDirectory()) {
      if (IGNORED_DIRS.has(ent.name)) continue;
      collectWorkspaceFiles(rootDir, full, out);
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
}

export async function snapshotWorkspaceMerkle(
  cwd: string
): Promise<{ root: string; entries: WorkspaceMerkleEntry[] }> {
  const absRoot = resolve(cwd);
  const files: string[] = [];
  if (existsSync(absRoot)) {
    collectWorkspaceFiles(absRoot, absRoot, files);
  }
  const entries: WorkspaceMerkleEntry[] = [];
  for (const f of files) {
    try {
      const st = statSync(f);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) continue;
      const bytes = new Uint8Array(readFileSync(f));
      const hash = await sha256Hex(bytes);
      const rel = relative(absRoot, f).replace(/\\/g, "/");
      entries.push({ path: rel, sha256: hash, bytes: bytes.byteLength });
    } catch {
      // Skip unreadable transient files
    }
  }
  const root = await computeMerkleRootFromEntries(entries);
  return { root, entries };
}

export async function proveCommandExecution(
  cwd: string,
  commandArgs: string[],
  keys: Ed25519KeyPairPem,
  options?: { timeoutMs?: number }
): Promise<SignedLiveExecutionProof> {
  if (commandArgs.length === 0 || !commandArgs[0]) {
    throw new Error("proveCommandExecution requires a non-empty command argument array");
  }

  const absCwd = resolve(cwd);
  const before = await snapshotWorkspaceMerkle(absCwd);
  const started = Date.now();
  const res = spawnSync(commandArgs[0], commandArgs.slice(1), {
    cwd: absCwd,
    shell: false,
    encoding: "utf8",
    timeout: options?.timeoutMs ?? 120_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const durationMs = Math.max(0, Date.now() - started);
  const after = await snapshotWorkspaceMerkle(absCwd);

  const stdout = typeof res.stdout === "string" ? res.stdout : "";
  const stderr = typeof res.stderr === "string" ? res.stderr : "";
  const combined = [stdout, stderr].filter(Boolean).join("\n");
  const commandString = commandArgs.join(" ");
  const exitCode = typeof res.status === "number" ? res.status : 1;
  const mutatedFilesDuringRun = diffMerkleEntries(before.entries, after.entries);

  const payload: LiveExecutionProofPayload = {
    schema: "alibilock.live_proof.v1",
    executedAt: new Date().toISOString(),
    repoName: basename(absCwd),
    commitSha: getGitCommitSha(absCwd),
    command: [...commandArgs],
    commandString,
    parsedCmd: classifyCommand(commandString, combined),
    exitCode,
    durationMs,
    stdoutSha256: await sha256Hex(stdout),
    stderrSha256: await sha256Hex(stderr),
    outputTail: combined.slice(-4000),
    merkleRootBefore: before.root,
    merkleRootAfter: after.root,
    fileCountBefore: before.entries.length,
    fileCountAfter: after.entries.length,
    workspaceMutatedDuringRun: before.root !== after.root,
    mutatedFilesDuringRun,
  };

  return signLiveExecutionProof(payload, keys);
}
