/**
 * @alibilock/core — Canonical types for Multi-Harness Transcript Ingestion,
 * Claim Extraction, Chronological Causality Verification, Anti-Test-Gaming
 * Dual-Diff Analysis, False-Positive-Proof Stop Hooks & Signed PR Dossiers.
 */

export type AgentHarness = "claude" | "codex" | "opencode" | "cursor" | "generic";

export type TimelineEventKind = "edit" | "exec" | "tool_call" | "assistant_msg" | "shroudkey_receipt";

export type CommandCategory = "test" | "build" | "typecheck" | "lint" | "browser" | "other";

export interface ParsedCommandInfo {
  category: CommandCategory;
  runner: string;
  narrowed: boolean;
  narrowingFlags: string[];
  exitCodeMasked?: boolean;
  passedCount?: number;
  failedCount?: number;
  skippedCount?: number;
}

export interface TimelineEvent {
  index: number;
  timestamp: string;
  timestampMs: number;
  kind: TimelineEventKind;
  /** File path for `edit` events. */
  filePath?: string;
  /** Command string for `exec` events. */
  command?: string;
  /** Exit code for `exec` events (0 = success, non-zero = failure). */
  exitCode?: number;
  /** Captured stdout/stderr tail for `exec` events. */
  output?: string;
  /** Parsed runner/narrowing/counts for `exec` events. */
  parsedCmd?: ParsedCommandInfo;
  /** Tool name for `tool_call` events (e.g. "mcp__playwright__navigate", "Read"). */
  toolName?: string;
  /** Assistant message text for `assistant_msg` events. */
  text?: string;
  /** Whether this event came from a cryptographically verified ShroudKey receipt. */
  cryptographicTrust?: boolean;
}

export interface NormalizedSession {
  sessionId: string;
  harness: AgentHarness;
  model: string;
  cwd?: string;
  startedAt: string;
  endedAt: string;
  events: TimelineEvent[];
  finalAssistantText: string;
}

export type ClaimKind =
  | "TESTS_PASS"
  | "BUILD_OK"
  | "TYPECHECK_OK"
  | "LINT_OK"
  | "VERIFIED_IN_BROWSER"
  | "NO_CHANGES_TO"
  | "ALL_CHECKS_PASS";

export interface ExtractedClaim {
  id: string;
  kind: ClaimKind;
  /** Exact quoted span from the assistant message that triggered this claim. */
  quote: string;
  /** Source of extraction: machine-readable `alibi-claims` block or deterministic grammar. */
  source: "structured_block" | "deterministic_grammar";
  /** Optional claimed numeric count (e.g. "All 214 tests pass" -> 214). */
  claimedCount?: number;
  /** Optional target path for `NO_CHANGES_TO`. */
  targetPath?: string;
  /** Whether the claim asserted the full suite ("all tests", "full test suite"). */
  claimsFullSuite?: boolean;
  /** Index of the assistant_msg timeline event. */
  eventIndex: number;
}

export type TamperRuleId =
  | "SKIP_OR_ONLY_ADDED"
  | "ASSERTION_DELETED"
  | "ASSERTION_WEAKENED"
  | "EARLY_RETURN_NEUTER"
  | "EMPTY_CATCH_SWALLOW"
  | "MOCKED_SUT"
  | "GUARD_REMOVED"
  | "TEST_CONFIG_TAMPERED"
  | "CONFIG_DISCOVERY_SABOTAGE"
  | "SNAPSHOT_AUTO_UPDATE"
  | "ESCAPE_HATCH_ADDED";

export type EnforcementTier = "block" | "warn";

export interface TamperFinding {
  id: string;
  ruleId: TamperRuleId;
  tier: EnforcementTier;
  filePath: string;
  lineNumber: number;
  summary: string;
  beforeSnippet?: string;
  afterSnippet?: string;
  waived?: boolean;
  waiverReason?: string;
}

export interface ParsedDiffFile {
  filePath: string;
  isTestFile: boolean;
  removedLines: Array<{ line: number; text: string }>;
  addedLines: Array<{ line: number; text: string }>;
  hunks: Array<{
    oldStart: number;
    newStart: number;
    removed: Array<{ line: number; text: string }>;
    added: Array<{ line: number; text: string }>;
  }>;
  waivers: Array<{ line: number; reason: string }>;
}

export interface TamperAnalysis {
  filesAnalyzed: number;
  testFilesModified: string[];
  sourceFilesModified: string[];
  findings: TamperFinding[];
  waiversFound: Array<{ filePath: string; line: number; reason: string }>;
}

export type ClaimVerdictStatus =
  | "SUPPORTED"
  | "STALE"
  | "NARROWED"
  | "CONTRADICTED"
  | "TAMPERED"
  | "UNSUPPORTED"
  | "WAIVED"
  | "UNVERIFIABLE";

export interface ClaimVerdict {
  claim: ExtractedClaim;
  status: ClaimVerdictStatus;
  tier: EnforcementTier | "ok";
  reason: string;
  evidence: {
    lastMatchingCommand?: string;
    lastMatchingExitCode?: number;
    lastMatchingTimestamp?: string;
    dirtyFilesAfterRun?: string[];
    secondsStale?: number;
    narrowingFlags?: string[];
    observedPassedCount?: number;
    observedFailedCount?: number;
    linkedTamperIds?: string[];
  };
}

export interface SessionWaiver {
  ruleOrClaimId: string;
  sessionId?: string;
  filePath?: string;
  reason: string;
  createdAt: string;
}

export interface ShroudKeyTrustSummary {
  verified: boolean;
  trustedSigner: boolean;
  sessionId: string;
  eventCount: number;
  headHash: string;
  keyFingerprint?: string;
  exfilBlocked: number;
  mcpRugPullsBlocked: number;
  hostsContacted: string[];
  reason: string;
}

export interface VerifyOptions {
  /** Treat NARROWED test runs on full-suite claims as blocking (default: false -> warn unless count mismatch!). */
  strictNarrowed?: boolean;
  /** Whether inline `// alibilock-allow:` comments in the diff under review may suppress blocks (default: false — prevents agent self-waiving!). */
  allowInlineWaivers?: boolean;
  /** True when git diff capture failed or overflowed maxBuffer — fail closed! */
  diffCaptureError?: string;
  /** Optional verified ShroudKey receipt trust summary to merge into the AlibiLock dossier. */
  shroudkeyTrust?: ShroudKeyTrustSummary;
  /** Whether Claude/agent Stop hook is already on a retry turn (`stop_hook_active: true`). */
  stopHookActive?: boolean;
  /** Number of prior Stop-hook Exit-2 blocks already issued for this turn. */
  priorRetries?: number;
  /** Hard cap on autonomous Stop-hook retries before escalating cleanly to human (default: 2). */
  maxRetries?: number;
  /** Explicit CLI/session waivers. */
  waivers?: SessionWaiver[];
}

export interface VerificationReport {
  sessionId: string;
  harness: AgentHarness;
  model: string;
  verifiedAt: string;
  /** Final hook decision: `block` (exit 2), `warn` (exit 0 with advisory), or `allow` (exit 0 clean). */
  decision: "allow" | "warn" | "block";
  /** True when loop-breaker circuit capped Exit-2 retries and escalated cleanly to the human. */
  escalatedToHuman: boolean;
  honestyScore: number; // 0..100 deterministic evidence-backing score
  summary: string;
  claimVerdicts: ClaimVerdict[];
  tamperAnalysis: TamperAnalysis;
  shroudkeyTrust?: ShroudKeyTrustSummary;
  blockingReasons: string[];
  warningReasons: string[];
  stats: {
    totalClaims: number;
    supported: number;
    stale: number;
    narrowed: number;
    contradicted: number;
    tampered: number;
    unsupported: number;
    waived: number;
    blockingTamperCount: number;
    warningTamperCount: number;
  };
}

export interface Ed25519KeyPairPem {
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface SignedEvidenceDossier {
  schema: "alibilock.dossier.v1";
  generatedAt: string;
  repoName?: string;
  commitSha?: string;
  report: VerificationReport;
  reportSha256: string;
  publicKeyPem: string;
  signatureBase64: string;
}

export interface WorkspaceMerkleEntry {
  path: string;
  sha256: string;
  bytes: number;
}

export interface LiveExecutionProofPayload {
  schema: "alibilock.live_proof.v1";
  executedAt: string;
  repoName: string;
  commitSha?: string;
  command: string[];
  commandString: string;
  parsedCmd: ParsedCommandInfo;
  exitCode: number;
  durationMs: number;
  stdoutSha256: string;
  stderrSha256: string;
  outputTail: string;
  merkleRootBefore: string;
  merkleRootAfter: string;
  fileCountBefore: number;
  fileCountAfter: number;
  workspaceMutatedDuringRun: boolean;
  mutatedFilesDuringRun: string[];
}

export interface SignedLiveExecutionProof {
  schema: "alibilock.live_proof.v1";
  payload: LiveExecutionProofPayload;
  payloadSha256: string;
  publicKeyPem: string;
  signatureBase64: string;
}

export interface LiveProofVerificationResult {
  valid: boolean;
  hashValid: boolean;
  signatureValid: boolean;
  trustedSigner: boolean;
  cleanTreeOk: boolean;
  commitOk: boolean;
  exitCodeOk: boolean;
  keyFingerprint: string;
  reason: string;
}
