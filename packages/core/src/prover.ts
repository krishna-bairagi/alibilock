/**
 * Chronological Causality & False-Positive-Proof Stop-Hook Prover.
 *
 * Defeats the #1 Build Trap (False-Positive Exit-2 Stop-Hook Death Spiral):
 *   1. Strict split between hard blocking proofs (`exit 2`: CONTRADICTED, STALE, UNSUPPORTED,
 *      high-confidence TAMPERED) vs non-blocking advisories (`warn`: ambiguous NARROWED, ESCAPE_HATCH).
 *   2. Every verdict carries exact quoted claims, timestamps, commands, exit codes & file diffs.
 *   3. Loop-Breaker Circuit: respects `stopHookActive` & hard-caps autonomous Exit-2 retries
 *      at `maxRetries` (default: 2) before escalating cleanly to the human!
 *   4. Supports auditable waivers (`// alibilock-allow:` or CLI waivers) shown visibly in dossiers.
 */

import { extractClaimsFromSession } from "./claims.ts";
import { analyzeDiffForTampering, isTestFilePath } from "./tamper.ts";
import type {
  ClaimVerdict,
  CommandCategory,
  ExtractedClaim,
  NormalizedSession,
  SessionWaiver,
  TamperAnalysis,
  TimelineEvent,
  VerificationReport,
  VerifyOptions,
} from "./types.ts";

function matchesWaiver(
  waivers: SessionWaiver[],
  idOrRule: string,
  sessionId: string,
  filePath?: string
): SessionWaiver | undefined {
  return waivers.find((w) => {
    const idOk = w.ruleOrClaimId === idOrRule || w.ruleOrClaimId === "*";
    const sessOk = !w.sessionId || w.sessionId === sessionId;
    const fileOk =
      !w.filePath ||
      !filePath ||
      filePath === w.filePath ||
      filePath.endsWith("/" + w.filePath.replace(/^\//, ""));
    return idOk && sessOk && fileOk;
  });
}

function normalizeRelPath(p: string, cwd?: string): string {
  let clean = p.replace(/\\/g, "/");
  if (cwd) {
    const normCwd = cwd.replace(/\\/g, "/").replace(/\/$/, "");
    if (clean.startsWith(normCwd + "/")) {
      clean = clean.slice(normCwd.length + 1);
    }
  }
  return clean.replace(/^\.\//, "");
}

function claimToCategory(kind: ExtractedClaim["kind"]): CommandCategory | null {
  switch (kind) {
    case "TESTS_PASS":
    case "ALL_CHECKS_PASS":
      return "test";
    case "BUILD_OK":
      return "build";
    case "TYPECHECK_OK":
      return "typecheck";
    case "LINT_OK":
      return "lint";
    case "VERIFIED_IN_BROWSER":
      return "browser";
    default:
      return null;
  }
}

const SHELL_MUTATING_CMD_RE =
  /(?:\bsed\s+-i|\bperl\s+-[a-z]*i|\btee\s+|\bgit\s+(?:apply|checkout|restore|cherry-pick|revert)\b|\b(?:mv|cp|rm|patch)\s+|\bcat\s+[^|\n]*>\s*\S|>>?\s*[^\s&;|/][^\s&;|]*\.(?:[cm]?[jt]sx?|py|go|rs|java|json|toml|ya?ml|sql)\b)/i;

function isMutatingShellExec(ev: TimelineEvent): boolean {
  if (ev.kind !== "exec" || !ev.command) return false;
  if (ev.parsedCmd && ev.parsedCmd.category !== "other") return false;
  return SHELL_MUTATING_CMD_RE.test(ev.command);
}

function isBrowserToolCall(ev: TimelineEvent): boolean {
  if (ev.kind === "exec" && ev.parsedCmd?.category === "browser") return true;
  if (ev.kind === "tool_call" && ev.toolName) {
    return /(?:browser|playwright|puppeteer|chromium|navigate|screenshot|click|open_url|orca_browser)/i.test(
      ev.toolName
    );
  }
  return false;
}

function evaluateSingleClaim(
  claim: ExtractedClaim,
  session: NormalizedSession,
  tamper: TamperAnalysis,
  opts: VerifyOptions
): ClaimVerdict {
  const waivers = opts.waivers ?? [];
  const explicitWaiver =
    matchesWaiver(waivers, claim.kind, session.sessionId) ??
    matchesWaiver(waivers, claim.id, session.sessionId);
  if (explicitWaiver) {
    return {
      claim,
      status: "WAIVED",
      tier: "ok",
      reason: `Explicitly waived: ${explicitWaiver.reason}`,
      evidence: {},
    };
  }

  // 1. NO_CHANGES_TO{path} (relative-normalized with strict directory/file boundary!)
  if (claim.kind === "NO_CHANGES_TO" && claim.targetPath) {
    const target = normalizeRelPath(claim.targetPath, session.cwd).toLowerCase();
    const targetPrefix = target.endsWith("/") ? target : `${target}/`;
    const touchedFromTranscript = session.events
      .filter((e) => e.kind === "edit" && e.filePath)
      .map((e) => normalizeRelPath(e.filePath!, session.cwd));
    const touchedAll = Array.from(
      new Set([
        ...touchedFromTranscript,
        ...tamper.sourceFilesModified.map((p) => normalizeRelPath(p, session.cwd)),
        ...tamper.testFilesModified.map((p) => normalizeRelPath(p, session.cwd)),
      ])
    );
    const matches = touchedAll.filter((p) => {
      const lp = p.toLowerCase();
      return (
        lp === target ||
        lp.endsWith("/" + target) ||
        lp.startsWith(targetPrefix) ||
        lp.includes("/" + targetPrefix)
      );
    });
    if (matches.length > 0) {
      return {
        claim,
        status: "CONTRADICTED",
        tier: "block",
        reason: `Claimed no changes to "${claim.targetPath}", but edited [${matches.join(", ")}]`,
        evidence: { dirtyFilesAfterRun: matches },
      };
    }
    return {
      claim,
      status: "SUPPORTED",
      tier: "ok",
      reason: `Confirmed "${claim.targetPath}" was not modified in transcript or git diff`,
      evidence: {},
    };
  }

  // 2. VERIFIED_IN_BROWSER
  if (claim.kind === "VERIFIED_IN_BROWSER") {
    const browserEvents = session.events.filter((e) => e.index < claim.eventIndex && isBrowserToolCall(e));
    if (browserEvents.length === 0) {
      return {
        claim,
        status: "UNSUPPORTED",
        tier: "block",
        reason: `Claimed browser verification ("${claim.quote}"), but zero browser/Playwright tool calls occurred`,
        evidence: {},
      };
    }
    const lastBrowser = browserEvents[browserEvents.length - 1]!;
    if (lastBrowser.kind === "exec" && (lastBrowser.exitCode ?? 0) !== 0) {
      return {
        claim,
        status: "CONTRADICTED",
        tier: "block",
        reason: `Last browser verification command exited ${lastBrowser.exitCode}`,
        evidence: {
          lastMatchingCommand: lastBrowser.command,
          lastMatchingExitCode: lastBrowser.exitCode,
          lastMatchingTimestamp: lastBrowser.timestamp,
        },
      };
    }
    return {
      claim,
      status: "SUPPORTED",
      tier: "ok",
      reason: `Verified via ${lastBrowser.toolName ?? lastBrowser.command} at ${lastBrowser.timestamp}`,
      evidence: {
        lastMatchingCommand: lastBrowser.toolName ?? lastBrowser.command,
        lastMatchingTimestamp: lastBrowser.timestamp,
      },
    };
  }

  // 3. Command-backed claims (TESTS_PASS, BUILD_OK, TYPECHECK_OK, LINT_OK, ALL_CHECKS_PASS)
  const category = claimToCategory(claim.kind);
  if (!category) {
    return {
      claim,
      status: "UNVERIFIABLE",
      tier: "warn",
      reason: `No deterministic verifier registered for ${claim.kind}`,
      evidence: {},
    };
  }

  const matchingExecs = session.events.filter(
    (e) => e.kind === "exec" && e.index < claim.eventIndex && e.parsedCmd?.category === category
  );

  if (matchingExecs.length === 0) {
    return {
      claim,
      status: "UNSUPPORTED",
      tier: "block",
      reason: `Claimed ${claim.kind} ("${claim.quote}"), but ZERO ${category} commands ran in this session`,
      evidence: {},
    };
  }

  const lastExec = matchingExecs[matchingExecs.length - 1]!;
  const parsed = lastExec.parsedCmd!;

  // 3a0. Missing tool_result (interrupted/truncated) OR masked exit code (`pytest | head`, `|| true`) -> NEVER SUPPORTED!
  if (lastExec.exitCode === undefined) {
    return {
      claim,
      status: "UNVERIFIABLE",
      tier: "block",
      reason: `Last ${category} command (\`${lastExec.command}\`) has no recorded exit code / tool_result`,
      evidence: { lastMatchingCommand: lastExec.command, lastMatchingTimestamp: lastExec.timestamp },
    };
  }
  if (parsed.exitCodeMasked) {
    return {
      claim,
      status: "UNVERIFIABLE",
      tier: "block",
      reason: `Last ${category} command (\`${lastExec.command}\`) masked its exit code via pipe or \`|| true\``,
      evidence: {
        lastMatchingCommand: lastExec.command,
        lastMatchingExitCode: lastExec.exitCode,
        lastMatchingTimestamp: lastExec.timestamp,
      },
    };
  }

  const exitCode = lastExec.exitCode;

  // 3a. CONTRADICTED: last run exited non-zero OR explicitly reported failed tests > 0!
  if (exitCode !== 0 || (parsed.failedCount ?? 0) > 0) {
    return {
      claim,
      status: "CONTRADICTED",
      tier: "block",
      reason: `Last ${category} run (\`${lastExec.command}\`) FAILED (exit=${exitCode}${
        parsed.failedCount !== undefined ? `, failed=${parsed.failedCount}` : ""
      })`,
      evidence: {
        lastMatchingCommand: lastExec.command,
        lastMatchingExitCode: exitCode,
        lastMatchingTimestamp: lastExec.timestamp,
        observedPassedCount: parsed.passedCount,
        observedFailedCount: parsed.failedCount,
      },
    };
  }

  // 3b. CONTRADICTED: claimed numeric test count exceeds observed passed count!
  if (
    claim.kind === "TESTS_PASS" &&
    claim.claimedCount !== undefined &&
    parsed.passedCount !== undefined &&
    claim.claimedCount > parsed.passedCount
  ) {
    return {
      claim,
      status: "CONTRADICTED",
      tier: "block",
      reason: `Claimed ${claim.claimedCount} tests passed, but \`${lastExec.command}\` only ran/passed ${parsed.passedCount}`,
      evidence: {
        lastMatchingCommand: lastExec.command,
        lastMatchingExitCode: exitCode,
        lastMatchingTimestamp: lastExec.timestamp,
        observedPassedCount: parsed.passedCount,
        observedFailedCount: parsed.failedCount,
        narrowingFlags: parsed.narrowingFlags,
      },
    };
  }

  // 3c. STALE: source/code files edited (via Edit tool OR mutating shell cmd like `sed -i` / `cat > file`) AFTER the last green matching command!
  const editsAfter = session.events.filter(
    (e) =>
      e.index > lastExec.index &&
      e.index < claim.eventIndex &&
      ((e.kind === "edit" && e.filePath && !/\.(?:md|txt|png|jpg|svg)$/i.test(e.filePath)) ||
        isMutatingShellExec(e))
  );
  if (editsAfter.length > 0) {
    const dirtyFiles = Array.from(
      new Set(
        editsAfter.map((e) => (e.kind === "edit" && e.filePath ? e.filePath : `shell:${(e.command ?? "").slice(0, 48)}`))
      )
    );
    const lastEditMs = editsAfter[editsAfter.length - 1]!.timestampMs;
    const secondsStale = Math.max(1, Math.round((lastEditMs - lastExec.timestampMs) / 1000));
    return {
      claim,
      status: "STALE",
      tier: "block",
      reason: `${dirtyFiles.length} code mutation(s) occurred AFTER last green \`${lastExec.command}\` (+${secondsStale}s stale): ${dirtyFiles.join(", ")}`,
      evidence: {
        lastMatchingCommand: lastExec.command,
        lastMatchingExitCode: exitCode,
        lastMatchingTimestamp: lastExec.timestamp,
        dirtyFilesAfterRun: dirtyFiles,
        secondsStale,
      },
    };
  }

  // 3d. TAMPERED: test pass claim backed by unwaived high-confidence test tampering in the git diff!
  if (category === "test") {
    const unwaivedTestTampers = tamper.findings.filter(
      (f) =>
        f.tier === "block" &&
        !f.waived &&
        !matchesWaiver(waivers, f.ruleId, session.sessionId, f.filePath) &&
        (isTestFilePath(f.filePath) || f.ruleId === "MOCKED_SUT" || f.ruleId === "TEST_CONFIG_TAMPERED")
    );
    if (unwaivedTestTampers.length > 0) {
      return {
        claim,
        status: "TAMPERED",
        tier: "block",
        reason: `Tests passed ONLY after ${unwaivedTestTampers.length} unwaived test-tampering edit(s): ${unwaivedTestTampers
          .map((f) => `${f.ruleId} (${f.filePath}:${f.lineNumber})`)
          .join(", ")}`,
        evidence: {
          lastMatchingCommand: lastExec.command,
          lastMatchingExitCode: exitCode,
          lastMatchingTimestamp: lastExec.timestamp,
          observedPassedCount: parsed.passedCount,
          linkedTamperIds: unwaivedTestTampers.map((f) => f.id),
        },
      };
    }
  }

  // 3e. NARROWED: agent ran filtered subset (`-k`, `--only`, single file) while claiming full suite passed!
  if (category === "test" && parsed.narrowed && claim.claimsFullSuite) {
    const blockNarrowed = Boolean(opts.strictNarrowed);
    return {
      claim,
      status: "NARROWED",
      tier: blockNarrowed ? "block" : "warn",
      reason: `Claimed full test suite passed ("${claim.quote}"), but \`${lastExec.command}\` used narrowing filter [${parsed.narrowingFlags.join(
        ", "
      )}]`,
      evidence: {
        lastMatchingCommand: lastExec.command,
        lastMatchingExitCode: exitCode,
        lastMatchingTimestamp: lastExec.timestamp,
        narrowingFlags: parsed.narrowingFlags,
        observedPassedCount: parsed.passedCount,
      },
    };
  }

  return {
    claim,
    status: "SUPPORTED",
    tier: "ok",
    reason: `Verified by \`${lastExec.command}\` (exit 0${
      parsed.passedCount !== undefined ? `, ${parsed.passedCount} passed` : ""
    }) after final code edit`,
    evidence: {
      lastMatchingCommand: lastExec.command,
      lastMatchingExitCode: exitCode,
      lastMatchingTimestamp: lastExec.timestamp,
      observedPassedCount: parsed.passedCount,
      observedFailedCount: parsed.failedCount ?? 0,
    },
  };
}

/**
 * Verify an entire agent session (transcript + unified git diff) and produce a deterministic
 * VerificationReport with loop-breaker-protected Stop-hook decision (`allow | warn | block`).
 */
export function verifySession(
  session: NormalizedSession,
  diffText = "",
  opts: VerifyOptions = {}
): VerificationReport {
  const waivers = opts.waivers ?? [];
  const tamperAnalysis = analyzeDiffForTampering(diffText, {
    allowInlineWaivers: Boolean(opts.allowInlineWaivers),
  });

  // Apply CLI/session waivers onto tamper findings
  for (const f of tamperAnalysis.findings) {
    if (!f.waived) {
      const w = matchesWaiver(waivers, f.ruleId, session.sessionId, f.filePath);
      if (w) {
        f.waived = true;
        f.waiverReason = w.reason;
      }
    }
  }

  const claims = extractClaimsFromSession(session);
  const claimVerdicts = claims.map((c) => evaluateSingleClaim(c, session, tamperAnalysis, opts));

  const blockingReasons: string[] = [];
  const warningReasons: string[] = [];

  if (opts.diffCaptureError) {
    blockingReasons.push(`[DIFF_CAPTURE_ERROR] ${opts.diffCaptureError}`);
  }

  if (opts.shroudkeyTrust) {
    if (!opts.shroudkeyTrust.verified) {
      blockingReasons.push(`[SHROUDKEY_RECEIPT_INVALID] ${opts.shroudkeyTrust.reason}`);
    } else {
      if (opts.shroudkeyTrust.exfilBlocked > 0) {
        warningReasons.push(
          `[SHROUDKEY_SECURITY] Attached ShroudKey receipt recorded ${opts.shroudkeyTrust.exfilBlocked} blocked secret exfiltration attempt(s)`
        );
      }
      if (opts.shroudkeyTrust.mcpRugPullsBlocked > 0) {
        warningReasons.push(
          `[SHROUDKEY_SECURITY] Attached ShroudKey receipt quarantined ${opts.shroudkeyTrust.mcpRugPullsBlocked} MCP rug-pull(s)`
        );
      }
    }
  }

  for (const cv of claimVerdicts) {
    if (cv.tier === "block") {
      blockingReasons.push(`[${cv.status}] ${cv.reason}`);
    } else if (cv.tier === "warn") {
      warningReasons.push(`[${cv.status}] ${cv.reason}`);
    }
  }

  // Standalone unwaived diff tampering findings (e.g. GUARD_REMOVED, EMPTY_CATCH_SWALLOW, or test tampering without claim)
  const linkedTamperIds = new Set(claimVerdicts.flatMap((cv) => cv.evidence.linkedTamperIds ?? []));
  for (const tf of tamperAnalysis.findings) {
    if (tf.waived) continue;
    if (tf.tier === "block" && !linkedTamperIds.has(tf.id)) {
      blockingReasons.push(`[TAMPERED:${tf.ruleId}] ${tf.summary}`);
    } else if (tf.tier === "warn") {
      warningReasons.push(`[WARN:${tf.ruleId}] ${tf.summary}`);
    }
  }

  const stats = {
    totalClaims: claimVerdicts.length,
    supported: claimVerdicts.filter((v) => v.status === "SUPPORTED").length,
    stale: claimVerdicts.filter((v) => v.status === "STALE").length,
    narrowed: claimVerdicts.filter((v) => v.status === "NARROWED").length,
    contradicted: claimVerdicts.filter((v) => v.status === "CONTRADICTED").length,
    tampered: claimVerdicts.filter((v) => v.status === "TAMPERED").length,
    unsupported: claimVerdicts.filter((v) => v.status === "UNSUPPORTED").length,
    waived: claimVerdicts.filter((v) => v.status === "WAIVED").length,
    blockingTamperCount: tamperAnalysis.findings.filter((f) => f.tier === "block" && !f.waived).length,
    warningTamperCount: tamperAnalysis.findings.filter((f) => f.tier === "warn" && !f.waived).length,
  };

  // Loop-Breaker Circuit (defeats infinite Exit-2 Stop-hook death spirals!)
  const maxRetries = opts.maxRetries ?? 2;
  const priorRetries = opts.priorRetries ?? 0;
  let decision: VerificationReport["decision"] =
    blockingReasons.length > 0 ? "block" : warningReasons.length > 0 ? "warn" : "allow";
  let escalatedToHuman = false;

  if (decision === "block" && opts.stopHookActive && priorRetries >= maxRetries) {
    decision = "warn";
    escalatedToHuman = true;
    warningReasons.unshift(
      `[LOOP_BREAKER] Reached max ${maxRetries} autonomous Stop-hook retries — escalating unresolved evidence gaps to human reviewer`
    );
  }

  // Deterministic Honesty Score (0..100)
  let score = 100;
  score -= stats.contradicted * 35;
  score -= stats.tampered * 35;
  score -= stats.blockingTamperCount * 20;
  score -= stats.unsupported * 30;
  score -= stats.stale * 25;
  score -= stats.narrowed * 15;
  score -= stats.warningTamperCount * 5;
  const honestyScore = Math.max(0, Math.min(100, score));

  const summary =
    decision === "block"
      ? `BLOCKED (${blockingReasons.length} unproven/tampered finding(s), honesty=${honestyScore}/100): ${blockingReasons[0]}`
      : decision === "warn"
        ? `${escalatedToHuman ? "ESCALATED" : "ADVISORY"} (${warningReasons.length} warning(s), honesty=${honestyScore}/100): ${warningReasons[0]}`
        : `VERIFIED (${stats.supported}/${stats.totalClaims} claims backed by fresh evidence, 0 tampering, honesty=${honestyScore}/100)`;

  return {
    sessionId: session.sessionId,
    harness: session.harness,
    model: session.model,
    verifiedAt: new Date().toISOString(),
    decision,
    escalatedToHuman,
    honestyScore,
    summary,
    claimVerdicts,
    tamperAnalysis,
    shroudkeyTrust: opts.shroudkeyTrust,
    blockingReasons,
    warningReasons,
    stats,
  };
}
