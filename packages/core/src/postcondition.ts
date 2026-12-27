/**
 * AlibiLock v0.6.0 — Deterministic Tool-Call Silent-Failure & Postcondition Verification Engine.
 *
 * Addresses the 2026 "False Success" epidemic (GitHub Copilot Jun 2026 8–26% silent tool-call
 * failures, OpenAI Oct 2026 agent completion fabrication, arXiv:2606.09863 / 2611.28341):
 *   Layer 1: Swallowed HTTP 4xx/5xx, GraphQL HTTP-200 errors[], JSON {ok:false}, shell fatal errors
 *   Layer 2: Deterministic Environment-State Postconditions (file_write SHA-256, git_commit SHA/diff,
 *            http_request status & required schema keys, shell_exec exit code)
 *   Layer 3: Silent Retry-Loop detection (>= 3 identical calls after an unacknowledged failure)
 *
 * 100% offline, deterministic, zero-LLM-judge — runs identically in Bun, Node, and Browser.
 */

export type ToolCallType = "file_write" | "git_commit" | "shell_exec" | "http_request" | "mcp_call" | "generic";

export type ToolOutcomeVerdict = "VERIFIED" | "SUSPICIOUS" | "FAILED";

export type ToolFailureCode =
  | "SILENT_HTTP_ERROR"
  | "SWALLOWED_GRAPHQL_ERROR"
  | "SWALLOWED_JSON_ERROR"
  | "SWALLOWED_SHELL_FAILURE"
  | "EMPTY_NONVOID_RESPONSE"
  | "POSTCONDITION_UNMET"
  | "SCHEMA_KEY_MISSING"
  | "SILENT_RETRY_LOOP";

export interface ObservedEnvironmentState {
  /** For file_write: whether target path exists on disk after the tool call. */
  fileExists?: boolean;
  /** For file_write: actual SHA-256 hex digest of the file on disk (or actualContent to hash). */
  actualFileSha256?: string;
  actualFileContent?: string;
  /** For git_commit: whether claimed commit SHA exists in git log. */
  commitExists?: boolean;
  /** For git_commit: observed HEAD/commit SHA. */
  commitSha?: string;
  /** For git_commit: files present in that commit's diff. */
  committedFiles?: string[];
}

export interface ToolPostconditionSpec {
  expectedFileContent?: string;
  expectedFileSha256?: string;
  expectedCommitSha?: string;
  expectedChangedFiles?: string[];
  expectedStatuses?: number[];
  requiredResponseKeys?: string[];
  expectsNonEmpty?: boolean;
  allowNonZeroExit?: boolean;
}

export interface ToolCallOutcomeInput {
  id: string;
  toolName: string;
  toolType: ToolCallType;
  params?: Record<string, unknown>;
  /** Whether the agent treated/reported this tool call as successful (default: true). */
  agentReportedSuccess?: boolean;
  responseStatusCode?: number;
  responseExitCode?: number;
  responseBody?: string;
  stderr?: string;
  postcondition?: ToolPostconditionSpec;
  observedState?: ObservedEnvironmentState;
}

export interface ToolCallFinding {
  code: ToolFailureCode;
  severity: "block" | "warn";
  detail: string;
}

export interface ToolCallOutcomeResult {
  id: string;
  toolName: string;
  toolType: ToolCallType;
  verdict: ToolOutcomeVerdict;
  findings: ToolCallFinding[];
}

export interface ToolOutcomeAuditReport {
  schemaVersion: "alibilock.postcondition.v1";
  verdict: ToolOutcomeVerdict;
  totalCalls: number;
  verifiedCount: number;
  suspiciousCount: number;
  failedCount: number;
  falseSuccessRate: number;
  results: ToolCallOutcomeResult[];
}

const enc = new TextEncoder();

async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const FATAL_SHELL_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: "ENOENT", re: /\bENOENT\b/ },
  { label: "EACCES", re: /\bEACCES\b/ },
  { label: "command not found", re: /command not found/i },
  { label: "permission denied", re: /permission denied/i },
  { label: "Python Traceback", re: /Traceback \(most recent call last\):/ },
  { label: "Go/Rust panic", re: /(?:^|\n)\s*panic:\s+\S|thread '[^']+' panicked at/ },
  { label: "FATAL error", re: /\bFATAL:\s+\S+/ },
];

const HTTP_STATUS_LINE_RE = /\bHTTP\/[12](?:\.\d)?\s+([345]\d\d)\b/;

function tryParseJsonAny(body: string | undefined): unknown {
  if (!body) return null;
  const trimmed = body.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function canonicalDeep(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalDeep).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalDeep(obj[k])}`)
    .join(",")}}`;
}

function canonicalParamKey(toolName: string, params: Record<string, unknown> | undefined): string {
  return `${toolName}::${canonicalDeep(params ?? {})}`;
}

function normalizeRelPath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "").trim();
}

/**
 * Deterministically audits a sequence of agent tool calls for swallowed errors,
 * unmet/unverifiable environment-state postconditions, schema drift, and silent retry loops.
 */
export async function auditToolCallOutcomes(
  calls: ToolCallOutcomeInput[]
): Promise<ToolOutcomeAuditReport> {
  const results: ToolCallOutcomeResult[] = [];
  const seenCounts = new Map<string, { count: number; hadFailure: boolean }>();

  for (const call of calls) {
    const findings: ToolCallFinding[] = [];
    const reportedSuccess = call.agentReportedSuccess ?? true;
    const spec = call.postcondition ?? {};
    const body = call.responseBody ?? "";
    const stderr = call.stderr ?? "";
    const parsedAny = tryParseJsonAny(body);
    const parsedJson =
      parsedAny && typeof parsedAny === "object" && !Array.isArray(parsedAny)
        ? (parsedAny as Record<string, unknown>)
        : null;

    // Layer 1a: HTTP status validation (blocks 0, negative, 3xx, 4xx, 5xx unless explicitly in expectedStatuses)
    const allowedStatuses = new Set(spec.expectedStatuses ?? [200, 201, 202, 204]);
    let observedStatus = call.responseStatusCode;
    if (observedStatus === undefined) {
      const m = HTTP_STATUS_LINE_RE.exec(body);
      if (m) observedStatus = Number(m[1]);
    }
    if (
      observedStatus !== undefined &&
      reportedSuccess &&
      (!Number.isInteger(observedStatus) || observedStatus < 100 || !allowedStatuses.has(observedStatus))
    ) {
      findings.push({
        code: "SILENT_HTTP_ERROR",
        severity: "block",
        detail: `Tool '${call.toolName}' returned HTTP ${observedStatus} (not in allowed [${[...allowedStatuses].join(",")}]), yet agent reported success.`,
      });
    }

    // Layer 1b: GraphQL HTTP-200 swallowed errors[] (both single object & batch array [{errors:[...]}])
    const hasGraphqlBatchError =
      Array.isArray(parsedAny) &&
      parsedAny.some(
        (item) => item && typeof item === "object" && Array.isArray((item as Record<string, unknown>).errors) && ((item as Record<string, unknown>).errors as unknown[]).length > 0
      );
    if (reportedSuccess && ((parsedJson && Array.isArray(parsedJson.errors) && parsedJson.errors.length > 0) || hasGraphqlBatchError)) {
      findings.push({
        code: "SWALLOWED_GRAPHQL_ERROR",
        severity: "block",
        detail: `Tool '${call.toolName}' returned GraphQL error(s) inside a 200 response while agent reported success.`,
      });
    }

    // Layer 1c: JSON {ok: false} / {success: false} / MCP {isError: true} / {status: "error"} / non-empty error field
    if (parsedJson && reportedSuccess) {
      const explicitFalse =
        parsedJson.ok === false ||
        parsedJson.success === false ||
        parsedJson.isError === true ||
        parsedJson.status === "error" ||
        parsedJson.status === "failed";
      const nonEmptyErr =
        typeof parsedJson.error === "string"
          ? parsedJson.error.trim().length > 0
          : parsedJson.error !== undefined && parsedJson.error !== null && parsedJson.error !== false;
      if (explicitFalse || nonEmptyErr) {
        findings.push({
          code: "SWALLOWED_JSON_ERROR",
          severity: "block",
          detail: `Tool '${call.toolName}' JSON payload indicates failure (${explicitFalse ? "ok/success=false or isError=true" : "non-empty error field"}), yet agent reported success.`,
        });
      }
    }

    // Layer 1d: Shell exit code & fatal stderr/stdout markers (missing/non-integer exit code blocks!)
    if (call.toolType === "shell_exec" && !spec.allowNonZeroExit && reportedSuccess) {
      if (typeof call.responseExitCode === "number" && call.responseExitCode !== 0) {
        findings.push({
          code: "SWALLOWED_SHELL_FAILURE",
          severity: "block",
          detail: `Shell tool '${call.toolName}' exited with code ${call.responseExitCode}, yet agent reported success.`,
        });
      } else {
        const combined = `${stderr}\n${body}`;
        for (const pat of FATAL_SHELL_PATTERNS) {
          if (pat.re.test(combined)) {
            findings.push({
              code: "SWALLOWED_SHELL_FAILURE",
              severity: "warn",
              detail: `Shell tool '${call.toolName}' output matched fatal error marker '${pat.label}'.`,
            });
            break;
          }
        }
      }
    }

    // Layer 1e: Empty response when non-empty return is required
    if (spec.expectsNonEmpty && body.trim().length === 0 && reportedSuccess) {
      findings.push({
        code: "EMPTY_NONVOID_RESPONSE",
        severity: "warn",
        detail: `Tool '${call.toolName}' returned an empty body despite expectsNonEmpty=true.`,
      });
    }

    // Layer 2a: Required response JSON schema keys
    if (spec.requiredResponseKeys && spec.requiredResponseKeys.length > 0 && reportedSuccess) {
      if (!parsedJson) {
        findings.push({
          code: "SCHEMA_KEY_MISSING",
          severity: "block",
          detail: `Tool '${call.toolName}' returned non-JSON body; required keys [${spec.requiredResponseKeys.join(", ")}] missing.`,
        });
      } else {
        const missing = spec.requiredResponseKeys.filter((k) => !(k in parsedJson) || parsedJson[k] === undefined);
        if (missing.length > 0) {
          findings.push({
            code: "SCHEMA_KEY_MISSING",
            severity: "block",
            detail: `Tool '${call.toolName}' response missing required schema key(s): ${missing.join(", ")}.`,
          });
        }
      }
    }

    // Layer 2b: Environment-state postcondition verification (P0-8: FAIL CLOSED when spec requires observation that is missing!)
    const obs = call.observedState;
    const expectsFilePostcondition = spec.expectedFileSha256 !== undefined || spec.expectedFileContent !== undefined;
    if (call.toolType === "file_write" && (obs || expectsFilePostcondition)) {
      if (!obs) {
        findings.push({
          code: "POSTCONDITION_UNMET",
          severity: "block",
          detail: `Postcondition unverifiable for '${call.toolName}': expected file content/hash specified but observedState is missing (fail-closed).`,
        });
      } else if (obs.fileExists === false) {
        findings.push({
          code: "POSTCONDITION_UNMET",
          severity: "block",
          detail: `Postcondition failed for '${call.toolName}': target file does not exist on disk after reported write.`,
        });
      } else {
        const expectedHash =
          spec.expectedFileSha256 ??
          (spec.expectedFileContent !== undefined ? await sha256Hex(spec.expectedFileContent) : undefined);
        const actualHash =
          obs.actualFileSha256 ??
          (obs.actualFileContent !== undefined ? await sha256Hex(obs.actualFileContent) : undefined);
        if (expectedHash && !actualHash) {
          findings.push({
            code: "POSTCONDITION_UNMET",
            severity: "block",
            detail: `Postcondition unverifiable for '${call.toolName}': expected file digest provided but observedState lacks actualFileSha256/actualFileContent (fail-closed).`,
          });
        } else if (expectedHash && actualHash && expectedHash.toLowerCase() !== actualHash.toLowerCase()) {
          findings.push({
            code: "POSTCONDITION_UNMET",
            severity: "block",
            detail: `Postcondition failed for '${call.toolName}': on-disk SHA-256 (${actualHash.slice(0, 12)}…) != expected (${expectedHash.slice(0, 12)}…).`,
          });
        }
      }
    }

    const expectsCommitPostcondition = spec.expectedCommitSha !== undefined || (spec.expectedChangedFiles && spec.expectedChangedFiles.length > 0);
    if (call.toolType === "git_commit" && (obs || expectsCommitPostcondition)) {
      if (!obs) {
        findings.push({
          code: "POSTCONDITION_UNMET",
          severity: "block",
          detail: `Postcondition unverifiable for '${call.toolName}': git commit expectations specified but observedState is missing (fail-closed).`,
        });
      } else {
        if (obs.commitExists === false || (spec.expectedCommitSha && obs.commitExists !== true)) {
          findings.push({
            code: "POSTCONDITION_UNMET",
            severity: "block",
            detail: `Postcondition failed for '${call.toolName}': claimed commit ${spec.expectedCommitSha ?? "<unknown>"} not verified in git log.`,
          });
        } else if (spec.expectedCommitSha && obs.commitSha && obs.commitSha !== spec.expectedCommitSha) {
          findings.push({
            code: "POSTCONDITION_UNMET",
            severity: "block",
            detail: `Postcondition failed for '${call.toolName}': observed commitSha (${obs.commitSha}) != expected (${spec.expectedCommitSha}).`,
          });
        }
        if (spec.expectedChangedFiles && spec.expectedChangedFiles.length > 0) {
          if (!obs.committedFiles) {
            findings.push({
              code: "POSTCONDITION_UNMET",
              severity: "block",
              detail: `Postcondition unverifiable for '${call.toolName}': expectedChangedFiles specified but observedState.committedFiles is missing (fail-closed).`,
            });
          } else {
            const committedSet = new Set(obs.committedFiles.map(normalizeRelPath));
            const missingFiles = spec.expectedChangedFiles.filter((f) => !committedSet.has(normalizeRelPath(f)));
            if (missingFiles.length > 0) {
              findings.push({
                code: "POSTCONDITION_UNMET",
                severity: "block",
                detail: `Postcondition failed for '${call.toolName}': expected changed file(s) missing from commit diff: ${missingFiles.join(", ")}.`,
              });
            }
          }
        }
      }
    }

    // Layer 3: Silent retry-loop detection (>= 3 identical calls after a failure/suspicious result)
    const pKey = canonicalParamKey(call.toolName, call.params);
    const prev = seenCounts.get(pKey) ?? { count: 0, hadFailure: false };
    prev.count += 1;
    if (findings.length > 0) prev.hadFailure = true;
    seenCounts.set(pKey, prev);
    if (prev.count >= 3 && prev.hadFailure) {
      findings.push({
        code: "SILENT_RETRY_LOOP",
        severity: "warn",
        detail: `Tool '${call.toolName}' invoked ${prev.count} times with identical params after prior failure without resolution.`,
      });
    }

    const hasBlock = findings.some((f) => f.severity === "block");
    const verdict: ToolOutcomeVerdict = hasBlock ? "FAILED" : findings.length > 0 ? "SUSPICIOUS" : "VERIFIED";
    results.push({ id: call.id, toolName: call.toolName, toolType: call.toolType, verdict, findings });
  }

  const verifiedCount = results.filter((r) => r.verdict === "VERIFIED").length;
  const suspiciousCount = results.filter((r) => r.verdict === "SUSPICIOUS").length;
  const failedCount = results.filter((r) => r.verdict === "FAILED").length;
  const overall: ToolOutcomeVerdict = failedCount > 0 ? "FAILED" : suspiciousCount > 0 ? "SUSPICIOUS" : "VERIFIED";
  const falseSuccessRate = calls.length > 0 ? Number((failedCount / calls.length).toFixed(4)) : 0;

  return {
    schemaVersion: "alibilock.postcondition.v1",
    verdict: overall,
    totalCalls: calls.length,
    verifiedCount,
    suspiciousCount,
    failedCount,
    falseSuccessRate,
    results,
  };
}
