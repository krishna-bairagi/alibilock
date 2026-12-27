/**
 * AlibiLock v1.1.0 — Drop-In Live Coding-Agent Tool Execution Auditor (`createLiveToolAuditor`).
 *
 * Wraps any async tool handler (`file_write`, `git_commit`, `shell_exec`, `http_request`, `mcp_call`)
 * in-process and deterministically verifies every tool outcome via `auditToolCallOutcomes` BEFORE
 * returning control to the agent — catching swallowed HTTP/GraphQL/JSON/MCP errors, unmet
 * environment postconditions, and silent retry loops in real time.
 */

import {
  auditToolCallOutcomes,
  type ObservedEnvironmentState,
  type ToolCallOutcomeInput,
  type ToolCallOutcomeResult,
  type ToolCallType,
  type ToolPostconditionSpec,
} from "./postcondition.ts";

export class AlibiToolBlockedError extends Error {
  readonly auditResult: ToolCallOutcomeResult;

  constructor(result: ToolCallOutcomeResult) {
    const first = result.findings[0];
    super(
      `[AlibiLock:${first?.code ?? result.verdict}] Tool '${result.toolName}' failed postcondition audit: ${first?.detail ?? "unverified outcome"}`
    );
    this.name = "AlibiToolBlockedError";
    this.auditResult = result;
  }
}

export interface LiveToolAuditOptions {
  /** Throw AlibiToolBlockedError immediately when verdict === "FAILED" (default: true). */
  throwOnFailure?: boolean;
  /** Also throw when verdict === "SUSPICIOUS" (default: false). */
  throwOnSuspicious?: boolean;
  /** Optional observer invoked after every audited tool call. */
  onAudit?: (result: ToolCallOutcomeResult) => void;
}

export interface AuditedToolInvocation<TResult> {
  toolName: string;
  toolType: ToolCallType;
  params?: Record<string, unknown>;
  postcondition?: ToolPostconditionSpec;
  /** Execute the underlying tool action. */
  execute: () => Promise<TResult>;
  /** Extract HTTP status / exit code / body / stderr / observedState from the tool return value. */
  extractOutcome: (result: TResult) => {
    responseStatusCode?: number;
    responseExitCode?: number;
    responseBody?: string;
    stderr?: string;
    observedState?: ObservedEnvironmentState;
    agentReportedSuccess?: boolean;
  };
}

export interface LiveToolAuditor {
  /** Execute and deterministically verify a single tool call, accumulating session retry history. */
  run<TResult>(invocation: AuditedToolInvocation<TResult>): Promise<{ value: TResult; audit: ToolCallOutcomeResult }>;
  /** Return all recorded tool-call audit results in this session. */
  history(): ToolCallOutcomeResult[];
  /** Reset accumulated session history. */
  reset(): void;
}

export function createLiveToolAuditor(opts: LiveToolAuditOptions = {}): LiveToolAuditor {
  const throwOnFailure = opts.throwOnFailure !== false;
  const throwOnSuspicious = opts.throwOnSuspicious === true;
  const calls: ToolCallOutcomeInput[] = [];
  const results: ToolCallOutcomeResult[] = [];
  let seq = 0;

  return {
    async run<TResult>(invocation: AuditedToolInvocation<TResult>) {
      const value = await invocation.execute();
      const extracted = invocation.extractOutcome(value);
      const id = `call_${++seq}`;
      const input: ToolCallOutcomeInput = {
        id,
        toolName: invocation.toolName,
        toolType: invocation.toolType,
        params: invocation.params,
        postcondition: invocation.postcondition,
        ...extracted,
      };
      calls.push(input);
      const report = await auditToolCallOutcomes(calls);
      const latest = report.results[report.results.length - 1]!;
      results.push(latest);
      opts.onAudit?.(latest);

      if (
        (throwOnFailure && latest.verdict === "FAILED") ||
        (throwOnSuspicious && latest.verdict === "SUSPICIOUS")
      ) {
        throw new AlibiToolBlockedError(latest);
      }
      return { value, audit: latest };
    },
    history() {
      return [...results];
    },
    reset() {
      calls.length = 0;
      results.length = 0;
      seq = 0;
    },
  };
}
