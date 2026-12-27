/**
 * AlibiLock v1.2.0 — Red-Team Hardened Drop-In Live Coding-Agent Tool Execution Auditor (`createLiveToolAuditor`).
 *
 * Hardened against ALL Claude Opus v1.1.0 audit findings (P0-AL1, P1-AL2..AL4):
 *   - P0-AL1: Snapshots `calls` before awaiting `auditToolCallOutcomes` AND looks up THIS call strictly by `id` (zero concurrent verdict swap!)
 *   - P1-AL2: Allowlist-copies ONLY the 6 outcome keys from `extractOutcome`, preventing upstream JSON from overwriting `postcondition`/`toolType`/`id`
 *   - P1-AL3: Bounded ring-buffer history (`maxHistory`, default 500) preventing unbounded O(n^2) memory/CPU growth
 *   - P1-AL4: Captures thrown `execute()` exceptions as failed tool calls so throwing retry loops are audited and trip `SILENT_RETRY_LOOP`.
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
  /** Maximum session call history retained in memory (default: 500). */
  maxHistory?: number;
  /** Optional observer invoked after every audited tool call. */
  onAudit?: (result: ToolCallOutcomeResult) => void;
}

export interface AuditedToolInvocation<TResult> {
  toolName: string;
  toolType: ToolCallType;
  params?: Record<string, unknown>;
  postcondition?: ToolPostconditionSpec;
  execute: () => Promise<TResult>;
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
  run<TResult>(invocation: AuditedToolInvocation<TResult>): Promise<{ value: TResult; audit: ToolCallOutcomeResult }>;
  history(): ToolCallOutcomeResult[];
  reset(): void;
}

export function createLiveToolAuditor(opts: LiveToolAuditOptions = {}): LiveToolAuditor {
  const throwOnFailure = opts.throwOnFailure !== false;
  const throwOnSuspicious = opts.throwOnSuspicious === true;
  const maxHistory = Number.isInteger(opts.maxHistory) && (opts.maxHistory ?? 0) > 0 ? opts.maxHistory! : 500;
  const calls: ToolCallOutcomeInput[] = [];
  const results: ToolCallOutcomeResult[] = [];
  let seq = 0;

  const pushBounded = <T>(arr: T[], item: T) => {
    arr.push(item);
    if (arr.length > maxHistory) arr.shift();
  };

  return {
    async run<TResult>(invocation: AuditedToolInvocation<TResult>) {
      const id = `call_${++seq}`;
      let value: TResult;
      try {
        value = await invocation.execute();
      } catch (err) {
        // P1-AL4: Record throwing execute() failures so retry loops are tracked
        const errMsg = String((err as { message?: unknown } | null)?.message ?? err);
        const failedInput: ToolCallOutcomeInput = {
          id,
          toolName: invocation.toolName,
          toolType: invocation.toolType,
          params: invocation.params,
          postcondition: invocation.postcondition,
          responseExitCode: -1,
          stderr: errMsg,
          agentReportedSuccess: true,
        };
        pushBounded(calls, failedInput);
        const snap = calls.slice();
        const report = await auditToolCallOutcomes(snap);
        const mine = report.results.find((r) => r.id === id);
        if (mine) {
          pushBounded(results, mine);
          opts.onAudit?.(mine);
        }
        throw err;
      }

      const extracted = invocation.extractOutcome(value) ?? {};
      // P1-AL2: Explicitly pick ONLY allowed outcome keys; fixed fields cannot be overridden by upstream JSON!
      const input: ToolCallOutcomeInput = {
        id,
        toolName: invocation.toolName,
        toolType: invocation.toolType,
        params: invocation.params,
        postcondition: invocation.postcondition,
        ...(extracted.responseStatusCode !== undefined ? { responseStatusCode: extracted.responseStatusCode } : {}),
        ...(extracted.responseExitCode !== undefined ? { responseExitCode: extracted.responseExitCode } : {}),
        ...(extracted.responseBody !== undefined ? { responseBody: extracted.responseBody } : {}),
        ...(extracted.stderr !== undefined ? { stderr: extracted.stderr } : {}),
        ...(extracted.observedState !== undefined ? { observedState: extracted.observedState } : {}),
        ...(extracted.agentReportedSuccess !== undefined ? { agentReportedSuccess: extracted.agentReportedSuccess } : {}),
      };

      pushBounded(calls, input);
      // P0-AL1: Snapshot live array AND look up strictly by unique call `id`!
      const snapshot = calls.slice();
      const report = await auditToolCallOutcomes(snapshot);
      const latest = report.results.find((r) => r.id === id);
      if (!latest) {
        throw new Error(`[AlibiLock] Internal audit lookup failed for call '${id}'.`);
      }

      pushBounded(results, latest);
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
