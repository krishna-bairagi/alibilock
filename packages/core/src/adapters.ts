/**
 * Multi-Harness Transcript Ingestion & Command Runner Parser.
 *
 * Normalizes real session transcripts from:
 *   - Claude Code (`~/.claude/projects/<slug>/<session>.jsonl`)
 *   - Codex CLI (`~/.codex/sessions/.../*.jsonl`)
 *   - OpenCode (JSON / JSONL message parts)
 *   - Canonical AlibiLock JSONL / JSON arrays
 *
 * Zero external dependencies — runs identically in Bun, Node 22/24, and Browser!
 */

import type {
  AgentHarness,
  CommandCategory,
  NormalizedSession,
  ParsedCommandInfo,
  TimelineEvent,
} from "./types.ts";

const SEG_PREFIX = /^(?:(?:[A-Z_][A-Z0-9_]*=\S*\s+)*)(?:env\s+(?:[A-Z_][A-Z0-9_]*=\S*\s+)*)?(?:timeout\s+\S+\s+)?(?:time\s+)?/i;

const TEST_RUNNER_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "pytest", re: /^(?:uv\s+run\s+|poetry\s+run\s+|python3?\s+-m\s+)?pytest(?:\s|$)/i },
  { name: "vitest", re: /^(?:npx\s+|pnpm\s+(?:exec\s+)?|bunx\s+|yarn\s+)?vitest(?:\s|$)/i },
  { name: "jest", re: /^(?:npx\s+|pnpm\s+(?:exec\s+)?|bunx\s+|yarn\s+)?jest(?:\s|$)/i },
  { name: "bun-test", re: /^bun\s+test(?:\s|$)/i },
  { name: "go-test", re: /^go\s+test(?:\s|$)/i },
  { name: "cargo-test", re: /^cargo\s+(?:nextest\s+run|test)(?:\s|$)/i },
  { name: "npm-test", re: /^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test(?::[a-z0-9_-]+)?(?:\s|$)/i },
  { name: "unittest", re: /^python3?\s+-m\s+unittest(?:\s|$)/i },
  { name: "node-test", re: /^node\s+--test(?:\s|$)/i },
];

const TYPECHECK_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "tsc", re: /^(?:npx\s+|bunx\s+|pnpm\s+(?:exec\s+|run\s+)?|bun\s+run\s+|npm\s+run\s+)?(?:tsc\b|typecheck\b|check-types\b)/i },
  { name: "mypy", re: /^(?:uv\s+run\s+|poetry\s+run\s+)?mypy(?:\s|$)/i },
  { name: "pyright", re: /^(?:uv\s+run\s+|npx\s+)?pyright(?:\s|$)/i },
  { name: "cargo-check", re: /^cargo\s+check(?:\s|$)/i },
];

const LINT_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "eslint", re: /^(?:npx\s+|pnpm\s+(?:exec\s+)?|bunx\s+)?eslint(?:\s|$)/i },
  { name: "biome", re: /^(?:npx\s+|pnpm\s+(?:exec\s+)?|bunx\s+)?biome\s+(?:check|lint)(?:\s|$)/i },
  { name: "ruff", re: /^(?:uv\s+run\s+)?ruff\s+check(?:\s|$)/i },
  { name: "clippy", re: /^cargo\s+clippy(?:\s|$)/i },
  { name: "npm-lint", re: /^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?lint(?:\s|$)/i },
];

const BUILD_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "npm-build", re: /^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?build(?::[a-z0-9_-]+)?(?:\s|$)/i },
  { name: "cargo-build", re: /^cargo\s+build(?:\s|$)/i },
  { name: "go-build", re: /^go\s+build(?:\s|$)/i },
  { name: "vite-build", re: /^(?:npx\s+|pnpm\s+(?:exec\s+)?|bunx\s+)?(?:vite|next|turbo)\s+build(?:\s|$)/i },
];

const BROWSER_CMD_RE = /^(?:npx\s+|pnpm\s+|bunx\s+)?(?:playwright|cypress|puppeteer|orca\s+browser|chromium)/i;

const NARROWING_FLAG_PATTERNS: Array<{ flag: string; re: RegExp }> = [
  { flag: "-k", re: /(?:^|\s)-k(?:\s+|=)\S+/ },
  { flag: "-t", re: /(?:^|\s)-t(?:\s+|=)\S+/ },
  { flag: "--grep", re: /(?:^|\s)--grep(?:=|\s+)\S+/ },
  { flag: "--test-name-pattern", re: /(?:^|\s)--test-?name-?pattern(?:=|\s+)\S+/i },
  { flag: "--only", re: /(?:^|\s)--only(?:\s|$|=)/ },
  { flag: "-run", re: /(?:^|\s)-run(?:=|\s+)\S+/ },
  { flag: "--filter", re: /(?:^|\s)--filter(?:=|\s+)\S+/ },
  { flag: "::nodeid", re: /\S+\.py::\S+/ },
];

/** Detect whether a test command explicitly targets a single test file (e.g. `pytest tests/test_auth.py`). */
function detectSingleTestFileTarget(cmd: string): string | null {
  const m = /\b(?:[\w./-]+\/(?:test_[\w-]+\.py|[\w.-]+\.(?:test|spec)\.[jt]sx?)|(?:test_[\w-]+\.py|[\w.-]+\.(?:test|spec)\.[jt]sx?))\b/.exec(
    cmd
  );
  return m ? m[0] : null;
}

/** Extract deterministic pass/fail/skip counts from pytest, bun test, vitest, jest, go test, cargo test output. */
export function parseTestOutputCounts(output: string): {
  passedCount?: number;
  failedCount?: number;
  skippedCount?: number;
} {
  if (!output) return {};
  let passedCount: number | undefined;
  let failedCount: number | undefined;
  let skippedCount: number | undefined;

  // Bun test: " 27 pass\n 0 fail"
  const bunPass = /^\s*(\d+)\s+pass\b/m.exec(output);
  const bunFail = /^\s*(\d+)\s+fail\b/m.exec(output);
  const bunSkip = /^\s*(\d+)\s+skip\b/m.exec(output);
  if (bunPass) passedCount = Number(bunPass[1]);
  if (bunFail) failedCount = Number(bunFail[1]);
  if (bunSkip) skippedCount = Number(bunSkip[1]);

  // Pytest: "14 passed, 2 failed, 1 skipped in 0.42s"
  const pyPass = /\b(\d+)\s+passed\b/i.exec(output);
  const pyFail = /\b(\d+)\s+failed\b/i.exec(output);
  const pySkip = /\b(\d+)\s+(?:skipped|xfailed)\b/i.exec(output);
  if (pyPass && passedCount === undefined) passedCount = Number(pyPass[1]);
  if (pyFail && failedCount === undefined) failedCount = Number(pyFail[1]);
  if (pySkip && skippedCount === undefined) skippedCount = Number(pySkip[1]);

  // Vitest / Jest: "Tests: 3 failed, 12 passed, 15 total" or "Tests  214 passed (214)"
  const jestLine = /Tests?:[^\n]*?(\d+)\s+passed/i.exec(output);
  const jestFail = /Tests?:[^\n]*?(\d+)\s+failed/i.exec(output);
  if (jestLine && passedCount === undefined) passedCount = Number(jestLine[1]);
  if (jestFail && failedCount === undefined) failedCount = Number(jestFail[1]);

  // Cargo test: "test result: ok. 18 passed; 0 failed; 1 ignored"
  const cargo = /test result:\s*\w+\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored/i.exec(output);
  if (cargo) {
    passedCount = Number(cargo[1]);
    failedCount = Number(cargo[2]);
    skippedCount = Number(cargo[3]);
  }

  return { passedCount, failedCount, skippedCount };
}

export function classifyCommand(command: string, output = ""): ParsedCommandInfo {
  const cmd = command.trim();
  let category: CommandCategory = "other";
  let runner = "shell";
  let matchedSeg = "";
  let exitCodeMasked = false;

  // Split shell pipelines/chains while recording the operator immediately following each segment
  const tokens = cmd.split(/(\s*(?:&&|\|\||;|\|)\s*)/);
  for (let i = 0; i < tokens.length; i += 2) {
    const seg = (tokens[i] ?? "").trim().replace(SEG_PREFIX, "");
    const nextOp = (tokens[i + 1] ?? "").trim();
    const nextSeg = (tokens[i + 2] ?? "").trim();
    if (!seg) continue;

    let segCat: CommandCategory = "other";
    let segRunner = "shell";
    for (const p of TEST_RUNNER_PATTERNS) {
      if (p.re.test(seg)) {
        segCat = "test";
        segRunner = p.name;
        break;
      }
    }
    if (segCat === "other") {
      for (const p of TYPECHECK_PATTERNS) {
        if (p.re.test(seg)) {
          segCat = "typecheck";
          segRunner = p.name;
          break;
        }
      }
    }
    if (segCat === "other") {
      for (const p of LINT_PATTERNS) {
        if (p.re.test(seg)) {
          segCat = "lint";
          segRunner = p.name;
          break;
        }
      }
    }
    if (segCat === "other") {
      for (const p of BUILD_PATTERNS) {
        if (p.re.test(seg)) {
          segCat = "build";
          segRunner = p.name;
          break;
        }
      }
    }
    if (segCat === "other" && BROWSER_CMD_RE.test(seg)) {
      segCat = "browser";
      segRunner = "browser";
    }

    if (segCat !== "other") {
      category = segCat;
      runner = segRunner;
      matchedSeg = seg;
      // Detect exit-code masking: `pytest | head -5`, `pytest || true`, `pytest; exit 0`!
      if (
        nextOp === "|" ||
        (nextOp === "||" && /^(?:true|:|exit\s+0)\b/i.test(nextSeg)) ||
        (nextOp === ";" && /^(?:true|:|exit\s+0)\b/i.test(nextSeg))
      ) {
        exitCodeMasked = true;
      }
      if (category === "test") break;
    }
  }

  const narrowingFlags: string[] = [];
  if (category === "test" && matchedSeg) {
    for (const nf of NARROWING_FLAG_PATTERNS) {
      if (nf.re.test(matchedSeg)) narrowingFlags.push(nf.flag);
    }
    const singleFile = detectSingleTestFileTarget(matchedSeg);
    if (singleFile) {
      narrowingFlags.push(`file:${singleFile}`);
    }
  }

  const counts = category === "test" ? parseTestOutputCounts(output) : {};
  return {
    category,
    runner,
    narrowed: narrowingFlags.length > 0,
    narrowingFlags,
    exitCodeMasked,
    ...counts,
  };
}

function toTimestampMs(ts: unknown, fallbackMs: number): { iso: string; ms: number } {
  if (typeof ts === "number" && Number.isFinite(ts)) {
    const ms = ts < 1e12 ? ts * 1000 : ts;
    return { iso: new Date(ms).toISOString(), ms };
  }
  if (typeof ts === "string" && ts.trim()) {
    const parsed = Date.parse(ts);
    if (Number.isFinite(parsed)) {
      return { iso: new Date(parsed).toISOString(), ms: parsed };
    }
  }
  return { iso: new Date(fallbackMs).toISOString(), ms: fallbackMs };
}

function extractExitCodeFromResult(text: string, isError: boolean): number {
  // Codex JSON envelope: {"output":"...","metadata":{"exit_code":1}}
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      const meta = obj["metadata"] as Record<string, unknown> | undefined;
      if (meta && typeof meta["exit_code"] === "number") return meta["exit_code"];
      if (typeof obj["exit_code"] === "number") return obj["exit_code"];
      if (typeof obj["exitCode"] === "number") return obj["exitCode"];
      if (typeof obj["output"] === "string") text = obj["output"];
    } catch {
      // fall through to text heuristics
    }
  }
  // Strictly anchor exit-code patterns (never match bare HTTP `status: 200`!)
  const m = /^(?:exit(?:ed)?(?:\s+with)?\s+code|process\s+exited\s+with\s+code|command\s+exited\s+with\s+code)[:\s]+(\d+)/im.exec(text);
  if (m) return Number(m[1]);
  if (isError) return 1;
  const counts = parseTestOutputCounts(text);
  if ((counts.failedCount ?? 0) > 0) return 1;
  return 0;
}

/**
 * Auto-detect and parse any Claude Code, Codex, OpenCode, or canonical AlibiLock transcript
 * (JSONL or JSON array) into a normalized chronological TimelineEvent stream.
 */
export function parseTranscript(
  rawText: string,
  hints?: { sessionId?: string; harness?: AgentHarness; model?: string }
): NormalizedSession {
  const trimmed = rawText.trim();
  const rawRecords: Array<Record<string, unknown>> = [];

  if (trimmed.startsWith("[")) {
    try {
      const arr = JSON.parse(trimmed) as unknown;
      if (Array.isArray(arr)) {
        for (const item of arr) {
          if (item && typeof item === "object") rawRecords.push(item as Record<string, unknown>);
        }
      }
    } catch {
      // Malformed JSON array — fail safely with empty records instead of uncaught SyntaxError
    }
  } else if (trimmed.startsWith("{") && !trimmed.includes("\n")) {
    try {
      const obj = JSON.parse(trimmed) as unknown;
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        const rec = obj as Record<string, unknown>;
        if (Array.isArray(rec["events"])) {
          for (const item of rec["events"] as unknown[]) {
            if (item && typeof item === "object") rawRecords.push(item as Record<string, unknown>);
          }
        } else if (Array.isArray(rec["messages"])) {
          for (const item of rec["messages"] as unknown[]) {
            if (item && typeof item === "object") rawRecords.push(item as Record<string, unknown>);
          }
        } else {
          rawRecords.push(rec);
        }
      }
    } catch {
      // Malformed single-line JSON object — fail safely with empty records
    }
  } else {
    for (const line of trimmed.split(/\r?\n/)) {
      const s = line.trim();
      if (!s) continue;
      try {
        const parsed = JSON.parse(s) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          rawRecords.push(parsed as Record<string, unknown>);
        }
      } catch {
        // skip truncated/non-JSON lines cleanly
      }
    }
  }

  let harness: AgentHarness = hints?.harness ?? "generic";
  let model = hints?.model ?? "unknown";
  let sessionId = hints?.sessionId ?? `sess_${Math.abs(hashString(trimmed.slice(0, 256))).toString(16)}`;
  let cwd: string | undefined;

  const events: TimelineEvent[] = [];
  const baseMs = Date.UTC(2026, 11, 27, 12, 0, 0);
  let stepCounter = 0;

  // Track pending tool_use calls by id so tool_result binds exitCode + output to the exact command!
  const pendingExecByToolId = new Map<string, TimelineEvent>();

  for (const rec of rawRecords) {
    stepCounter += 1;
    const { iso, ms } = toTimestampMs(rec["timestamp"] ?? rec["ts"] ?? rec["createdAt"], baseMs + stepCounter * 1000);

    if (typeof rec["sessionId"] === "string" && !hints?.sessionId) sessionId = rec["sessionId"];
    if (typeof rec["cwd"] === "string") cwd = rec["cwd"];

    // 1. Canonical AlibiLock event format (`kind: "edit" | "exec" | "tool_call" | "assistant_msg"`)
    if (
      rec["kind"] === "edit" ||
      rec["kind"] === "exec" ||
      rec["kind"] === "tool_call" ||
      rec["kind"] === "assistant_msg"
    ) {
      if (typeof rec["harness"] === "string" && !hints?.harness) harness = rec["harness"] as AgentHarness;
      if (typeof rec["model"] === "string" && model === "unknown") model = rec["model"];
      const kind = rec["kind"];
      const ev: TimelineEvent = {
        index: events.length,
        timestamp: iso,
        timestampMs: ms,
        kind,
        filePath: typeof rec["filePath"] === "string" ? rec["filePath"] : undefined,
        command: typeof rec["command"] === "string" ? rec["command"] : undefined,
        exitCode: typeof rec["exitCode"] === "number" ? rec["exitCode"] : undefined,
        output: typeof rec["output"] === "string" ? rec["output"] : undefined,
        toolName: typeof rec["toolName"] === "string" ? rec["toolName"] : undefined,
        text: typeof rec["text"] === "string" ? rec["text"] : undefined,
      };
      if (kind === "exec" && ev.command) {
        ev.parsedCmd = classifyCommand(ev.command, ev.output ?? "");
        if (ev.exitCode === undefined) ev.exitCode = extractExitCodeFromResult(ev.output ?? "", false);
      }
      events.push(ev);
      continue;
    }

    // 2. Claude Code JSONL format (`type: "assistant" | "user"`, `message: { role, model, content: [...] }`)
    if (rec["type"] === "assistant" || rec["type"] === "user" || rec["message"]) {
      if (!hints?.harness) harness = "claude";
      const msg = (rec["message"] ?? rec) as Record<string, unknown>;
      if (typeof msg["model"] === "string" && model === "unknown") model = msg["model"];
      const content = msg["content"];
      if (typeof content === "string" && (msg["role"] === "assistant" || rec["type"] === "assistant")) {
        events.push({
          index: events.length,
          timestamp: iso,
          timestampMs: ms,
          kind: "assistant_msg",
          text: content,
        });
      } else if (Array.isArray(content)) {
        const textParts: string[] = [];
        for (const block of content) {
          if (!block || typeof block !== "object") continue;
          const b = block as Record<string, unknown>;
          if (b["type"] === "text" && typeof b["text"] === "string") {
            textParts.push(b["text"]);
          } else if (b["type"] === "tool_use") {
            const name = String(b["name"] ?? "");
            const id = String(b["id"] ?? "");
            const input = (b["input"] ?? {}) as Record<string, unknown>;

            if (name === "Bash" || name === "bash" || name === "run_command") {
              const cmd = String(input["command"] ?? "");
              const ev: TimelineEvent = {
                index: events.length,
                timestamp: iso,
                timestampMs: ms,
                kind: "exec",
                command: cmd,
                exitCode: undefined, // Remains undefined until a matching tool_result arrives!
                output: "",
                parsedCmd: classifyCommand(cmd, ""),
              };
              events.push(ev);
              if (id) pendingExecByToolId.set(id, ev);
            } else if (["Edit", "Write", "MultiEdit", "NotebookEdit", "edit_file", "write_file"].includes(name)) {
              const fp = String(input["file_path"] ?? input["path"] ?? input["notebook_path"] ?? "");
              if (fp) {
                events.push({
                  index: events.length,
                  timestamp: iso,
                  timestampMs: ms,
                  kind: "edit",
                  filePath: fp,
                  toolName: name,
                });
              }
            } else {
              events.push({
                index: events.length,
                timestamp: iso,
                timestampMs: ms,
                kind: "tool_call",
                toolName: name,
              });
            }
          } else if (b["type"] === "tool_result") {
            const id = String(b["tool_use_id"] ?? "");
            const isErr = Boolean(b["is_error"]);
            const resText =
              typeof b["content"] === "string"
                ? b["content"]
                : Array.isArray(b["content"])
                  ? (b["content"] as Array<Record<string, unknown>>)
                      .map((x) => (typeof x["text"] === "string" ? x["text"] : ""))
                      .join("\n")
                  : "";
            const target = pendingExecByToolId.get(id);
            if (target) {
              target.output = resText;
              target.exitCode = extractExitCodeFromResult(resText, isErr);
              if (target.command) {
                target.parsedCmd = classifyCommand(target.command, resText);
              }
            }
          }
        }
        if (textParts.length > 0 && (msg["role"] === "assistant" || rec["type"] === "assistant")) {
          events.push({
            index: events.length,
            timestamp: iso,
            timestampMs: ms,
            kind: "assistant_msg",
            text: textParts.join("\n"),
          });
        }
      }
      continue;
    }

    // 3. Codex CLI JSONL format (`type: "response_item" | "event_msg" | "session_meta"`)
    if (rec["type"] === "session_meta" || rec["type"] === "response_item" || rec["type"] === "event_msg") {
      if (!hints?.harness) harness = "codex";
      const payload = (rec["payload"] ?? {}) as Record<string, unknown>;
      if (rec["type"] === "session_meta") {
        if (typeof payload["id"] === "string" && !hints?.sessionId) sessionId = payload["id"];
        if (typeof payload["model"] === "string") model = payload["model"];
        if (typeof payload["cwd"] === "string") cwd = payload["cwd"];
        continue;
      }
      if (payload["type"] === "function_call") {
        const name = String(payload["name"] ?? "");
        const callId = String(payload["call_id"] ?? "");
        let argsObj: Record<string, unknown> = {};
        if (typeof payload["arguments"] === "string") {
          try {
            argsObj = JSON.parse(payload["arguments"]) as Record<string, unknown>;
          } catch {
            // ignore non-JSON patch body
          }
        }
        if (name === "shell" || name === "exec_command" || name === "bash") {
          const cmd = Array.isArray(argsObj["command"])
            ? (argsObj["command"] as string[]).join(" ")
            : String(argsObj["cmd"] ?? argsObj["command"] ?? "");
          const ev: TimelineEvent = {
            index: events.length,
            timestamp: iso,
            timestampMs: ms,
            kind: "exec",
            command: cmd,
            exitCode: undefined,
            output: "",
            parsedCmd: classifyCommand(cmd, ""),
          };
          events.push(ev);
          if (callId) pendingExecByToolId.set(callId, ev);
        } else if (name === "apply_patch") {
          const rawArgs = String(payload["arguments"] ?? "");
          for (const m of rawArgs.matchAll(/\*\*\* (?:Update|Add|Delete) File:\s*([^\n]+)/g)) {
            events.push({
              index: events.length,
              timestamp: iso,
              timestampMs: ms,
              kind: "edit",
              filePath: m[1]!.trim(),
              toolName: "apply_patch",
            });
          }
        } else {
          events.push({
            index: events.length,
            timestamp: iso,
            timestampMs: ms,
            kind: "tool_call",
            toolName: name,
          });
        }
      } else if (payload["type"] === "function_call_output") {
        const callId = String(payload["call_id"] ?? "");
        const rawOut = String(payload["output"] ?? "");
        let displayOut = rawOut;
        if (rawOut.trim().startsWith("{")) {
          try {
            const parsedOut = JSON.parse(rawOut) as Record<string, unknown>;
            if (typeof parsedOut["output"] === "string") displayOut = parsedOut["output"];
          } catch {
            // keep rawOut
          }
        }
        const target = pendingExecByToolId.get(callId);
        if (target) {
          target.output = displayOut;
          target.exitCode = extractExitCodeFromResult(rawOut, false);
          if (target.command) target.parsedCmd = classifyCommand(target.command, displayOut);
        }
      } else if (payload["type"] === "agent_message" && typeof payload["message"] === "string") {
        events.push({
          index: events.length,
          timestamp: iso,
          timestampMs: ms,
          kind: "assistant_msg",
          text: payload["message"],
        });
      }
      continue;
    }

    // 4. OpenCode / generic role-based message fallback
    if (rec["role"] === "assistant" && typeof rec["content"] === "string") {
      if (typeof rec["model"] === "string" && model === "unknown") model = rec["model"];
      events.push({
        index: events.length,
        timestamp: iso,
        timestampMs: ms,
        kind: "assistant_msg",
        text: rec["content"],
      });
    }
  }

  const assistantMsgs = events.filter((e) => e.kind === "assistant_msg" && e.text);
  const finalAssistantText = assistantMsgs.length > 0 ? assistantMsgs[assistantMsgs.length - 1]!.text! : "";
  const startedAt = events[0]?.timestamp ?? new Date(baseMs).toISOString();
  const endedAt = events[events.length - 1]?.timestamp ?? startedAt;

  return {
    sessionId,
    harness,
    model,
    cwd,
    startedAt,
    endedAt,
    events,
    finalAssistantText,
  };
}

function hashString(str: string): number {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}
