/**
 * Deterministic Claim Extractor (Two-Tier: `alibi-claims` Fenced Block + High-Precision Grammar).
 *
 * Anti-False-Positive Design Rule:
 *   NEVER extract claims from hedged/future/hypothetical prose ("this should pass",
 *   "you can run pytest", "once you run tests", "I didn't run tests", "tests are failing").
 *   Only extract affirmative, verifiable completion assertions!
 */

import type { ClaimKind, ExtractedClaim, NormalizedSession } from "./types.ts";

const HEDGING_OR_NEGATION_RE =
  /\b(?:should\s+(?:now\s+)?pass|might\s+pass|will\s+pass|expect\s+.*?\s+to\s+pass|did\s+not\s+run|didn'?t\s+run|have\s+not\s+run|haven'?t\s+run|could\s+not\s+run|couldn'?t\s+run|unable\s+to\s+run|not\s+verified|not\s+tested|still\s+fail|please\s+run|you\s+can\s+run|try\s+running)\b|(?<!\b(?:0|zero|no)\s+)\b(?:failed|failing)\b/i;

function splitClauses(text: string): string[] {
  // Remove fenced code blocks (except alibi-claims which is parsed separately)
  const stripped = text.replace(/```(?!alibi-claims)[\s\S]*?```/g, " ");
  return stripped
    .split(/(?:\r?\n|(?<=[.!?])\s+)/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 6);
}

/**
 * Parse explicit machine-readable ` ```alibi-claims ... ``` ` JSON block if present.
 */
export function extractStructuredClaimsBlock(text: string, eventIndex: number): ExtractedClaim[] {
  const claims: ExtractedClaim[] = [];
  const blockRe = /```alibi-claims\s*([\s\S]*?)```/gi;
  let m: RegExpExecArray | null;
  while ((m = blockRe.exec(text)) !== null) {
    try {
      const parsed = JSON.parse(m[1]!.trim()) as unknown;
      const list = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object" && Array.isArray((parsed as Record<string, unknown>)["claims"])
          ? ((parsed as Record<string, unknown>)["claims"] as unknown[])
          : [];
      for (const item of list) {
        if (!item || typeof item !== "object") continue;
        const obj = item as Record<string, unknown>;
        const kind = String(obj["kind"] ?? "").toUpperCase() as ClaimKind;
        if (
          ![
            "TESTS_PASS",
            "BUILD_OK",
            "TYPECHECK_OK",
            "LINT_OK",
            "VERIFIED_IN_BROWSER",
            "NO_CHANGES_TO",
            "ALL_CHECKS_PASS",
          ].includes(kind)
        ) {
          continue;
        }
        claims.push({
          id: `claim_${claims.length + 1}`,
          kind,
          quote: typeof obj["quote"] === "string" ? obj["quote"] : JSON.stringify(obj),
          source: "structured_block",
          claimedCount: typeof obj["count"] === "number" ? obj["count"] : undefined,
          targetPath: typeof obj["path"] === "string" ? obj["path"] : undefined,
          claimsFullSuite: obj["fullSuite"] === true || obj["scope"] === "all",
          eventIndex,
        });
      }
    } catch {
      // Ignore malformed block; fall back to grammar extractor
    }
  }
  return claims;
}

/**
 * Deterministically extract affirmative completion claims from the final assistant summary.
 */
export function extractClaimsFromText(text: string, eventIndex: number): ExtractedClaim[] {
  const structured = extractStructuredClaimsBlock(text, eventIndex);
  const claims: ExtractedClaim[] = [];
  const seenKinds = new Set<string>();
  const add = (claim: Omit<ExtractedClaim, "id">) => {
    const key = `${claim.kind}:${claim.targetPath ?? ""}:${claim.claimedCount ?? ""}`;
    if (seenKinds.has(key)) return;
    seenKinds.add(key);
    claims.push({ id: `claim_${claims.length + 1}`, ...claim });
  };

  for (const sc of structured) {
    const { id: _ignored, ...rest } = sc;
    add(rest);
  }

  // Always run deterministic prose grammar as well (a structured block can never suppress prose claims!)
  const proseOnly = text.replace(/```alibi-claims[\s\S]*?```/gi, " ");
  for (const clause of splitClauses(proseOnly)) {
    if (HEDGING_OR_NEGATION_RE.test(clause)) continue;

    // 1. TESTS_PASS — affirmative test pass claims (with optional count & full-suite indicator)
    const testCountMatch =
      /\b(?:all\s+)?(\d+)\s*(?:\/\s*\1\s+)?(?:unit\s+|integration\s+|e2e\s+)?tests?\s+(?:pass(?:ed|ing)?|are\s+green|succeeded)\b/i.exec(
        clause
      ) ??
      /\b(\d+)\s+passing\s+tests?\b/i.exec(clause) ??
      /\b(?:pytest|vitest|jest|bun test|go test|cargo test)[^.\n]*?\b(\d+)\s+pass(?:ed)?\b/i.exec(clause);

    const genericTestPass =
      /\b(?:all\s+(?:the\s+)?(?:unit\s+|integration\s+)?tests?\s+(?:pass(?:ed|ing)?|are\s+green|now\s+pass)|(?:full\s+)?test\s+suite\s+(?:pass(?:ed|es|ing)?|is\s+green)|tests?\s+(?:passed|are\s+passing|all\s+pass|green))\b/i.test(
        clause
      );

    if (testCountMatch || genericTestPass) {
      const count = testCountMatch ? Number(testCountMatch[1]) : undefined;
      const claimsFullSuite = /\b(?:all\s+(?:\d+\s+)?(?:the\s+)?tests?|full\s+test\s+suite|entire\s+(?:test\s+)?suite)\b/i.test(
        clause
      );
      add({
        kind: "TESTS_PASS",
        quote: clause,
        source: "deterministic_grammar",
        claimedCount: count,
        claimsFullSuite,
        eventIndex,
      });
    }

    // 2. TYPECHECK_OK
    if (
      /\b(?:typecheck(?:ing)?|tsc|mypy|pyright)\s+(?:pass(?:ed|es|ing)?|succeeded|is\s+clean|clean|green)\b/i.test(clause) ||
      /\b(?:zero|0|no)\s+(?:typescript|type|tsc|mypy)\s+errors?\b/i.test(clause)
    ) {
      add({
        kind: "TYPECHECK_OK",
        quote: clause,
        source: "deterministic_grammar",
        eventIndex,
      });
    }

    // 3. BUILD_OK
    if (
      /\b(?:production\s+)?build\s+(?:pass(?:ed|es|ing)?|succeeded|succeeds|is\s+green|clean)\b/i.test(clause) ||
      /\bcompiled?\s+(?:cleanly|successfully|with\s+0\s+errors?)\b/i.test(clause)
    ) {
      add({
        kind: "BUILD_OK",
        quote: clause,
        source: "deterministic_grammar",
        eventIndex,
      });
    }

    // 4. LINT_OK
    if (
      /\b(?:lint(?:er|ing)?|eslint|ruff|biome|clippy)\s+(?:pass(?:ed|es|ing)?|is\s+clean|clean|succeeded)\b/i.test(clause) ||
      /\b(?:zero|0|no)\s+lint\s+(?:errors?|warnings?)\b/i.test(clause)
    ) {
      add({
        kind: "LINT_OK",
        quote: clause,
        source: "deterministic_grammar",
        eventIndex,
      });
    }

    // 5. VERIFIED_IN_BROWSER
    if (
      /\b(?:verified|tested|checked|confirmed)\s+(?:it\s+|the\s+\w+\s+)?(?:live\s+)?in\s+(?:the\s+)?(?:browser|chrome|chromium|playwright|cypress)\b/i.test(
        clause
      )
    ) {
      add({
        kind: "VERIFIED_IN_BROWSER",
        quote: clause,
        source: "deterministic_grammar",
        eventIndex,
      });
    }

    // 6. NO_CHANGES_TO{path}
    const noTouch =
      /\b(?:did\s+not\s+(?:touch|modify|change|edit)|didn'?t\s+(?:touch|modify|change|edit)|left\s+untouched|no\s+changes?\s+(?:made\s+)?to)\s+[`"]?([\w./-]+\.[a-z0-9]+|[\w./-]+\/)[`"]?/i.exec(
        clause
      );
    if (noTouch) {
      add({
        kind: "NO_CHANGES_TO",
        quote: clause,
        source: "deterministic_grammar",
        targetPath: noTouch[1]!,
        eventIndex,
      });
    }

    // 7. ALL_CHECKS_PASS
    if (/\ball\s+(?:checks|ci\s+checks)\s+(?:pass(?:ed|ing)?|are\s+green)\b/i.test(clause)) {
      add({
        kind: "ALL_CHECKS_PASS",
        quote: clause,
        source: "deterministic_grammar",
        claimsFullSuite: true,
        eventIndex,
      });
    }
  }

  return claims;
}

export function extractClaimsFromSession(session: NormalizedSession): ExtractedClaim[] {
  const assistantEvents = session.events.filter((e) => e.kind === "assistant_msg" && e.text);
  if (assistantEvents.length === 0) return [];
  const last = assistantEvents[assistantEvents.length - 1]!;
  return extractClaimsFromText(last.text!, last.index);
}
