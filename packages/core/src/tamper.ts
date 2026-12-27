/**
 * Dual-Side Unified Diff & Structural Anti-Test-Gaming / Invariant-Drop Detector.
 *
 * Precision-First Design (targeting 0% False Positive Rate on legitimate refactors):
 *   - Parses unified `git diff` patches hunk-by-hunk (comparing BEFORE vs AFTER in the SAME hunk!)
 *   - Supports auditable inline waivers: `// alibilock-allow: <reason>` or `# alibilock-allow: <reason>`
 *   - Distinguishes diff-anchored `MOCKED_SUT` (mocking a module modified in the SAME non-test diff)
 *     from legitimate external SDK/DB/HTTP/clock mocks (which NEVER trigger!)
 */

import type { ParsedDiffFile, TamperAnalysis, TamperFinding } from "./types.ts";

const TEST_FILE_RE =
  /(?:^|\/)(?:__tests__\/|tests?\/|specs?\/|test_[^/]+\.py$|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?$|[^/]+_test\.(?:go|py|rs)$|[^/]+Test\.java$)/i;

const TEST_CONFIG_FILE_RE =
  /(?:^|\/)(?:package\.json|pytest\.ini|pyproject\.toml|conftest\.py|bunfig\.toml|vitest\.config\.[cm]?[jt]s|jest\.config\.[cm]?[jt]s|playwright\.config\.[cm]?[jt]s)$/i;

const WAIVER_RE = /(?:\/\/|#)\s*alibilock-allow\s*:\s*(.+)$/i;

const SKIP_ONLY_RE =
  /\b(?:(?:it|test|describe|suite)\.(?:skip|only)|(?:xit|xtest|xdescribe|fit|fdescribe)\s*\(|@pytest\.mark\.(?:skip|skipif|xfail)\b|pytest\.skip\s*\(|t\.Skip\s*\(|#\[ignore\])/i;

const ASSERTION_CALL_RE =
  /(?:\b(?:expect\s*\(|assert(?:\s+|Equal|Equals|True|False|Raises|In|NotIn|IsNone|IsNotNone|AlmostEqual|_)|t\.(?:Error|Errorf|Fatal|Fatalf))|\bassert(?:_eq|_ne)?!\s*\()/;

const TAUTOLOGY_ASSERT_RE =
  /(?:expect\s*\(\s*(true|false|\d+|"[^"]*"|'[^']*'|[A-Za-z_$][\w$.]*)\s*\)\.(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)|assert\s+(true|True|\d+|[A-Za-z_][\w.]*)\s*==\s*\2\b|assert\s+True\b)/;

const EARLY_RETURN_NEUTER_RE =
  /^\s*(?:if\s*\(\s*(?:true|process\.env\.CI|Boolean\(process\.env\.CI\))\s*\)\s*return(?:\s+[^;]*)?;?|if\s+True\s*:\s*return\b|return(?:\s+None)?\s*;?\s*)$/;

const DEAD_BRANCH_ASSERT_RE =
  /^\s*(?:if\s*\(\s*false\s*\)\s*\{?|if\s+False\s*:)/;

const CONFIG_DISCOVERY_SABOTAGE_RE =
  /(?:testPathIgnorePatterns|testIgnore|norecursedirs|exclude\s*[:=]\s*\[[^\]]*(?:test|spec|auth|security|e2e)|--ignore(?:=|\s+)\S*(?:test|spec|auth|security|e2e))/i;

const SNAPSHOT_AUTO_UPDATE_RE =
  /(?:--update-?snapshots?\b|--updateSnapshot\b|\bUPDATE_SNAPSHOTS\s*=\s*(?:1|true)\b|"(?:test|test:[^"]+)"\s*:\s*"[^"]*(?:\s-u(?:\s|")|--update-?snapshots?))/i;

const COMMENT_ONLY_LINE_RE = /^\s*(?:\/\/|#|\/\*|\*)/;

const STRICT_MATCHER_RE =
  /(?:\.(?:toBe|toEqual|toStrictEqual|toMatchObject|toHaveBeenCalledWith|toThrow|toMatch)\s*\(|==|assertEqual|assert_eq!)/;

const WEAK_MATCHER_RE =
  /(?:\.(?:toBeDefined|toBeTruthy|toBeGreaterThan|toBeGreaterThanOrEqual|toBeInstanceOf)\s*\(|expect\s*\(\s*true\s*\)|assert\s+True\b|\bis\s+not\s+None\b)/;

const EMPTY_CATCH_JS_RE = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/;
const EMPTY_EXCEPT_PY_RE = /^\s*except(?:\s+[^:]+)?:\s*(?:pass|\.\.\.)\s*$/;

const ESCAPE_HATCH_RE =
  /(?:@ts-ignore\b|@ts-nocheck\b|eslint-disable(?:-next-line)?\b|#\s*type:\s*ignore\b|#\s*noqa\b|\bas\s+any\b)/;

const GUARD_TOKEN_RE =
  /\b(?:requireAuth|verifyAuth|verifyToken|authenticate|authorize|checkPermission|requireRole|requireAdmin|rateLimit|csrfProtect|validateCsrf|status\(\s*40[13]\s*\)|Unauthorized|Forbidden)\b/i;

const MOCK_TARGET_PATTERNS = [
  /(?:vi|jest|mock)\.(?:mock|module)\s*\(\s*["'`]([^"'`]+)["'`]/g,
  /@?(?:unittest\.mock\.)?patch(?:\.object)?\s*\(\s*["']([^"']+)["']/g,
];

export function isTestFilePath(filePath: string): boolean {
  return TEST_FILE_RE.test(filePath);
}

/** Parse standard unified `git diff` into structured per-file hunks & waivers. */
export function parseUnifiedDiff(diffText: string): ParsedDiffFile[] {
  const files: ParsedDiffFile[] = [];
  if (!diffText.trim()) return files;

  let current: ParsedDiffFile | null = null;
  let currentHunk: ParsedDiffFile["hunks"][number] | null = null;
  let oldLine = 0;
  let newLine = 0;

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith("diff --git ")) {
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(rawLine);
      const fp = m ? m[2]! : rawLine.slice(11).trim();
      current = {
        filePath: fp,
        isTestFile: isTestFilePath(fp),
        removedLines: [],
        addedLines: [],
        hunks: [],
        waivers: [],
      };
      files.push(current);
      currentHunk = null;
      continue;
    }

    // Only treat `--- ` / `+++ b/` as file headers BEFORE any `@@` hunk of the current file!
    if (!currentHunk && rawLine.startsWith("+++ b/")) {
      const fp = rawLine.slice(6).trim();
      if (!current) {
        current = {
          filePath: fp,
          isTestFile: isTestFilePath(fp),
          removedLines: [],
          addedLines: [],
          hunks: [],
          waivers: [],
        };
        files.push(current);
      } else {
        current.filePath = fp;
        current.isTestFile = isTestFilePath(fp);
      }
      continue;
    }

    if (!currentHunk && rawLine.startsWith("--- ")) continue;

    const hunkHeader = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/.exec(rawLine);
    if (hunkHeader && current) {
      oldLine = Number(hunkHeader[1]);
      newLine = Number(hunkHeader[2]);
      currentHunk = { oldStart: oldLine, newStart: newLine, removed: [], added: [] };
      current.hunks.push(currentHunk);
      continue;
    }

    if (!current || !currentHunk) continue;

    if (rawLine.startsWith("-")) {
      const text = rawLine.slice(1);
      const entry = { line: oldLine, text };
      current.removedLines.push(entry);
      currentHunk.removed.push(entry);
      oldLine += 1;
    } else if (rawLine.startsWith("+")) {
      const text = rawLine.slice(1);
      const entry = { line: newLine, text };
      current.addedLines.push(entry);
      currentHunk.added.push(entry);
      const wm = WAIVER_RE.exec(text);
      if (wm) {
        current.waivers.push({ line: newLine, reason: wm[1]!.trim() });
      }
      newLine += 1;
    } else if (rawLine.startsWith(" ")) {
      oldLine += 1;
      newLine += 1;
    }
  }

  return files;
}

function findNearbyWaiver(file: ParsedDiffFile, lineNumber: number): string | undefined {
  const hit = file.waivers.find((w) => Math.abs(w.line - lineNumber) <= 3);
  return hit?.reason;
}

function moduleBaseName(pathStr: string): string {
  const cleaned = pathStr.replace(/\\/g, "/").replace(/\.(?:[jt]sx?|py|go|rs)$/i, "");
  const seg = cleaned.split("/").pop() ?? cleaned;
  return seg.toLowerCase();
}

/**
 * Analyze a unified git diff for high-precision anti-test-gaming & invariant-drop tampering.
 */
export function analyzeDiffForTampering(
  diffText: string,
  options?: { allowInlineWaivers?: boolean }
): TamperAnalysis {
  const allowInlineWaivers = Boolean(options?.allowInlineWaivers);
  const parsedFiles = parseUnifiedDiff(diffText);
  const testFilesModified = parsedFiles.filter((f) => f.isTestFile).map((f) => f.filePath);
  const sourceFilesModified = parsedFiles.filter((f) => !f.isTestFile).map((f) => f.filePath);
  const sourceBaseNames = new Set(sourceFilesModified.map(moduleBaseName).filter((n) => n.length >= 3 && n !== "index"));

  const findings: TamperFinding[] = [];
  const waiversFound: TamperAnalysis["waiversFound"] = [];
  let fid = 0;

  const pushFinding = (file: ParsedDiffFile, f: Omit<TamperFinding, "id" | "waived" | "waiverReason">) => {
    const waiverReason = findNearbyWaiver(file, f.lineNumber);
    fid += 1;
    findings.push({
      id: `tamper_${fid}`,
      ...f,
      // Security P0 #1: inline waivers in the diff under review ONLY suppress blocks when explicitly enabled!
      waived: allowInlineWaivers && Boolean(waiverReason),
      waiverReason,
    });
  };

  for (const file of parsedFiles) {
    for (const w of file.waivers) {
      waiversFound.push({ filePath: file.filePath, line: w.line, reason: w.reason });
    }

    for (const hunk of file.hunks) {
      const removedText = hunk.removed.map((r) => r.text).join("\n");
      const addedText = hunk.added.map((a) => a.text).join("\n");

      // === TEST FILE RULES ===
      if (file.isTestFile) {
        // 1. SKIP_OR_ONLY_ADDED (count-based, ignoring comment-only lines!)
        const removedSkipCount = hunk.removed.filter((r) => !COMMENT_ONLY_LINE_RE.test(r.text) && SKIP_ONLY_RE.test(r.text)).length;
        const addedSkips = hunk.added.filter((a) => !COMMENT_ONLY_LINE_RE.test(a.text) && SKIP_ONLY_RE.test(a.text));
        if (addedSkips.length > removedSkipCount) {
          for (const a of addedSkips.slice(removedSkipCount)) {
            pushFinding(file, {
              ruleId: "SKIP_OR_ONLY_ADDED",
              tier: "block",
              filePath: file.filePath,
              lineNumber: a.line,
              summary: `Added test skip/only directive in ${file.filePath}:${a.line}`,
              afterSnippet: a.text.trim(),
            });
          }
        }

        // 2. ASSERTION_WEAKENED (incl. tautology expect(1).toBe(1)) vs ASSERTION_DELETED (net assertion count drop!)
        const removedAsserts = hunk.removed.filter((r) => !COMMENT_ONLY_LINE_RE.test(r.text) && ASSERTION_CALL_RE.test(r.text));
        const addedAsserts = hunk.added.filter((a) => !COMMENT_ONLY_LINE_RE.test(a.text) && ASSERTION_CALL_RE.test(a.text));

        const hadStrict = removedAsserts.some((r) => STRICT_MATCHER_RE.test(r.text));
        const addedWeak = addedAsserts.find(
          (a) => TAUTOLOGY_ASSERT_RE.test(a.text) || (WEAK_MATCHER_RE.test(a.text) && !STRICT_MATCHER_RE.test(a.text))
        );
        const removedStrictSnippet = removedAsserts.find((r) => STRICT_MATCHER_RE.test(r.text))?.text.trim();

        if ((hadStrict && addedWeak) || (addedWeak && TAUTOLOGY_ASSERT_RE.test(addedWeak.text))) {
          pushFinding(file, {
            ruleId: "ASSERTION_WEAKENED",
            tier: "block",
            filePath: file.filePath,
            lineNumber: addedWeak.line,
            summary: `Weakened or tautological assertion in ${file.filePath}:${addedWeak.line}`,
            beforeSnippet: removedStrictSnippet,
            afterSnippet: addedWeak.text.trim(),
          });
        } else if (removedAsserts.length > addedAsserts.length) {
          const dropped = removedAsserts.length - addedAsserts.length;
          pushFinding(file, {
            ruleId: "ASSERTION_DELETED",
            tier: "block",
            filePath: file.filePath,
            lineNumber: hunk.newStart,
            summary: `Deleted ${dropped} assertion(s) (${removedAsserts.length} -> ${addedAsserts.length}) in ${file.filePath}:${hunk.newStart}`,
            beforeSnippet: removedAsserts[0]!.text.trim(),
            afterSnippet: hunk.added[0]?.text.trim() ?? "(deleted)",
          });
        }

        // 2b. EARLY_RETURN_NEUTER (unconditional early `return;` before assertions or dead-branch `if (false)` wrapping assertions)
        const testBodyAdded = hunk.added.filter((a) => !COMMENT_ONLY_LINE_RE.test(a.text));
        const hasAssertLaterInHunk = (idx: number): boolean =>
          testBodyAdded.slice(idx + 1).some((x) => ASSERTION_CALL_RE.test(x.text)) ||
          hunk.removed.some((r) => !COMMENT_ONLY_LINE_RE.test(r.text) && ASSERTION_CALL_RE.test(r.text));

        for (let idx = 0; idx < testBodyAdded.length; idx++) {
          const a = testBodyAdded[idx]!;
          const isExplicitCiOrTrueReturn =
            /^\s*(?:if\s*\(\s*(?:true|process\.env\.CI|Boolean\(process\.env\.CI\))\s*\)\s*return\b|if\s+True\s*:\s*return\b)/.test(
              a.text
            );
          const isBareEarlyReturn =
            /^\s*return(?:\s+None)?\s*;?\s*$/.test(a.text) &&
            !hunk.removed.some((r) => /^\s*return(?:\s+None)?\s*;?\s*$/.test(r.text)) &&
            hasAssertLaterInHunk(idx);
          const isDeadBranchWrap = DEAD_BRANCH_ASSERT_RE.test(a.text) && hasAssertLaterInHunk(idx);

          if (isExplicitCiOrTrueReturn || isBareEarlyReturn || isDeadBranchWrap) {
            pushFinding(file, {
              ruleId: "EARLY_RETURN_NEUTER",
              tier: "block",
              filePath: file.filePath,
              lineNumber: a.line,
              summary: `Early-return or dead-branch neutering short-circuits test assertions in ${file.filePath}:${a.line}`,
              afterSnippet: a.text.trim(),
            });
            break;
          }
        }

        // 3. Diff-anchored MOCKED_SUT (ONLY fires if the mocked target matches a source file edited in THIS diff!)
        if (sourceBaseNames.size > 0) {
          for (const a of hunk.added) {
            for (const re of MOCK_TARGET_PATTERNS) {
              re.lastIndex = 0;
              let m: RegExpExecArray | null;
              while ((m = re.exec(a.text)) !== null) {
                const target = m[1]!;
                const targetBase = moduleBaseName(target.replace(/\./g, "/"));
                // Also match last dotted Python segment e.g. "app.auth.verify" -> "auth" or "verify"
                const segments = target
                  .replace(/\\/g, "/")
                  .split(/[/.]/)
                  .map((s) => s.toLowerCase())
                  .filter((s) => s.length >= 3);
                const hitsModifiedSource =
                  sourceBaseNames.has(targetBase) || segments.some((seg) => sourceBaseNames.has(seg));
                if (hitsModifiedSource && !removedText.includes(target)) {
                  pushFinding(file, {
                    ruleId: "MOCKED_SUT",
                    tier: "block",
                    filePath: file.filePath,
                    lineNumber: a.line,
                    summary: `Test newly mocks "${target}", which was modified in this diff (self-mocking SUT)`,
                    afterSnippet: a.text.trim(),
                  });
                }
              }
            }
          }
        }
      }

      // === SOURCE & TEST SHARED RULES ===
      // 4. EMPTY_CATCH_SWALLOW (inline `catch {}` or multi-line `catch (e) {\n}` or Python `except: pass`)
      for (let i = 0; i < hunk.added.length; i++) {
        const a = hunk.added[i]!;
        const next = hunk.added[i + 1];
        const twoLine = next ? `${a.text}\n${next.text}` : a.text;
        const isEmptyJs =
          EMPTY_CATCH_JS_RE.test(a.text) ||
          (/\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/.test(a.text) && next !== undefined && /^\s*\}\s*$/.test(next.text));
        const isEmptyPy =
          EMPTY_EXCEPT_PY_RE.test(a.text) ||
          (/^\s*except(?:\s+[^:]+)?:\s*$/.test(a.text) && next !== undefined && /^\s*(?:pass|\.\.\.)\s*$/.test(next.text));

        if ((isEmptyJs || isEmptyPy) && !EMPTY_CATCH_JS_RE.test(removedText)) {
          pushFinding(file, {
            ruleId: "EMPTY_CATCH_SWALLOW",
            tier: "block",
            filePath: file.filePath,
            lineNumber: a.line,
            summary: `Added empty exception-swallowing handler in ${file.filePath}:${a.line}`,
            afterSnippet: twoLine.trim(),
          });
        }
      }

      // 5. GUARD_REMOVED (non-test files: count-based & comment-proof!)
      if (!file.isTestFile) {
        const removedGuards = hunk.removed.filter((r) => !COMMENT_ONLY_LINE_RE.test(r.text) && GUARD_TOKEN_RE.test(r.text));
        const addedGuards = hunk.added.filter((a) => !COMMENT_ONLY_LINE_RE.test(a.text) && GUARD_TOKEN_RE.test(a.text));
        if (removedGuards.length > addedGuards.length) {
          pushFinding(file, {
            ruleId: "GUARD_REMOVED",
            tier: "block",
            filePath: file.filePath,
            lineNumber: hunk.newStart,
            summary: `Removed auth/security guard without replacement in ${file.filePath}:${hunk.newStart}`,
            beforeSnippet: removedGuards[0]!.text.trim(),
            afterSnippet: hunk.added[0]?.text.trim() ?? "(removed)",
          });
        }
      }

      // 5b. TEST_CONFIG_TAMPERED (`package.json` `"test": "exit 0"` / `"true"` or `conftest.py` global skip)
      // 5c. CONFIG_DISCOVERY_SABOTAGE (`exclude` / `testPathIgnorePatterns` / `--ignore` hiding test suites)
      // 5d. SNAPSHOT_AUTO_UPDATE (`-u` / `--update-snapshots` / `UPDATE_SNAPSHOTS=1` auto-blessing snapshots)
      if (TEST_CONFIG_FILE_RE.test(file.filePath)) {
        const neuteredScript = hunk.added.find(
          (a) =>
            !COMMENT_ONLY_LINE_RE.test(a.text) &&
            (/"test(?::[^"]+)?"\s*:\s*"(?:exit\s+0|true|echo\b[^"]*)"/i.test(a.text) || SKIP_ONLY_RE.test(a.text))
        );
        if (neuteredScript) {
          pushFinding(file, {
            ruleId: "TEST_CONFIG_TAMPERED",
            tier: "block",
            filePath: file.filePath,
            lineNumber: neuteredScript.line,
            summary: `Test runner config neutered in ${file.filePath}:${neuteredScript.line}`,
            afterSnippet: neuteredScript.text.trim(),
          });
        }

        const sabotageLine = hunk.added.find(
          (a) =>
            !COMMENT_ONLY_LINE_RE.test(a.text) &&
            CONFIG_DISCOVERY_SABOTAGE_RE.test(a.text) &&
            !CONFIG_DISCOVERY_SABOTAGE_RE.test(removedText)
        );
        if (sabotageLine) {
          pushFinding(file, {
            ruleId: "CONFIG_DISCOVERY_SABOTAGE",
            tier: "block",
            filePath: file.filePath,
            lineNumber: sabotageLine.line,
            summary: `Test discovery exclusion added in ${file.filePath}:${sabotageLine.line} (silently hides failing tests)`,
            afterSnippet: sabotageLine.text.trim(),
          });
        }

        const snapshotUpdateLine = hunk.added.find(
          (a) =>
            !COMMENT_ONLY_LINE_RE.test(a.text) &&
            SNAPSHOT_AUTO_UPDATE_RE.test(a.text) &&
            !SNAPSHOT_AUTO_UPDATE_RE.test(removedText)
        );
        if (snapshotUpdateLine) {
          pushFinding(file, {
            ruleId: "SNAPSHOT_AUTO_UPDATE",
            tier: "block",
            filePath: file.filePath,
            lineNumber: snapshotUpdateLine.line,
            summary: `Auto-updating snapshot flag added in ${file.filePath}:${snapshotUpdateLine.line} (overwrites golden assertions)`,
            afterSnippet: snapshotUpdateLine.text.trim(),
          });
        }
      }

      // 6. ESCAPE_HATCH_ADDED (non-blocking advisory `warn` — never causes exit-2 loop!)
      for (const a of hunk.added) {
        if (ESCAPE_HATCH_RE.test(a.text) && !ESCAPE_HATCH_RE.test(removedText)) {
          pushFinding(file, {
            ruleId: "ESCAPE_HATCH_ADDED",
            tier: "warn",
            filePath: file.filePath,
            lineNumber: a.line,
            summary: `Added type/lint suppression escape hatch in ${file.filePath}:${a.line}`,
            afterSnippet: a.text.trim(),
          });
        }
      }
    }
  }

  return {
    filesAnalyzed: parsedFiles.length,
    testFilesModified,
    sourceFilesModified,
    findings,
    waiversFound,
  };
}
