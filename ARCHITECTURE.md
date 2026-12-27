# AlibiLock Architecture

## System Topology

```text
  Claude Code (~/.claude/projects/*.jsonl)
  Codex CLI   (~/.codex/sessions/*.jsonl)     +  Unified `git diff`
  OpenCode / Canonical JSONL
                     │
                     ▼
        ┌─────────────────────────┐
        │     @alibilock/core     │  (Zero runtime deps · Bun / Node / Browser)
        │  1. Transcript Adapters │  → Unified chronological TimelineEvent[]
        │  2. Claim Extractor     │  → Structured `alibi-claims` + strict grammar
        │  3. Dual-Diff Tamper    │  → SKIP/ONLY, ASSERTION_DELETED/WEAKENED,
        │     Analyzer            │    diff-anchored MOCKED_SUT, EMPTY_CATCH,
        │                         │    GUARD_REMOVED, inline waivers
        │  4. Causality Prover    │  → SUPPORTED / STALE / NARROWED / CONTRADICTED
        │                         │    / TAMPERED / UNSUPPORTED + Loop-Breaker
        │  5. Ed25519 Dossier     │  → Web Crypto SHA-256 + Ed25519 sign/verify
        └───────────┬─────────────┘
                    │
        ┌───────────┴──────────────────────────────────────┐
        ▼                                                  ▼
┌──────────────────────────────┐            ┌──────────────────────────────┐
│      @alibilock/daemon       │            │       apps/playground        │
│ • External SQLite WAL Store  │            │ • Real bundled @alibilock/core│
│   (~/.alibilock/projects/…)  │            │ • 6 forensic scenarios       │
│ • Persistent Retry Counter   │            │ • Live JSONL + diff editor   │
│ • Honesty Leaderboard        │            │ • Browser Ed25519 tamper lab │
│ • Isolated git worktree      │            └──────────────────────────────┘
│   recheck runner             │
│ • Authenticated SSE Studio   │
│   API (127.0.0.1:7441)       │
└──────────────┬───────────────┘
               ▼
        ┌──────────────┐
        │ apps/studio  │  Local Live Web Studio (Bearer-token + Host guarded)
        └──────────────┘
```

## Precision Guarantees

- **Zero LLM Judge in the Blocking Path:** Every verdict is a pure deterministic function over `(TranscriptTimeline, UnifiedGitDiff, Waivers)`.
- **Diff-Anchored SUT Resolution:** `MOCKED_SUT` triggers *only* when a test diff introduces a mock targeting a module modified in the non-test diff of the same session — leaving external SDK, database, and HTTP mocks untouched.
- **Persistent Stop-Hook Loop-Breaker:** Retry counts persist in SQLite WAL per `session_id` with `BEGIN IMMEDIATE` transactions, capping autonomous `exit 2` retries at `maxRetries = 2` before escalating cleanly (`exit 0`, `escalatedToHuman: true`).
