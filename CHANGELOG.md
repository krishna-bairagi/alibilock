# Changelog

## [0.1.0] - 2026-12-27

### Added
- **`@alibilock/core` (Zero-Dependency Deterministic Verification Engine):**
  - Multi-harness transcript normalizer supporting real Claude Code (`~/.claude/projects/**/*.jsonl`), Codex CLI (`~/.codex/sessions/**/*.jsonl`), OpenCode, and canonical JSONL streams.
  - Command classifier & output parser for `pytest`, `vitest`, `jest`, `bun test`, `go test`, `cargo test`, `tsc`, `mypy`, `pyright`, `eslint`, `ruff`, `biome`, and browser tools — including exact narrowing flag detection (`-k`, `--only`, `-t`, `--grep`, `-run`, single-file targets).
  - Two-tier deterministic Claim Extractor (`alibi-claims` fenced JSON block + strict affirmative grammar ignoring hedging/caveat prose).
  - Dual-side unified diff & structural anti-test-gaming detector (`SKIP_OR_ONLY_ADDED`, `ASSERTION_DELETED`, `ASSERTION_WEAKENED`, diff-anchored `MOCKED_SUT`, `EMPTY_CATCH_SWALLOW`, `GUARD_REMOVED`, advisory `ESCAPE_HATCH_ADDED`, and auditable `// alibilock-allow:` inline waivers).
  - Chronological Causality & Stop-Hook Prover (`SUPPORTED`, `STALE`, `NARROWED`, `CONTRADICTED`, `TAMPERED`, `UNSUPPORTED`, `WAIVED`) with a SQLite-persisted Loop-Breaker Circuit (max 2 autonomous Exit-2 retries before clean human escalation).
  - Web-Crypto Ed25519 Signed PR Evidence Dossier generator, pinned-signer verifier, and Markdown PR formatter.
- **`@alibilock/daemon` & `alibilock` CLI:**
  - External SQLite WAL Evidence Store, Honesty Leaderboard by harness & model, isolated `git worktree` `recheck` runner, authenticated SSE Local Web Studio (`127.0.0.1:7441`), 12-command CLI, Stop-hook installers (`claude`, `codex`, `opencode`), `alibi-claims` skill installer, and 1-line reusable GitHub Action (`action.yml`).
- **Dual Precision Corpus Gate & Hosted Live Browser Playground:**
  - 10 adversarial gaslighting traces (100% recall) + 8 hard negative controls (0% false-positive `exit 2` block rate).
  - Hosted public Vercel Playground running the real bundled `@alibilock/core` engine directly in-browser with zero mocks.
