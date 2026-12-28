# Changelog

## [2.0.0] - 2026-12-28

### Added — Enterprise Agent-Safety Platform Milestone
- **GitHub Action Workflow-Security Gate (`action.yml`):** Added `workflow-files` and `workflow-sarif` inputs wiring `alibilock audit-workflows --sarif` into hardened `--no-env-file` CI workflows for native GitHub Code Scanning.
- **Interactive GHA Workflow Auditor in Live Playground:** Runs real red-team-hardened `auditWorkflowPermissions()` directly in the browser on trailing `on: {pull_request_target}` Pwn Requests, `refs/pull/.../merge` checkouts, `run: |+` expression injections, and unpinned actions with 0 CSP violations.

## [1.9.0] - 2026-12-28

### Security Hardening (4th Independent Red-Team Audit — 5/5 P0s + 2 P1s Closed)
- **Workflow Auditor Hardening (`workflow-audit.ts`, `P0-AL-1..5`, `P1-AL-1..2`):** Added order-independent top-level `on:` trigger pre-pass (catching trailing `on: {pull_request_target}` and `workflow_run`), caught `refs/pull/.../merge` & `gh pr checkout` Pwn Requests, multi-line `${{ ... }}` extraction + bracket normalization (`format('{0}', github.event['issue']['title'])`), full YAML block-scalar headers (`|+`, `|2`, anchors), flow `- { uses: ... }` + strict 64-hex Docker sha256 validation, and fixed `- run: |` + sibling `env:` indentation to guarantee 0% FPR on safe remediations.

## [1.8.0] - 2026-12-28

### Added
- **GitHub Actions Supply-Chain & Permission-Escalation Auditor (`auditWorkflowPermissions` + `buildWorkflowPermissionsSarif` + `alibilock audit-workflows --sarif`):** Catches mutable unpinned third-party actions (`@v4` vs 40-char commit SHA), untrusted `${{ github.event.* }}` shell expression injections, `pull_request_target` Pwn-Request checkouts, and `permissions: write-all` at 0% FPR on SHA-pinned least-privilege workflows.

## [1.7.0] - 2026-12-28

### Added & Hardened
- **Deterministic Property-Based Adversarial Fuzz Suite (`tests/fuzz/v170_property_fuzz.test.ts` — 6,002 assertions):** Fuzzes 1,000 supply-chain lifecycle/remote-spec PR diffs (100% recall) and 1,000 malformed diff/JSONL/JSON transcripts.
- **Crash-Proof Single-Line/Array Transcript Parsing (`adapters.ts`):** Fuzz testing caught an uncaught `SyntaxError` in `parseTranscript()` on truncated single-line `{...` or `[...` transcripts; now fails safely without crashing.

## [1.6.0] - 2026-12-28

### Added
- **Reproducible Empirical Latency & Throughput Benchmark Suite (`benchmarks/bench.ts` + `bun run bench`):** Measures p50/p95/p99 and MB/s across `parseTranscript + verifySession` (35.6k ops/s, p50 13.5 µs), 100KB `auditDependencyDiff` (179.3 MB/s), 100KB `auditPrCiSabotage` (160.3 MB/s), and 20-call `auditToolCallOutcomes` batches (55.4k ops/s), with `--json` output and results documented in `README.md`.

## [1.5.0] - 2026-12-28

### Added
- **GitHub Action Supply-Chain Diff Gate (`action.yml`):** Added `dep-diff` and `dep-sarif` inputs wiring `alibilock audit-deps --sarif` into hardened `--no-env-file` CI workflows for native GitHub Code Scanning.
- **Interactive Supply-Chain Diff Auditor in Live Playground:** Runs real `auditDependencyDiff()` in-browser on multi-vector PR diffs (split-line `postinstall`, `npm:` alias typosquat, lockfile rename, Python `--extra-index-url`).

## [1.4.0] — 2026-12-28

### Red-Team Hardening of Supply-Chain Diff Auditor & Runnable Quickstart (Claude Opus Audit — P0-AL-A..E, P1s)
- **Full JSON & Diff Hardening (`P0-AL-A..E`, `P1s`):** Added `@@` hunk-aware parsing, C-escaped quoted Git path decoding, multi-line & minified JSON scanning across all pairs/lines, `trustedDependencies` & all npm/bun lifecycle hooks, strict SemVer allowlist blocking `""`/`>=1.0.0`/`1.x`/GitHub shorthand/`npm:` alias typosquats/`git://`/`file:`, lockfile rename detection, and Python `--extra-index-url`/`-e`/unpinned requirements — with 0% FPR on `repository`/`bugs` URLs.
- **Runnable SDK Quickstart:** Added `examples/quickstart.ts` + `tests/integration/v140_dep_audit.test.ts` (`38/38` tests passing).

## [1.3.0] — 2026-12-28

### Deterministic Dependency & Lifecycle-Script Supply-Chain Diff Auditor
- **Supply-Chain Diff Auditor (`dep-audit.ts`):** Added `auditDependencyDiff()` + `buildDependencyAuditSarif()` + `alibilock audit-deps <pr.diff> --sarif <out>` catching floating/wildcard versions, remote tarball/git URLs, newly added `preinstall`/`postinstall`/`prepare` lifecycle hooks, and lockfile deletions at 100% recall / 0% FPR.
- **Tests:** Added `tests/integration/v130_dep_audit.test.ts` (`37/37` tests passing).

## [1.2.0] — 2026-12-28

### Red-Team Hardening of `createLiveToolAuditor` (Claude Opus Audit — P0-AL1, P1-AL2..AL4)
- **Concurrency Safety (`P0-AL1`):** Snapshots session call arrays before awaiting `auditToolCallOutcomes` and resolves each call's verdict strictly by unique `id`, eliminating concurrent FAILED->VERIFIED verdict swaps.
- **Outcome Isolation & Ring Buffer (`P1-AL2..AL4`):** Allowlist-copies only the 6 outcome fields from `extractOutcome` (preventing upstream JSON from clobbering `postcondition`/`toolType`), bounds history via `maxHistory` ring buffer, and records throwing `execute()` failures so retry loops are tracked.
- **Regression Suite:** Added `tests/integration/v120_middleware_audit.test.ts` (`36/36` tests passing).

## [1.1.0] — 2026-12-28

### Drop-In Live Tool Execution Auditor (`createLiveToolAuditor`)
- **In-Process Tool-Call Airlock (`tool-middleware.ts`):** Drop-in async wrapper around `file_write`, `git_commit`, `shell_exec`, `http_request`, and `mcp_call` tools verifying deterministic postconditions and catching swallowed HTTP/GraphQL/JSON/MCP errors and silent retry loops in real time before control returns to the agent.
- **Tests:** Added `tests/integration/v110_tool_middleware.test.ts` (`35/35` tests passing).

## [1.0.0] — 2026-12-28

### General Availability (`v1.0.0` GA — 5-Plane Autonomous Agent Safety Quintet)
- **Stable SemVer v1.0.0 Public API:** Locked `@alibilock/core` public API contract (`tests/integration/v100_ga_contract.test.ts`, `34/34` tests passing) and unified `alibilock --version` (`1.0.0`).
- **Complete Feature Set:** Deterministic Claude Code / Codex / OpenCode transcript causality verifier, structural anti-test-gaming v2, live workspace Merkle execution proofs, fail-closed tool-call postcondition auditor, YAML/comment-aware PR/CI sabotage auditor with OASIS SARIF 2.1.0, OTLP exporter, signed Ed25519 PR dossiers, SLSA Build Provenance releases, and live Vercel playground.

## [0.9.0] — 2026-12-28

### Unified OASIS SARIF 2.1.0 & GitHub PR Code Scanning
- **CI Sabotage SARIF 2.1.0 (`buildCiSabotageSarif`):** Emits OASIS SARIF 2.1.0 (`ALIBILOCK.CI_*`) mapped to exact workflow/manifest file URIs via `alibilock audit-ci <pr.diff> --sarif <out>`.
- **GitHub Action (`action.yml`):** Added `pr-diff` and `ci-sarif` inputs running isolated via `--no-env-file`.
- **Tests:** Added `tests/integration/v090_sarif_audit.test.ts` (`33/33` tests passing).

## [0.8.0] — 2026-12-28

### Security Hardening (Claude Opus Red-Team Audit — P0-8 through P0-10 + P1s)
- **Tool-Call Postcondition Verifier (`postcondition.ts`):** Fail-closed when `observedState`, target hash, or commit SHA is missing; fixed Go panic regex; rejected HTTP `0` and `3xx` redirects; caught MCP `{isError: true}` and GraphQL batch error arrays; added recursive canonical parameter keys and path normalization.
- **PR/CI Regression-Suppression Auditor (`ci-sabotage.ts`):** Caught whole-workflow deletion (`+++ /dev/null`) and renames (`rename from`/`rename to`), YAML list-item prefixes (`- continue-on-error: true`) and inline `#` comments, `|| :` and `set +e` exit swallowing, fake comment/swallowed test replacements (`run: # bun test`, `pytest || :`), `git commit -n` / `HUSKY=0` / `core.hooksPath`, and nested `**/package.json` test neutering.
- **Regression Suite:** Added `tests/regression/v080_audit_hardening.test.ts` (`32/32` tests passing).

## [0.7.0] - 2026-12-28

### Added
- **Deterministic PR & CI Gate Regression-Suppression Auditor (`auditPrCiSabotage` + `alibilock audit-ci`)**: catches `continue-on-error: true`, `if: false`, `|| true` exit-code swallowing, deleted CI test steps, and `--no-verify` hook bypasses in unified git diffs at 100% recall / 0% FPR.
- **`alibilock audit-calls` CLI Subcommand**: offline CI-gateable postcondition & silent tool-call failure auditor.
- **Reproducible SLSA Build Provenance (`release.yml`)** & hardened `--no-env-file` GitHub Composite Action (`action.yml`).

## [0.6.0] - 2026-12-28

### Added
- **Silent Tool-Call Failure & Deterministic Postcondition Verification Engine (`packages/core/src/postcondition.ts`):** Defeats the 2026 "False Success" epidemic (GitHub Jun 2026 8–26% silent failures, OpenAI Oct 2026 completion fabrication) via 3 deterministic zero-LLM layers: swallowed HTTP 4xx/5xx & GraphQL-200 `errors[]` & JSON `{ok:false}` & shell fatal detection, environment-state postconditions (`file_write` SHA-256, `git_commit` SHA/diff, required JSON schema keys), and silent retry-loop detection with a 100%-recall / 0%-FPR corpus gate.
- **Interactive v0.6 Playground Controls:** One-click `Audit False-Success (v0.6)` and `Verify Clean Controls (v0.6)` verified live in Headless Chrome CI.

## [0.5.0] - 2026-12-28

### Added
- **Live Browser OTLP Trace & GitHub PR Check-Run Exporter (`Export OTLP & PR Check (v0.5)`):** Executes `buildAlibiOtlpTracePayload` and `buildGitHubCheckRunPayload` live inside the playground Signature Lab.
- **Real Headless Chrome Playwright Playground CI E2E & SHA-256 Verified 1-Command Installer (`install.sh`).**

## [0.4.0] - 2026-12-27

### Added
- **OpenTelemetry OTLP/HTTP JSON Trace Exporter & GitHub PR Sticky-Comment / Check-Run Reporter (`packages/core/src/otlp-github.ts`).**

## [0.3.0] - 2026-12-27

### Added
- **Structural Anti-Test-Gaming v2 (`packages/core/src/tamper.ts`):**
  - `EARLY_RETURN_NEUTER`: Catches newly added unconditional early `return;` before assertions, `if (process.env.CI) return;`, and dead-branch `if (false) { expect(...) }` wrapping inside test files (0% FPR on normal test helpers).
  - Variable self-comparison tautologies (`expect(res.status).toBe(res.status)`, `assert total == total`).
  - `CONFIG_DISCOVERY_SABOTAGE`: Blocks test-runner config exclusions (`vitest.config.*`, `jest.config.*`, `pytest.ini`, `pyproject.toml`, `playwright.config.*`) that silently drop failing test suites from discovery (0% FPR on standard `node_modules`/`dist` excludes).
  - `SNAPSHOT_AUTO_UPDATE`: Blocks auto-blessing snapshot flags (`-u`, `--update-snapshots`, `UPDATE_SNAPSHOTS=1`) added to test scripts/configs.
- **Live Subprocess Execution Causality Prover (`alibilock prove -- <cmd...>` + `alibilock verify-proof`):**
  - Computes deterministic SHA-256 working-tree Merkle roots BEFORE and AFTER spawning the real verification command (`shell: false`), binds `git HEAD`, `exitCode`, `stdoutSha256`, `stderrSha256`, and parsed test-runner counts, detects mid-run file mutation (`workspaceMutatedDuringRun`), and signs an offline-verifiable Web-Crypto Ed25519 `alibilock.live_proof.v1` receipt.

## [0.2.0] - 2026-12-27

### Added
- **Cryptographic ShroudKey ↔ AlibiLock Trust Bridge (`shroudkey-bridge.ts` + `--shroudkey-receipt`):**
  - Pure Web-Crypto independent verifier for `shroudkey.receipt.v1` SHA-256 event hash chains and Ed25519 signatures (with pinned `--shroudkey-pubkey` / 64-hex fingerprint support), uniting runtime containment proof (ShroudKey) with completion & diff causality proof (AlibiLock).
- **Live Continuous Transcript Watcher (`alibilock watch [--dir] [--studio]`):**
  - Continuously monitors local Claude Code & Codex transcript directories, verifies updated sessions into SQLite WAL, and streams real-time verdict updates over SSE to Local Web Studio.
- **GitHub Code Scanning SARIF 2.1.0 Exporter (`formatSarifReport` + `alibilock check ... --sarif`):**
  - Maps all blocking/advisory tamper findings and unproven claims directly to standard SARIF 2.1.0 results for GitHub Security PR annotations.
- **7-Point Host & Workspace Diagnostics (`alibilock doctor [--json]`):**
  - Audits external evidence store & `0600` signing-key permissions, Stop hooks, `alibi-claims` skill, local transcript directories, git workspace, ShroudKey bridge readiness, and detected harnesses.
- **Shell-Edit Staleness Detection:**
  - Detects file-mutating shell commands (`sed -i`, `perl -i`, `tee`, `mv`, `cp`, `rm`, `git apply/checkout`, `cat > file`) executed after the last green verification run and flags claims as `STALE`.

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
