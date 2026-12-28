# AlibiLock

[![CI](https://github.com/krishna-bairagi/alibilock/actions/workflows/ci.yml/badge.svg)](https://github.com/krishna-bairagi/alibilock/actions/workflows/ci.yml)
[![Release & SLSA](https://github.com/krishna-bairagi/alibilock/actions/workflows/release.yml/badge.svg)](https://github.com/krishna-bairagi/alibilock/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)

> **Your coding agent said *"✅ All 214 tests pass."* AlibiLock proves whether that's true.**
>
> **Deterministic Coding-Agent Claim, Transcript Causality & Anti-Test-Gaming Verifier + False-Positive-Proof Stop-Hook Loop, Local Web Studio, Ed25519 PR Evidence Dossiers & Live Browser Playground** for `Claude Code`, `Codex`, and `OpenCode`.

### [Try the Live Interactive Browser Playground →](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app)

*(Runs the real bundled `@alibilock/core v0.7.0` verification engine + Web Crypto Ed25519 + OTLP & GitHub PR Check-Run exporter directly in your browser — zero mocks, zero backend upload.)*

### 3-Second SHA-256 Verified Install (`v0.7.0`)

```bash
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/alibilock/main/install.sh | sh
alibilock demo
```

### New in `v0.7.0`: Deterministic Silent Tool-Call Failure & Postcondition Verifier

Defeats the 2026 'False Success' epidemic (`auditToolCallOutcomes`): catches swallowed HTTP 4xx/5xx, GraphQL HTTP-200 `errors[]`, JSON `{ok:false}`, unverified `file_write` SHA-256 hashes, empty `git_commit` diffs, and silent retry loops at 100% recall / 0% FPR.

```bash
alibilock audit-calls tool-calls.json --json
```


### Part of the 5-Layer Autonomous Agent Safety Quintet (`v0.7.0`)

| Plane | Flagship | Live Browser Playground | Responsibility |
| :--- | :--- | :--- | :--- |
| **1. Secrets & Egress** | **[ShroudKey](https://github.com/krishna-bairagi/shroudkey)** | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | Ghost tokens, SigV4, Tier-2 TLS, MCP rug-pull & Dual-Lattice Trifecta |
| **2. Code Causality** | **`AlibiLock`** | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | Coding-agent transcript causality, anti-test-gaming & PR dossiers |
| **3. Internal SQL** | **[RowLatch](https://github.com/krishna-bairagi/rowlatch)** | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Postgres/MySQL/SQLite FK cascades, DDL locks, SQL grain & CAS UNDO |
| **4. External APIs** | **[IdemSeal](https://github.com/krishna-bairagi/idemseal)** | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | Side-effect idempotency, 504 read-back, webhooks, Escrow & LIFO sagas |
| **5. Browser / DOM** | **[DomClamp](https://github.com/krishna-bairagi/domclamp)** | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | DOM TOCTOU witness, hidden-AXTree firewall & Live 5-Plane Quintet Studio |
| **6. IaC / Terraform** | **[PlanLatch](https://github.com/krishna-bairagi/planlatch)** | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Terraform & OpenTofu state-lineage, backup-cut & Ed25519 apply airlock |
| **7. Release / Artifacts** | **[RefLatch](https://github.com/krishna-bairagi/reflatch)** | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | npm / PyPI / Git outbound release airlock (`.tgz`/`.whl`/`.tar.gz` + `git-receive-pack`) |

> Track all 5 Flagships, live playgrounds & CI status on the **[AI Lab Radar Dashboard](https://ai-lab-radar-krishna-bairagis-projects-3d510404.vercel.app)**.

---

## Why AlibiLock Exists

Every developer using autonomous coding agents (`claude`, `codex`, `opencode`) hits the same trust collapse every week. The agent finishes with *"✅ All 48 tests pass, ready to merge"* — and none of it holds up:

- **`STALE`:** Tests passed at 12:00:05, then the agent edited `src/auth.ts` 13 seconds later without re-running them.
- **`NARROWED`:** It ran `pytest -k test_login` (3 tests) and reported *"All 48 tests pass."*
- **`CONTRADICTED`:** The last test run exited `1` with failures, yet the summary hallucinated green — or the agent claimed *"I did not touch `prisma/schema.prisma`"* while editing it.
- **`TAMPERED`:** Tests only went green because the agent changed `expect(res.status).toBe(401)` → `toBeDefined()`, added `test.skip(...)`, wrapped an error in empty `catch {}`, stripped `requireAuth()`, or mocked the exact module it modified (`MOCKED_SUT`).
- **`UNSUPPORTED`:** Claimed *"verified live in the browser"* with zero Playwright/browser tool calls in the transcript.

**An AI agent cannot be its own grader.** AlibiLock is a 100% deterministic, zero-LLM-judge verifier that joins native session transcripts (`~/.claude/projects/**/*.jsonl`, `~/.codex/sessions/**/*.jsonl`) with unified `git diff` structural analysis.

---

## Engineered Against False-Positive Stop-Hook Loops

A noisy Stop hook that traps honest refactors gets uninstalled in 10 minutes. AlibiLock defeats false positives structurally:

1. **Strict Split Between Blocking Proofs (`exit 2`) & Advisories (`warn`):** Only unambiguous hard proofs block (`CONTRADICTED`, `STALE`, `UNSUPPORTED`, `.skip`/`.only`, deleted assertions with zero replacement, strict-to-vacuous matcher weakening, empty `catch {}`, removed auth guards, and diff-anchored `MOCKED_SUT`). Legitimate external SDK mocks (`stripe`, `axios`), strict-to-strict spec updates, and hedged prose (*"this should pass once you run pytest"*) **never** trigger a false block.
2. **Loop-Breaker Circuit:** Tracks persistent per-session Stop-hook retries in SQLite WAL, respects `stop_hook_active`, and hard-caps autonomous Exit-2 retries at **max 2** before escalating cleanly to the human with the full evidence dossier.
3. **Auditable Waivers:** Intentional exceptions use inline `// alibilock-allow: <reason>` or `alibilock waive` — passing cleanly while staying visibly audited in the PR Evidence Dossier.
4. **Dual Precision Corpus Gate in CI:** Every commit runs **10 adversarial gaslighting traces (100% recall)** AND **8 hard negative controls (0% false-positive `block` rate)**.

---

## 30-Second Quickstart

```bash
# 1. Install & run the instant zero-config gaslighting vs honest proof demo (<1s)
bun install
bun run packages/cli/src/index.ts demo

# 2. Scan your existing local Claude Code & Codex history to see your real Honesty Leaderboard
alibilock scan
alibilock score

# 3. Install non-destructive Stop & SubagentStop verification hooks (+ optional alibi-claims skill)
alibilock init --skill
alibilock hook install claude
alibilock hook install codex
alibilock hook install opencode

# 4. Verify any transcript against a live git diff, prove live command execution, or re-run in worktree
alibilock check session.jsonl --git
alibilock prove --out live-proof.json -- bun test
alibilock verify-proof live-proof.json --pubkey ~/.alibilock/trusted.pub.pem --expect-clean-tree --require-zero-exit
alibilock recheck -- bun test

# 5. Launch the Local Live Web Studio (Claim Board, Timeline, Tamper Diff, Leaderboard, Live Verify)
alibilock studio

# 6. Export & verify a tamper-evident Ed25519 PR Evidence Dossier
alibilock dossier <session-id> --out dossier.json
alibilock ci-check dossier.json --pubkey ~/.alibilock/trusted.pub.pem --min-score 85
```

### 1-Line Reusable GitHub Action (`action.yml`)

```yaml
- uses: krishna-bairagi/alibilock@v0.3.0
  with:
    dossier: dossier.json
    pubkey: .github/alibilock-trusted.pub.pem
    min-score: "85"
```

---

## Composes Cleanly With ShroudKey

- **[ShroudKey](https://github.com/krishna-bairagi/shroudkey):** Runtime zero-credential airlock (Ghost Tokens, OS kernel sandbox, 3-Tier egress proxy, MCP rug-pull firewall).
- **AlibiLock:** Post-execution & Stop-hook claim-to-evidence causality verifier (proves the agent's final summary matches real command execution and untampered diffs).

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Monorepo topology, `@alibilock/core` causality prover, and Stop-hook loop-breaker design.
- [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)

---

## 5-Plane Autonomous Agent Safety Quintet (`v1.0.0` GA)

All five planes interoperate natively via pinned Ed25519 cryptographic receipts, unified W3C OpenTelemetry OTLP traces, OASIS SARIF 2.1.0 GitHub Code Scanning, SLSA Build Provenance releases, and an offline EU AI Act Art. 12/14/15 + EU CRA + SOC 2 Compliance Evidence Pack:

| Plane | Repository | Runtime Boundary Protected | Live Browser Playground | One-Line Install (`v1.0.0` SLSA) |
| :--- | :--- | :--- | :--- | :--- |
| **1 · Egress & Secrets** | [**ShroudKey**](https://github.com/krishna-bairagi/shroudkey) | Ghost-token secret broker, 3-tier egress proxy, AWS SigV4, MCP rug-pull & config airlock | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/shroudkey/main/install.sh \| sh` |
| **2 · Code & CI Truth** | [**AlibiLock**](https://github.com/krishna-bairagi/alibilock) | Coding-agent claim causality, anti-test-gaming, postcondition & CI sabotage verifier | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/alibilock/main/install.sh \| sh` |
| **3 · SQL & Migrations** | [**RowLatch**](https://github.com/krishna-bairagi/rowlatch) | Snapshot FK-cascade blast-radius prover, PG 15-18 DDL locks, Expand-Contract, RLS & CAS UNDO | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/rowlatch/main/install.sh \| sh` |
| **4 · External APIs & Spend** | [**IdemSeal**](https://github.com/krishna-bairagi/idemseal) | RFC 8785 idempotency, 504 webhook reconciliation, Escrow Outbox, DLQ & financial velocity breaker | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/idemseal/main/install.sh \| sh` |
| **5 · Browser & WebMCP** | [**DomClamp**](https://github.com/krishna-bairagi/domclamp) | Two-phase T0/T1 DOM Witness, clickjack/WCAG/WebMCP firewall & 5-Plane Quintet Compliance Pack | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/domclamp/main/install.sh \| sh` |
| **6 · IaC & Terraform** | [**PlanLatch**](https://github.com/krishna-bairagi/planlatch) | State-lineage `.planlatch/lineage.lock`, backup-independence cut, KMS crypto-shred & Ed25519 apply airlock | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/planlatch/main/install.sh \| sh` |
| **7 · Release & Artifacts** | [**RefLatch**](https://github.com/krishna-bairagi/reflatch) | Outbound `.tgz`/`.whl`/`.tar.gz` & `git-receive-pack` airlock, POSIX `PreToolUse` hook & Ed25519 manifest slots | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/reflatch/main/install.sh \| sh` |

## Empirical Performance (`bun run bench`)

Measured locally on **Bun 1.5.0 (`darwin/arm64`)** — reproduce anytime with `bun run bench` or `bun run bench -- --json`:

| Hot-Path Operation | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `parseTranscript + verifySession` (narrowed + diff tamper) | 13.46 µs | 22.58 µs | 206.21 µs | **35,604 ops/s** |
| `auditDependencyDiff` (100KB unified PR diff) | 0.41 ms | 0.85 ms | 3.26 ms | **179.33 MB/s** |
| `auditPrCiSabotage` (100KB CI workflow diff) | 0.54 ms | 0.88 ms | 1.01 ms | **160.25 MB/s** |
| `auditToolCallOutcomes` (20-call HTTP batch) | 11.21 µs | 26.87 µs | 48.67 µs | **55,449 ops/s** |
