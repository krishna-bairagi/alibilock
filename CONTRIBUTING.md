# Contributing to AlibiLock

Thank you for contributing to **AlibiLock** — the deterministic coding-agent claim causality, anti-test-gaming & Ed25519 PR dossier verifier.

## Development Setup

```bash
bun install
bun run typecheck
bun test
bun run test:ui   # Real Headless Chrome Playwright playground verification
```

## Non-Negotiable Engineering Invariants

1. **Zero LLM Judges in `@alibilock/core`:** Every verdict (`VERIFIED`, `STALE`, `CONTRADICTED`, `UNPROVEN`) and tamper finding must be 100% deterministic, offline, and reproducible.
2. **Dual Precision Corpus Gate (100% Recall / 0% FPR):** Every new anti-test-gaming rule or claim parser must add both adversarial attack fixtures AND benign engineering negative-control fixtures to `tests/corpus/`.
3. **Fail-Closed Cryptography & State Isolation:** Ed25519 keys (`0600`) and SQLite WAL state must live strictly outside the agent workspace (`~/.alibilock/projects/<hash>`).
4. **CSP-Clean Browser Code:** Never introduce `innerHTML`, `outerHTML`, `eval()`, inline `style=`, or inline `<script>` in `apps/playground/` or `apps/studio/`.

## Pull Request Checklist

- [ ] `bun run typecheck` passes with zero errors
- [ ] `bun test` passes (100% recall / 0% FPR corpus + regression suites)
- [ ] `bun run test:ui` passes in real Headless Chrome (`0` console/CSP/HTTP errors)
- [ ] Update `CHANGELOG.md` for user-visible changes
