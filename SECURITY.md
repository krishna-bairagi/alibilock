# Security Policy

## Local-First Trust Model

- **Zero Telemetry / Zero Cloud Upload:** AlibiLock reads transcripts (`~/.claude/projects`, `~/.codex/sessions`) and local git diffs strictly on your machine.
- **External Evidence Store & Signing Keys:** SQLite evidence logs and Ed25519 signing keys are stored outside your project workspace under `~/.alibilock/projects/<hash>` (`0o700` dir, `0o600` signing keys).
- **Authenticated Local Studio:** `alibilock studio` binds strictly to `127.0.0.1`, enforces `Host` header validation (DNS-rebinding defense), and requires a per-launch CSPRNG bearer token on every `/api/*` endpoint.
- **Pinned Signer Verification:** `alibilock ci-check` fails closed unless `--pubkey <pem>` or `--fingerprint <hex>` pins the trusted Ed25519 signer (preventing self-signed forged dossiers).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `krishna-bairagi/alibilock`.
