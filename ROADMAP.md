# Roadmap

Status of intent, not a promise. See [docs/pass-cli-requirements.md](docs/pass-cli-requirements.md) for the full matrix.

## v0.2.0 (shipped)

Pass Monitor parity audit, encrypted staging, PII/PHI scanning and sealing, document boundary guard, egress redaction, setup/doctor CLI.

## v0.3 (planned)

- Origin-bound identity fill (SSN, tax ID, passport) with vision-freeze.
- Paperless-ngx connector behind `doc://` handles.
- Per-provider API-key rotation playbooks and a larger site playbook catalog.
- Consume last-used timestamps and org reports once available upstream.
- Automatic site-side rollback on failed commit.

## Upstream `protonpass/pass-cli` asks

- stdin / file / fd input for secret values (`item update --field`, `password score`).
- Scoped, expiring agent tokens and capability/lease APIs.
- `monitor --json` for breach, reuse, weak, 2FA, age, last-used.
- Atomic `item rotate`.

## Not planned

- Storing documents in `pass-cli`/`passd`.
- Anything that bypasses Proton entitlement checks.
- Telemetry or a self-updater.
