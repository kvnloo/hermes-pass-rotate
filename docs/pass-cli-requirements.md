# `protonpass/pass-cli`: top requirements and gap analysis

What an agent-driven credential and privacy tool needs from [`protonpass/pass-cli`](https://github.com/protonpass/pass-cli), what `hermes-pass-rotate` already ships on top of it, and what we would like upstream to consider.

**Status tags**

- `Shipped (v0.2.0)`: implemented in this plugin today.
- `Upstream pass-cli ask`: needs a change or feature in `protonpass/pass-cli` (proposal, not a promise).
- `Planned (v0.3+)`: on our [roadmap](../ROADMAP.md).

## Category A: Pass Monitor and hygiene parity in the CLI

| # | Requirement | Why it matters | Status |
|---|---|---|---|
| A1 | Weak-password scoring | Spot passwords below policy | Shipped (v0.2.0) via `pass-cli password score` |
| A2 | Password reuse detection | Reuse is the top credential-stuffing risk | Shipped (v0.2.0), HMAC-based, no plaintext returned |
| A3 | Breach monitoring | Known-leaked passwords | Shipped (v0.2.0), HIBP k-anonymity 5-char prefix, offline fixture mode; Upstream pass-cli ask: native `pass-cli monitor breaches` |
| A4 | Missing 2FA / TOTP | Accounts without a second factor | Shipped (v0.2.0) as `no_totp` |
| A5 | Stale / aged passwords | Rotation hygiene | Shipped (v0.2.0), `modify_time` > `max_password_age_days` |
| A6 | Unused / last-use tracking | Retire dead credentials | Upstream pass-cli ask: expose last-used timestamps; Planned (v0.3+) to consume them |
| A7 | Organization compliance reports | Team policy evidence | Upstream pass-cli ask: machine-readable org report; Planned (v0.3+) |
| A8 | One command for all of the above | Parity with the Pass Monitor UI | Upstream pass-cli ask: `pass-cli monitor --json` |

## Category B: Automated model-blind remediation

| # | Requirement | Why it matters | Status |
|---|---|---|---|
| B1 | Two-phase rotation (stage, then commit) | A failed site change must never lose the old secret | Shipped (v0.2.0) |
| B2 | Browser fill without model exposure | The LLM must not read the new password | Shipped (v0.2.0): `passrotate` LoginBackend, Hermes `browser_vault`, Chrome via `cua-driver` / `hermes-cua-spaces` |
| B3 | `.well-known/change-password` discovery | Skip UI hunting on supporting sites | Shipped (v0.2.0) in playbooks; Planned (v0.3+): richer site playbook catalog |
| B4 | API key revocation and capture | Leaked keys must be revoked and the new key captured without echo | Shipped (v0.2.0) via `stage_external_secret`; per-provider playbooks Planned (v0.3+) |
| B5 | CAPTCHA / passkey / SMS human takeover | Some steps cannot be automated | Shipped (v0.2.0): the agent pauses and asks the human |
| B6 | Read-back verification and rollback | Prove the vault holds what the site accepted | Shipped (v0.2.0): digest + strong-score check; failed write leaves secret staged. Automatic site-side rollback: Planned (v0.3+) |
| B7 | Native `item rotate` primitive | Atomic generate-update-verify | Upstream pass-cli ask |

## Category C: Agent authority and zero-exposure custody

| # | Requirement | Why it matters | Status |
|---|---|---|---|
| C1 | Scoped personal-access / agent tokens | An agent should hold least privilege, not the owner session | Upstream pass-cli ask: per-vault, per-action, expiring agent tokens |
| C2 | Audited agent reason | Humans can review why an agent touched an item | Shipped (v0.2.0): plugin sets `PROTON_PASS_AGENT_REASON` (E2E-encrypted audit entry) on every call |
| C3 | Typed capabilities and revision-bound leases (RLP v1) | "Fill this item on this origin once, for this revision" instead of "read this secret" | Upstream pass-cli ask: lease API returning a capability, never the value |
| C4 | No secrets in argv for `item update --field` | argv is visible to same-user `ps` | Upstream pass-cli ask: accept `--field-stdin` / file descriptor / `@file` |
| C5 | No secrets in argv for `password score` | Same exposure when scoring a candidate | Upstream pass-cli ask: `password score --stdin` |
| C6 | Machine-readable errors that never echo values | Prevents leaks through exception text | Shipped (v0.2.0): plugin scrubs errors against in-flight secrets; Upstream pass-cli ask: guarantee in CLI |
| C7 | Disable telemetry and update checks per call | Predictable disclosure | Shipped (v0.2.0) via `PROTON_PASS_DISABLE_TELEMETRY=1`, `PROTON_PASS_NO_UPDATE_CHECK=1` |

## Category D: PII/PHI, identity fill and sensitive document stores

| # | Requirement | Why it matters | Status |
|---|---|---|---|
| D1 | Origin-bound identity fill (SSN, tax ID, passport) with vision-freeze | The model must not read screenshots of filled identity fields | Planned (v0.3+); Upstream pass-cli ask: identity-item field leases |
| D2 | Strict separation of PDFs, financials and medical records from the password vault | Different threat model, retention and sharing needs | Shipped (v0.2.0): `pass_seal_document` writes to a dedicated store, never to `pass-cli`/`passd` |
| D3 | Private-to-frontier egress redaction | Sensitive text must be scrubbed before reaching a hosted model | Shipped (v0.2.0): `pass_scan_pii_phi`, `transform_tool_result`; optional Presidio and GLiNER |
| D4 | Encrypted document sealing | Files at rest unreadable without a key | Shipped (v0.2.0): `age` X25519 or AES-256-GCM; `sops` sidecars recognized |
| D5 | Opaque document handles | Reference a file without exposing it | Shipped (v0.2.0): `doc://<class>/<id>`; Paperless-ngx connector Planned (v0.3+) |
| D6 | Boundary guard against raw reads | Stop accidental frontier reads of tax/medical files | Shipped (v0.2.0): `pre_tool_call` guard (block-only, fails open) |

## Category E: Developer velocity and portability

| # | Requirement | Why it matters | Status |
|---|---|---|---|
| E1 | Supports `pass-cli` 2.8.1+ | Stable agent-token and reason support | Shipped (v0.2.0) |
| E2 | Free local testing without a paid account | Contributors need a vault to test against | Shipped (v0.2.0): `kvnloo/pass-cli` `pass-cli-local` + `kvnloo/passd`; never spoofs Proton's paid entitlement |
| E3 | Zero-dependency core | Easy install, small audit surface | Shipped (v0.2.0): stdlib only; accelerators auto-detected |
| E4 | macOS and Linux, Cua Spaces | Where developers actually work | Shipped (v0.2.0) in CI on both OSes; Cua Spaces for browser rotation |
| E5 | Interactive `setup` and `doctor` | Onboarding in minutes | Shipped (v0.2.0) |
| E6 | Stable JSON output for every `pass-cli` command used | Fewer parsing workarounds | Upstream pass-cli ask |

## Summary of upstream asks

1. `--stdin` / `@file` / fd input for secret values (`item update --field`, `password score`).
2. Scoped, expiring agent tokens and capability/lease APIs that return actions, not secrets.
3. Native monitor output (`monitor --json`): breach, reuse, weak, 2FA, age, last-used.
4. Optional atomic `item rotate`.

These are proposals written from an integrator's perspective; we will open them as upstream issues for discussion rather than assume acceptance.
