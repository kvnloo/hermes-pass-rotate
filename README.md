<p align="center">
  <img src="docs/assets/banner.png" alt="Hermes pass-rotate: model-blind credential rotation, PII/PHI egress guard and encrypted document boundary" width="100%">
</p>

# hermes-pass-rotate

[![CI](https://github.com/kvnloo/hermes-pass-rotate/actions/workflows/ci.yml/badge.svg)](https://github.com/kvnloo/hermes-pass-rotate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Hermes >=0.23.0](https://img.shields.io/badge/hermes-%3E%3D0.23.0-6D4AFF)
![Dependencies: none](https://img.shields.io/badge/mandatory%20deps-0-10B981)

A [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin that audits a Proton Pass vault, finds leaked secrets and sensitive documents, and rotates credentials **model-blind**: the LLM drives the workflow but never sees a password, API key, or raw tax/medical document.

- **Plugin:** `pass-cli` driven, `pass-rotate` v0.2.0, MIT, requires Hermes `>=0.23.0`.
- **Zero mandatory PyPI dependencies.** Stdlib core; stronger tools (`age`, `gitleaks`, Presidio, GLiNER, ...) are auto-detected and optional.
- **Zero telemetry, zero self-updater.** See [Disclosure](#disclosure).

## 60-second quickstart

**1. Install**

```bash
hermes plugins install https://github.com/kvnloo/hermes-pass-rotate
# once listed in the Hermes Plugin Catalog:
hermes plugins install pass-rotate
```

**2. Auto-detect and configure**

```bash
pass-cli login                  # official Proton Pass CLI; the plugin never sees your Proton credentials
hermes pass-rotate setup        # detects pass-cli, age, gitleaks, Cua, Chrome, writes safe defaults
hermes pass-rotate doctor       # green/red readiness report for all six security layers
```

**3. Ask Hermes**

> *"Audit my Proton Pass vault and workspace for weak or leaked credentials, then rotate them model-blind in Chrome."*

Hermes calls `pass_audit_vault` and `pass_scan_leaks`, stages each rotation encrypted at rest, fills the new password into the real site through Chrome using only an opaque handle, and commits after a read-back check. You step in only for CAPTCHA, passkey, or SMS prompts.

## How it works: 4-zone trust architecture

```mermaid
flowchart LR
  subgraph Z1["Zone 1 - Frontier model (untrusted)"]
    M["Agent context<br/>handles, scores, redacted metadata"]
  end
  subgraph Z2["Zone 2 - Private execution + egress guard (trusted, local)"]
    T["8 tools + RotationManager"]
    G["pre_tool_call document guard<br/>transform_tool_result PII/PHI + leak redaction"]
    B["passrotate LoginBackend<br/>Chrome via Cua, origin-bound fill"]
  end
  subgraph Z3["Zone 3 - Credential custody"]
    V["pass-cli (Proton Pass)<br/>or pass-cli-local + passd"]
  end
  subgraph Z4["Zone 4 - Encrypted document store"]
    D["age / sops sealed files<br/>Paperless-ngx on encrypted disk"]
  end
  M -- "tool calls: handles only" --> T
  T --> G
  G -. "redacted results only" .-> M
  T <--> V
  M -- "browser_vault fill: handle" --> B
  B -- "plaintext in-process only" --> W[(Target website)]
  T -- "pass_seal_document" --> D
  D -- "doc:// handle + entity counts" --> T
```

Plaintext lives only inside Zones 2-4 and the target page. The model gets handles such as `passrotate:<vault>/<id>`, `passrotate:next/<rotation_id>` and `doc://<class>/<id>`. Deep dives: [architecture](docs/architecture.md), [sensitive document stores](docs/sensitive-document-stores.md), [Cua Spaces workflow](docs/cua-spaces-workflow.md).

## Screenshots (zero secrets)

All three come from a throwaway demo portal with synthetic data; values are masked or blurred.

| 1. Model-blind fill | 2. Rotation confirmed | 3. Leaked API key rotated |
|---|---|---|
| ![Model-blind fill](docs/assets/01-model-blind-fill.png) | ![Rotation confirmed](docs/assets/02-rotation-confirmed.png) | ![New API key minted model-blind](docs/assets/03-api-key-rotated.png) |
| The password field is filled from a handle; the model sees only masked dots. | The portal confirms the new password works. | The leaked key is revoked and the replacement is captured without echo. |

## Tools

| Tool | What it does |
|---|---|
| `pass_audit_vault` | Pass Monitor parity: weak (`pass-cli password score`), reused (HMAC), breached (HIBP k-anonymity, plus offline fixture mode), missing 2FA (`no_totp`), stale (`modify_time` older than `max_password_age_days`). Returns zero plaintext. |
| `pass_scan_leaks` | Scans a file, directory, git diff or snippet with built-in deterministic patterns, plus `gitleaks` deep scan when installed. Matches are redacted; SHA-256 digests are cross-matched to vault items. |
| `pass_rotate_start` | Stages a two-phase rotation: generates a 24-char password (`pass-cli password generate`), scores it, encrypts it at rest (`age` X25519 or `cryptography` AES-256-GCM with AAD), returns opaque handles. |
| `pass_rotate_commit` | Writes to `pass-cli` (`item update` with `PROTON_PASS_AGENT_REASON`) or `pass-cli-local`/`passd`, verifies the read-back digest and strong score, zero-wipes the staged ciphertext, logs a metadata-only receipt. |
| `pass_rotate_abort` | Cancels a rotation, wipes staged ciphertext, leaves the vault untouched. |
| `pass_rotate_status` | Rotations, audit trail, and readiness across all six security layers. |
| `pass_scan_pii_phi` | Scans text or paths for PII, financial data (Luhn cards, ABA mod-10, IBAN mod-97, SSN, EIN/ITIN, crypto seeds) and PHI (NPI Luhn-80840, DEA checksum, MRN, Medicare MBI, ICD-10-CM). Optional Presidio and GLiNER escalation. Classifies tier `T0-public` to `T3-phi-regulated`; redact or pseudonymize modes. |
| `pass_seal_document` | Encrypts a sensitive tax/financial/medical/identity document (`age` X25519 or AES-256-GCM) into the local encrypted document store, strictly separate from `pass-cli`/`passd`. Returns only a `doc://<class>/<id>` handle and a sanitized entity-count receipt. |

## Hooks and login backend

| Surface | Behavior |
|---|---|
| `pre_tool_call` (Sensitive Document Boundary Guard) | Blocks raw frontier reads of W-2/1099/1040, bank statements, medical records, `*.age`, `*.sops.*`, and your `sensitive_doc_dirs`. Can only block, never approves, fails open on errors. |
| `transform_tool_result` (Live Leak and PII/PHI Egress Guard) | Redacts or warns on live API keys and high-confidence, checksum-verified PII/PHI before tool output enters model context. |
| `passrotate` `LoginBackend` | Plugs into Hermes `browser_vault`: origin-bound Chrome autofill through `cua-driver` and [`trycua/hermes-cua-spaces`](https://github.com/trycua/hermes-cua-spaces), the model never sees the value. |

## CLI

| Command | Purpose |
|---|---|
| `hermes pass-rotate setup` | Interactive detection and config |
| `hermes pass-rotate doctor` | Readiness report with fix hints |
| `hermes pass-rotate audit` | Vault audit from the terminal |
| `hermes pass-rotate scan` | Secret/leak scan |
| `hermes pass-rotate pii-scan` | PII/PHI scan |
| `hermes pass-rotate seal` | Seal a document into the encrypted store |
| `hermes pass-rotate status` | Rotations and layer readiness |

## Configuration

Set under `plugins.entries.pass-rotate.settings` (see `plugin.yaml` for the authoritative schema). Common keys:

| Key | Default | Meaning |
|---|---|---|
| `backend` | `auto` | `auto`, `pass-cli`, or `pass-cli-local` |
| `pass_cli_path`, `pass_cli_local_path` | auto-detect | Explicit binary paths |
| `default_vault` | empty | Vault used when a call omits one |
| `min_score` | `70` | Below this a password is "weak" |
| `password_length` | `24` | Generated password length |
| `max_password_age_days` | `180` | Staleness threshold for `modify_time` |
| `hibp_enabled` | `true` | Optional k-anonymity breach query (5-char SHA-1 prefix only) |
| `hibp_fixture_path` | empty | Offline breach fixture |
| `encryption_mode` | `auto` | `auto`, `age`, `aes-gcm`, or `none` (prefers `age`, then AES-256-GCM) |
| `pii_egress_mode` | `redact` | `off`, `warn`, `redact`, or `pseudonymize` for tool results |
| `doc_guard_enabled` | `true` | Block raw frontier reads of sensitive financial/tax/medical documents |
| `gitleaks_enabled` | `true` | Merge `gitleaks` findings when installed |
| `audit_missing_totp` | `true` | Flag logins missing 2FA/TOTP |
| `watch_tool_outputs` | `true` | Egress guard on other tools' results |
| `sensitive_doc_dirs` | empty | Extra directories the boundary guard blocks |
| `doc_store_dir` | empty | Encrypted document store location |
| `cua_space` | empty | Cua Space for browser rotation |
| `state_dir` | plugin data dir | Staging and ledger directory |
| `audit_reason_prefix` | `Hermes pass-rotate` | Prefix of `PROTON_PASS_AGENT_REASON` |

## Vault backends: upstream vs local testing

| | Upstream (default) | Self-hosted testing |
|---|---|---|
| Binary | official [`protonpass/pass-cli`](https://github.com/protonpass/pass-cli) v2.8+ | `kvnloo/pass-cli` `selfhosted/passd-v0.3.1` (`pass-cli-local`) + `kvnloo/passd` |
| Audience | everyone with a Proton Pass account | contributors who want a free local vault |
| Auth | `pass-cli login`, audited agent tokens (`PROTON_PASS_AGENT_REASON`) | `PASSD_MASTER_PASSWORD`, `PASSD_DATA_DIR`/`PASSD_SOCKET` |
| Commit | in-place `item update` | passd has no update: writes a new item, records the old id in `superseded.json` |
| Entitlements | Proton's, untouched | never spoofs Proton's paid entitlement |

## Optional accelerators (all auto-detected)

| Tool | Adds | Without it |
|---|---|---|
| `age` | X25519 staging and document encryption | uses `cryptography` AES-256-GCM when installed (see `hermes pass-rotate doctor`) |
| `sops` | Recognizes encrypted sidecars in the boundary guard | filename rules still apply |
| `gitleaks` | Deep secret scan | built-in patterns only |
| `presidio-analyzer` | NER escalation for names/addresses | checksum detectors only |
| `gliner` | Local zero-shot PII/PHI NER | checksum detectors only |
| Paperless-ngx | Searchable encrypted document archive behind `doc://` handles | `doc_store_dir` only |
| `llama.cpp` | Local SLM redaction before anything reaches a frontier model | deterministic redaction only |
| `cua-spaces` | Isolated Chrome automation | falls back to local `cua-driver` + isolated Chrome when available |

## Disclosure

Written for Hermes Plugin Catalog Rule 13. Everything the plugin runs, contacts and writes:

- **Subprocesses:** `pass-cli` (always, for vault access, `password score`, `password generate`); optionally `pass-cli-local` (self-hosted mode); optionally `age` (encryption); optionally `gitleaks` (deep scan). No shell strings; argument lists only. Each `pass-cli` call sets `PROTON_PASS_AGENT_REASON`, `PROTON_PASS_DISABLE_TELEMETRY=1` and `PROTON_PASS_NO_UPDATE_CHECK=1`.
- **Network:** none by the plugin itself, except the optional HIBP k-anonymity range query when `hibp_enabled: true`, which sends only the first 5 hex characters of a SHA-1 hash and fails open on any error. Your Proton traffic is `pass-cli`'s own.
- **Disk:** `~/.hermes/plugin-data/pass-rotate/` (mode `0700`) holds encrypted staging files and a metadata-only append-only `rotations.jsonl`. If configured, an encrypted `doc_store_dir` holds sealed documents. Nothing else is written.
- **Credentials:** read through `agent.secret_scope.get_secret`. The plugin never reads `.env`, `auth.json`, the OS keychain, or browser profiles.
- **Hooks:** `pre_tool_call` only blocks reads of sensitive documents. It never approves or auto-allows a tool call and fails open on internal errors. `transform_tool_result` only redacts or warns.
- **Telemetry and updates:** none. No analytics, no phone-home, no self-updater.
- **Honest boundaries:** an agent with unrestricted shell access on your machine can still read files the guard does not recognize. Detectors are heuristic; sealing and redaction reduce, not eliminate, exposure. Upstream `pass-cli` currently takes some values via argv (briefly visible to same-user `ps`); see [pass-cli requirements](docs/pass-cli-requirements.md) for the upstream asks. See [SECURITY.md](SECURITY.md).

## Documentation

- [Architecture](docs/architecture.md) - trust zones and controls
- [Sensitive document stores](docs/sensitive-document-stores.md) - privacy blueprint and setup recipes
- [`pass-cli` requirements and gap analysis](docs/pass-cli-requirements.md) - what we need from upstream
- [Cua Spaces workflow](docs/cua-spaces-workflow.md) - browser rotation and demo
- [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md), [CHANGELOG](CHANGELOG.md), [ROADMAP](ROADMAP.md)

## Tests

```bash
python -m unittest discover -s tests -v
```

`test_passd_integration` spawns an ephemeral passd and is skipped when passd or the adapter is missing.

MIT licensed.
