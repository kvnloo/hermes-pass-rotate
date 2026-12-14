# Security policy

## Reporting a vulnerability

Please report privately through GitHub: **Security** tab, then **Report a vulnerability** on
<https://github.com/kvnloo/hermes-pass-rotate>. Do not post exploit details or real secrets in public issues. We aim to acknowledge reports within a few days.

Supported version: the latest release (0.2.x).

## Security model

- **Model-blind:** the LLM handles opaque handles (`passrotate:...`, `doc://...`), scores and redacted metadata, never plaintext secrets.
- **Encrypted staging:** staged passwords and captured keys are encrypted at rest (`age` X25519 or AES-256-GCM with AAD) in a `0700` directory and zero-wiped after commit or abort.
- **Metadata-only ledger:** `rotations.jsonl` stores ids, scores and truncated digests only.
- **Scrubbing:** errors and outputs are redacted against secrets in flight.
- **Document boundary:** sensitive documents live in a store separate from `pass-cli`/`passd`; `pre_tool_call` blocks raw reads and can never approve a call; `transform_tool_result` redacts leaks and PII/PHI.
- **No telemetry, no self-updater.** The only optional network call is the HIBP k-anonymity range query (5-char SHA-1 prefix).

## Known limitations

- Upstream `pass-cli item update --field` and `password score` pass values through argv, briefly visible to same-user `ps`. See [docs/pass-cli-requirements.md](docs/pass-cli-requirements.md).
- The document guard matches known names and paths; it is not a sandbox. An agent with unrestricted shell access can read files it does not recognize.
- PII/PHI detection is heuristic; checksum detectors favor precision over recall.
- A compromised local machine defeats at-rest encryption.

## Scope

In scope: secret or PII leakage to the model, logs, ledger or disk; guard bypasses; unsafe subprocess handling. Out of scope: vulnerabilities in `pass-cli`, Chrome, Hermes, or third-party tools (report those upstream).
