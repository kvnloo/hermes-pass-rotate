# hermes-pass-rotate

A [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin that audits a Proton Pass vault, finds leaked keys, and rotates credentials **model-blind**: the LLM drives the workflow but never sees a password or API key.

Stdlib-only. Works with the official [Proton Pass CLI](https://proton.me/pass) (`pass-cli`) and, for local testing, a self-hosted adapter (`pass-cli-local` + `passd`). It never bypasses Proton's entitlement checks.

## Install

```bash
hermes plugins install /path/to/hermes-pass-rotate   # or copy into ~/.hermes/plugins/pass-rotate
hermes plugins validate /path/to/hermes-pass-rotate
hermes pass-rotate doctor
```

## Upstream usage (official `pass-cli`)

1. `pass-cli login` (the plugin never handles your Proton credentials).
2. Optional config under `plugins.entries.pass-rotate.settings`: `default_vault`, `min_score`, `password_length`, `hibp_enabled`, `watch_tool_outputs`.
3. Ask Hermes: "audit my Personal vault" or "rotate my GitHub login".

Every `pass-cli` call sets `PROTON_PASS_AGENT_REASON`, `PROTON_PASS_DISABLE_TELEMETRY=1` and `PROTON_PASS_NO_UPDATE_CHECK=1`. Scoring and generation use the offline `pass-cli password score|generate`, with a pure-Python fallback.

## Tools

| Tool | Purpose |
|---|---|
| `pass_audit_vault` | weak (score), reused (HMAC-SHA256), breached (HIBP k-anonymity), stale. Metadata + playbooks only. |
| `pass_scan_leaks` | scan file/dir/git diff/snippet; redacted `prefix****suffix`; fingerprint cross-match to vault. |
| `pass_rotate_start` | stage a rotation, return handles (never the secret). |
| `pass_rotate_commit` | write, read back, verify, wipe staging, return receipt. |
| `pass_rotate_abort` | wipe and cancel. |
| `pass_rotate_status` | rotations + readiness. |

Plus a `passrotate` login backend (handles `passrotate:<vault>/<item>` and `passrotate:next/<rotation_id>`) so Hermes `browser_vault` can fill credentials without exposing them, a `transform_tool_result` hook that flags live-looking keys in other tools' output, and `hermes pass-rotate doctor|audit|scan|status`.

## Cua + Chrome setup

Browser rotation uses [`trycua/hermes-cua-spaces`](https://github.com/trycua/hermes-cua-spaces) with `cua-driver` (`computer_use`) and Google Chrome. Set `cua_space` in the plugin settings. `hermes pass-rotate doctor` reports what is missing. The human is only needed for CAPTCHA, passkey or SMS.

## Security invariants

- No tool output, exception, log line or ledger entry contains a plaintext password or API key. Errors are scrubbed against the secret in flight.
- Secrets exist only in Python memory, the child process environment, or `0600` files in a `0700` state dir (wiped by overwrite + unlink).
- `rotations.jsonl` is append-only and metadata-only (ids, scores, truncated digests).
- Known limits: staging files are `0600` plaintext (no encryption; stdlib only). Upstream `pass-cli item update --field password=...` and `password score <pw>` put the value in argv, briefly visible to same-user `ps`. That is how the CLI works.
- Hermes imports are limited to the documented public API.

## Self-hosted testing mode (not for upstream users)

Set `backend: pass-cli-local` (or leave `auto` with `PASSD_DATA_DIR`/`PASSD_SOCKET` set) plus `PASSD_MASTER_PASSWORD`. passd v0.3.1 has no item update, so a commit writes a **new** item (same title, preserved username/email/urls/note/fields), records the old id in `superseded.json` and hides it from the login backend. The receipt returns `new_item_id`.

## Tests

```bash
~/.hermes/hermes-agent/.venv/bin/python -m unittest discover -s tests -v
```

`test_passd_integration` spawns an ephemeral passd and is skipped when passd or the adapter is missing.

MIT licensed.
