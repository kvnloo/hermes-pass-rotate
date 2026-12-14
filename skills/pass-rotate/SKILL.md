---
name: pass-rotate
description: Audit a Proton Pass vault, find leaked keys, and rotate credentials model-blind with Cua Spaces + Chrome. Use when asked to rotate, audit or clean up passwords or API keys.
---

# pass-rotate

You never see a password or API key. Tools return metadata, severity, redacted hits and opaque handles only.
If a secret ever appears in output, stop, do not repeat it, and rotate it.

## Workflow

1. **Find what needs rotating.**
   - `pass_audit_vault` (weak / reused / breached / stale) for the vault.
   - `pass_scan_leaks` for a repo path, `git-diff`, or a pasted snippet. Hits are redacted and matched to vault items by fingerprint.
2. **Stage.** `pass_rotate_start(vault, item, kind)` returns `rotation_id`, `handle_current`, `handle_new`, `origin`, `change_url`, `workflow_steps`.
   - `password`: a new password is generated and staged server-side.
   - `api_key`: nothing is staged yet; the key is created on the provider's site and ingested at commit.
3. **Change it on the site** (Cua Spaces from `trycua/hermes-cua-spaces`, `cua-driver` via `computer_use`, Chrome):
   - Open `change_url` in Chrome inside the Cua Space.
   - Sign in with `browser_vault` using `handle_current`; fill the new password with `handle_new`. Never type or read a secret yourself.
   - Request human takeover **only** for CAPTCHA, passkey or SMS prompts.
4. **Commit.** `pass_rotate_commit(rotation_id, confirmed=true, evidence="...")` after the site confirms the change.
   - For `api_key`, pass `secret_source` = `clipboard`, `env:NAME` or `file:PATH`.
   - The tool writes to the vault, reads back and digest-verifies, wipes staging and returns a receipt.
   - On `commit_failed` the secret stays staged: fix the cause and retry; do not re-change the site.
5. **Re-audit.** Run `pass_audit_vault` again and confirm the finding is gone.

`pass_rotate_abort` wipes a staged secret. `pass_rotate_status` shows rotations and readiness (pass-cli, passd, Cua, Chrome).

## Rules

- Never ask the user to paste a secret into chat. Never put one in a tool argument.
- Never claim success before `pass_rotate_commit` returns a verified receipt.
- Self-hosted passd cannot update in place: commit creates a new item (`new_item_id`) and hides the old one.
