# Architecture: the model-blind boundary

`hermes-pass-rotate` (v0.2.0) lets an agent audit a Proton Pass vault and rotate weak, breached, leaked or unprotected credentials
**without any plaintext secret entering the model's context**, and keeps sensitive documents (tax, bank, medical, identity)
in a separate encrypted store behind an egress guard. The agent only handles *handles*
(`passrotate:<vault>/<item>`, `passrotate:next/<rotation_id>`), scores and redacted metadata. Plaintext exists only
inside the trusted Python process, the encrypted staging store, the vault, and the target page's DOM.

```mermaid
flowchart LR
  subgraph MODEL["Untrusted: model context (Hermes agent)"]
    A[Agent plans the rotation<br/>sees handles, scores, masked values]
  end
  subgraph TRUST["Trusted: Hermes process + pass-rotate plugin"]
    T[Tool handlers<br/>audit / scan / start / commit]
    R[RotationManager<br/>encrypted staging, digests, audit log]
    L[PassRotateLoginBackend<br/>resolve handle to secret]
    S[Output scrubber<br/>redacts every registered secret]
  end
  subgraph VAULT["Vault backends"]
    U[upstream pass-cli 2.8+]
    P[pass-cli-local + passd<br/>local test mode]
  end
  subgraph HOST["Cua Space / desktop"]
    D[cua-driver<br/>AX clicks, window capture]
    C[Chrome, isolated profile<br/>CDP origin-bound fill]
  end
  W[(Target site<br/>Acme Cloud portal)]

  A -- "tool calls: handles only" --> T
  T --> R
  R <--> U
  R <--> P
  A -- "browser_vault fill: handle" --> L
  L -- "plaintext, in-process only" --> C
  C -- "fill if origin matches" --> W
  A -- "click / screenshot" --> D
  D --> C
  W -- "confirmation / minted key" --> C
  C -- "capture via stage_external_secret(file:...)" --> R
  S -. "scrubs all returns to model" .-> A
  T --> S
```

## What crosses the boundary

| Direction | Allowed | Never |
|---|---|---|
| vault -> model | titles, origins, scores, issue types, masked values (`acme_live_sk_****9918273645`) | passwords, API keys, TOTP seeds |
| model -> vault | commit with `confirmed=true` and short evidence text | secrets (the model cannot supply one) |
| vault -> browser | plaintext through `resolve_password(handle)`, straight into `Runtime.evaluate` | any return value to the model |
| browser -> vault | minted API key read in-process, written to encrypted staging, `stage_external_secret`, wiped | echo to logs or screenshots the model reads |

## Controls

1. **Origin binding.** `fill_origin_bound_field` evaluates `window.location.origin` *inside* the page and refuses the fill on any
   mismatch; errors are redacted before they leave the helper.
2. **Native setter + events.** Values are set with the native `value` setter and `input`/`change` events, so frameworks see a real edit.
3. **Encrypted staging.** New passwords and captured keys are encrypted at rest (`age` X25519, or `cryptography` AES-256-GCM with AAD) in a `0700` state dir, digest-checked on read-back, then zero-wiped. Only opaque handles are exposed.
4. **Commit gate.** `commit_rotation` requires `confirmed=true` plus evidence; a failed vault write leaves the secret staged.
5. **Scrubbing.** Every secret that touches the plugin is registered with the output scrubber for tool results, logs and reports.
6. **Isolated browser.** The demo Chrome uses a throwaway `--user-data-dir`, `--password-store=basic --use-mock-keychain`
   and the Chrome password manager is disabled in its profile, so no macOS Keychain prompt can appear.

## Demo components

* `demo/portal_server.py` - Acme Cloud Portal (stdlib): login, `/.well-known/change-password`, `/settings/security`,
  `/settings/api-keys`, `/api/v1/whoami`.
* `demo/cua_chrome_driver.py` - Chrome launcher, minimal CDP/WebSocket client, `cua-driver` wrapper (AX click + window capture,
  CDP fallback when the screen is locked).
* `demo/run_e2e_demo.py` - the six-step scenario; writes `demo/out/run_report.json`, `terminal_log.txt`, `frames/`.
* `demo/record_demo_video.py` - composes the captioned 1080p60 mp4.

## v0.2.0 additions

### Four trust zones

1. **Frontier model** (untrusted): sees handles, scores, redacted metadata, `doc://` handles and entity-count receipts.
2. **Private execution and egress guard** (trusted, local): the 8 tools, `RotationManager`, the `passrotate` LoginBackend, and both hooks.
3. **Credential custody**: `pass-cli`, or `pass-cli-local` + `passd` for local testing. Credentials only.
4. **Encrypted document store**: `age`/`sops`-sealed files, optionally Paperless-ngx on an encrypted disk. Never the same backend as zone 3. See [sensitive-document-stores.md](sensitive-document-stores.md).

### Egress and boundary hooks

| Hook | Role | Guarantee |
|---|---|---|
| `pre_tool_call` | Sensitive Document Boundary Guard: blocks raw reads of W-2/1099/1040, bank statements, medical records, `*.age`, `*.sops.*`, `sensitive_doc_dirs` | Can only block; never approves; fails open on error |
| `transform_tool_result` | Live Leak and PII/PHI Egress Guard: redacts or warns on live keys and checksum-verified PII/PHI | Runs before output enters model context |

### Rotation lifecycle

`pass_audit_vault` -> `pass_rotate_start` (generate, score, encrypt, handles) -> Chrome fill via `passrotate` handle ->
`pass_rotate_commit` (`item update` with `PROTON_PASS_AGENT_REASON`, read back, verify digest and score, wipe, receipt) or
`pass_rotate_abort`. The ledger `rotations.jsonl` is metadata-only.

### Tools at a glance

`pass_audit_vault`, `pass_scan_leaks`, `pass_rotate_start`, `pass_rotate_commit`, `pass_rotate_abort`, `pass_rotate_status`,
`pass_scan_pii_phi`, `pass_seal_document`. Full table in the [README](../README.md#tools).

### Known limits

Upstream `pass-cli item update --field` and `password score` take values via argv, briefly visible to same-user `ps`.
The upstream asks to remove this are tracked in [pass-cli-requirements.md](pass-cli-requirements.md).
