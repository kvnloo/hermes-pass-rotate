# Architecture: the model-blind boundary

`hermes-pass-rotate` lets an agent audit a Proton Pass vault and rotate weak, breached or leaked credentials
**without any plaintext secret entering the model's context**. The agent only handles *handles*
(`passrotate:<vault>/<item>`, `passrotate:next/<rotation_id>`), scores and redacted metadata. Plaintext exists only
inside the trusted Python process, the 0600 staging file, the vault, and the target page's DOM.

```mermaid
flowchart LR
  subgraph MODEL["Untrusted: model context (Hermes agent)"]
    A[Agent plans the rotation<br/>sees handles, scores, masked values]
  end
  subgraph TRUST["Trusted: Hermes process + pass-rotate plugin"]
    T[Tool handlers<br/>audit / scan / start / commit]
    R[RotationManager<br/>0600 staging, digests, audit log]
    L[PassRotateLoginBackend<br/>resolve handle to secret]
    S[Output scrubber<br/>redacts every registered secret]
  end
  subgraph VAULT["Vault backends"]
    U[upstream pass-cli 2.8.1]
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
| browser -> vault | minted API key read in-process, written to a 0600 file, `stage_external_secret`, wiped | echo to logs or screenshots the model reads |

## Controls

1. **Origin binding.** `fill_origin_bound_field` evaluates `window.location.origin` *inside* the page and refuses the fill on any
   mismatch; errors are redacted before they leave the helper.
2. **Native setter + events.** Values are set with the native `value` setter and `input`/`change` events, so frameworks see a real edit.
3. **Staging.** New passwords and captured keys live in a 0600 file, are digest-checked on read-back (`sha256[:16]`), then wiped.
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
