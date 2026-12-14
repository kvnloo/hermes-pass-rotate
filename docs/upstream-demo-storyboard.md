# Upstream demo storyboard (for @director polish)

Target: ~56s, 1080p60, one continuous story: *an agent fixes weak and leaked credentials and never sees a password.*
Current cut: `demo/out/pass-rotate-upstream-demo.mp4` (assembled by `demo/record_demo_video.py`). Source frames: `demo/out/frames/`.

| # | Time | Visual | Caption (on screen) | Voice-over / intent | Polish notes |
|---|---|---|---|---|---|
| 1 | 0:00-0:03.5 | Title card | Hermes pass-rotate - rotate leaked credentials without the model ever seeing them | Set the promise. | Add logo lockup; keep "synthetic" disclaimer. |
| 2 | 0:03.5-0:10.5 | Terminal: `pass-cli password score`, `generate random --length 24`, `item list` | Upstream pass-cli does the scoring and generation | Real Proton CLI, real binary. | Type-on animation; mask the generated password with asterisks. |
| 3 | 0:10.5-0:17 | Terminal: audit + leak scan | Audit: 2 weak, 2 breached, 1 leaked API key | The problem, quantified. | Highlight the healthy item staying green. |
| 4 | 0:17-0:21 | `01_portal_login` | Acme Cloud login: the agent knows only a handle | Introduce the model-blind rule. | Overlay a `passrotate:Personal/...` chip. |
| 5 | 0:21-0:24.5 | `02_portal_signed_in...` | Signed in with the weak password, filled by Cua + CDP | Fill happened in-process. | Show the WEAK 10/100 badge zoom. |
| 6 | 0:24.5-0:29.5 | `03_model_blind_fill_masked` | New 24-char password scores 100 (Strong) | The money shot: dots, meter turns green. | Slow push-in on the meter. |
| 7 | 0:29.5-0:33.5 | `04_portal_confirms_rotation` | Portal confirms the password was rotated | Site-side proof before commit. | Callout the green banner. |
| 8 | 0:33.5-0:37.5 | `05_api_keys_leaked_key_flagged` | Leaked API key flagged on /settings/api-keys | The repo leak connects to the vault. | Picture-in-picture of `.env.example` with the key masked. |
| 9 | 0:37.5-0:42.5 | `06_new_api_key_minted_model_blind` | New key captured model-blind into staging | Capture, stage, commit, wipe. | Show the 4-step pipeline as icons; blur the key on screen. |
| 10 | 0:42.5-0:47.5 | `07_old_key_revoked_new_key_active` | Old key: 401 key_revoked. New key: 200 | Live proof against `/api/v1/whoami`. | Split screen with two curl-style results (no keys shown). |
| 11 | 0:47.5-0:50.5 | `08_final_state` | Final state | Breathing room. | Optional; can cut. |
| 12 | 0:50.5-0:56.5 | Terminal: audit after | After: 0 weak, 0 breached, 0 reused - 100% Strong | Close the loop. | End card with repo URL. |

## Beats the viewer must remember
1. Real upstream `pass-cli`, real Chrome, real `cua-driver`.
2. The agent only ever holds handles.
3. Site-side proof (confirmation, 401/200) precedes the vault commit.
4. Final audit is clean.

## Caveats for editing
* The minted API key is visible in frame 06 (synthetic key, one-time display). Blur it if the cut is shared outside the team.
* If the Mac screen is locked during capture, frames come from CDP (`run_report.json` -> `frames[].source`) rather than cua-driver window capture.
* Regenerate everything with `python -m demo.run_e2e_demo && python -m demo.record_demo_video`.
