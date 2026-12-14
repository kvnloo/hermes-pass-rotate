# Contributing to hermes-pass-rotate

Thanks for helping. This plugin handles secrets, so the bar is: **no plaintext secret ever reaches a model, a log, a ledger, or a test fixture.**

## Setup

```bash
git clone https://github.com/kvnloo/hermes-pass-rotate
cd hermes-pass-rotate
python -m unittest discover -s tests -v     # Python 3.11+; no dependencies to install
```

Optional integration tests spawn an ephemeral `passd` and skip themselves when it is absent.

## Ground rules

- **Stdlib core.** Do not add a mandatory PyPI dependency. Accelerators (`age`, `gitleaks`, Presidio, GLiNER, `cryptography`) must be auto-detected and optional with a working fallback.
- **Public Hermes API only.** No imports from Hermes internals beyond the documented plugin surface.
- **Never print, log, or return a secret.** Register secrets with the output scrubber; ledger entries are metadata only.
- **Hooks fail open and never approve.** `pre_tool_call` may only block.
- **No real data in tests, docs or screenshots.** Use synthetic values (for example the `Acme Cloud Portal` demo) and checksum-valid fake identifiers.
- **Never spoof Proton entitlements.** The local `passd` mode is for testing only.

## Public-surface hygiene

Everything in this repo is public. Do not commit absolute home paths, machine names, personal email addresses, or internal tracker ids. Use `~`, `<path-to>`, or the repo URL. CI runs a hygiene check and will fail the build.

## Pull requests

1. Branch from `main`, keep changes focused.
2. Add or update tests; run the full suite on your OS.
3. Update `README.md`, `docs/`, and `CHANGELOG.md` when behavior changes.
4. Describe what changed and how you verified it.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues for vulnerabilities.
