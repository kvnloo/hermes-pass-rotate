# Changelog

All notable changes. Format follows [Keep a Changelog](https://keepachangelog.com/); versions follow SemVer.

## [0.2.0]

### Added
- `pass_audit_vault`: Pass Monitor parity (weak score, HMAC reuse, HIBP k-anonymity with offline fixture, missing 2FA `no_totp`, stale `modify_time`).
- `pass_scan_pii_phi` and `pass_seal_document`: PII/financial/PHI detection with checksum validators, privacy tiers `T0-public` to `T3-phi-regulated`, optional Presidio and GLiNER, and a separate encrypted document store with `doc://` handles.
- `pre_tool_call` Sensitive Document Boundary Guard (block-only, fails open).
- `transform_tool_result` extended to PII/PHI egress redaction.
- Optional `gitleaks` deep scan in `pass_scan_leaks`.
- `hermes pass-rotate setup`, `audit`, `scan`, `pii-scan`, `seal`, `status`, `doctor`.
- Docs: `pass-cli-requirements.md`, `sensitive-document-stores.md`, banner and screenshots, Catalog disclosure section, CI workflow.

### Changed
- Staging is encrypted at rest (`age` X25519 or AES-256-GCM with AAD) instead of `0600` plaintext files.
- Rotation commit zero-wipes staged ciphertext and verifies read-back digest and strong score.

## [0.1.0]

- Initial release: audit, leak scan, two-phase rotation, `passrotate` login backend, self-hosted `pass-cli-local` testing mode.
