# Blueprint: financial, tax and medical (PII/PHI) document stores

Goal: **maximum privacy and security without giving up convenience or developer speed.** Password managers hold credentials; they are the wrong place for tax returns and medical records. This blueprint separates the four concerns and shows how `hermes-pass-rotate` v0.2.0 enforces the boundaries.

## The four layers

| Layer | Holds | Never holds | Provided by |
|---|---|---|---|
| 1. Credential custody | Logins, API keys, destination-bound secret use | Raw PDFs, tax returns, medical records | `pass-cli` / `pass-cli-local` + `passd` |
| 2. Encrypted document store | Sealed documents, encrypted sidecars | Credentials | Paperless-ngx on LUKS/FileVault; `age` X25519 / `sops` sidecars; `pass_seal_document` and its `doc://<class>/<id>` handles |
| 3. Private execution zone | Plaintext during processing (local only) | Nothing that leaves the machine unredacted | Order of preference: API before browser, deterministic engine before LLM, local SLM (`llama.cpp`/MLX) before redaction, frontier model only after sanitization |
| 4. Egress guardrail | Nothing (it filters) | - | `pass_scan_pii_phi`, `pre_tool_call` document boundary, `transform_tool_result` redaction, optional Presidio, GLiNER, `gitleaks` |

```mermaid
flowchart TB
  subgraph L1["1. Credential custody"]
    P["pass-cli / passd"]
  end
  subgraph L2["2. Encrypted document store"]
    S["age / sops sealed files"]
    N["Paperless-ngx (disk encrypted)"]
  end
  subgraph L3["3. Private execution zone (local)"]
    E["API / deterministic engine"]
    SLM["local SLM: llama.cpp / MLX"]
  end
  subgraph L4["4. Egress guardrail"]
    G["pre_tool_call guard<br/>pass_scan_pii_phi<br/>transform_tool_result"]
  end
  F["Frontier model"]
  S --> E --> SLM --> G --> F
  N --> E
  P -. "handles only" .-> F
  F -. "doc:// handle" .-> S
```

## Privacy tiers

| Tier | Meaning | Examples | Policy |
|---|---|---|---|
| `T0-public` | Nothing sensitive detected | README text, public docs | May go to a frontier model |
| `T1-personal` | Low-risk personal data | Names, emails, phone numbers | Redact or pseudonymize before frontier use |
| `T2-financial-pii` | Checksum-verified financial or government identifiers | Cards (Luhn), ABA routing, IBAN, SSN, EIN/ITIN, crypto seeds | Seal; local processing only; frontier sees counts and handles |
| `T3-phi-regulated` | Health data under HIPAA-like regimes | NPI, DEA, MRN, Medicare MBI, ICD-10-CM | Seal; local processing only; strictest egress guard |

`pass_scan_pii_phi` assigns the tier. Treat the tier as the minimum: heuristics can miss things, so keep sensitive directories in `sensitive_doc_dirs`.

## What the plugin enforces

1. **Seal:** `pass_seal_document` encrypts the file (`age` X25519 or AES-256-GCM) into `doc_store_dir` and returns only `doc://<class>/<id>` plus an entity-count receipt (for example "3 SSN, 1 NPI"), never values.
2. **Block:** `pre_tool_call` refuses raw reads of W-2, 1099, 1040, bank statements, medical records, `*.age`, `*.sops.*` and anything under `sensitive_doc_dirs`. It can only block and fails open on internal errors.
3. **Redact:** `transform_tool_result` scrubs live API keys and checksum-verified PII/PHI from tool output before it reaches the model.
4. **Separate:** the document store is never `pass-cli` or `passd`.

## Setup recipes

Do these once; every step is optional beyond `age`.

### 1. `age` (document and staging encryption)

```bash
# macOS
brew install age
# Linux (Debian/Ubuntu)
sudo apt install age
age-keygen -o ~/.config/age/pass-rotate.key      # keep this file private (chmod 600)
```

Back up the key offline; losing it means losing sealed documents.

### 2. `sops` (encrypted sidecars)

```bash
brew install sops            # macOS
sudo apt install sops        # Linux, or download the release binary
```

Use it with the same age key so one identity covers files and metadata.

### 3. `gitleaks` (deep secret scan)

```bash
brew install gitleaks        # macOS
# Linux: download the release binary from the gitleaks GitHub releases page
```

### 4. Presidio and GLiNER (optional NER escalation)

```bash
python -m venv ~/.venvs/pii && . ~/.venvs/pii/bin/activate
pip install presidio-analyzer gliner
python -m spacy download en_core_web_lg      # Presidio's default NLP model
```

Keep this in its own environment; the plugin core stays dependency-free and auto-detects these when importable.

### 5. Paperless-ngx (searchable archive)

Run it locally with Docker Compose from the official Paperless-ngx instructions, bound to `127.0.0.1`, with its data volume on an encrypted disk:

- macOS: turn on FileVault; keep volumes under your home directory.
- Linux: create a LUKS volume, mount it, and point the compose volumes at it.

Use Paperless-ngx for search; hand the model only opaque handles.

### 6. Local `llama.cpp` (redact before anything leaves the machine)

```bash
brew install llama.cpp                       # macOS; Linux: build from source
llama-server -m <path-to-small-instruct-model.gguf> --host 127.0.0.1 --port 8080
```

A small local model can summarize or extract from a sealed document inside the private zone; only the sanitized result moves on.

### 7. Wire it up

```bash
hermes pass-rotate setup          # detects the tools above
hermes pass-rotate doctor
hermes pass-rotate pii-scan <path-to-folder>
hermes pass-rotate seal <path-to-document>
```

Then add your sensitive folders to `sensitive_doc_dirs` so the boundary guard covers them.

## Honest limits

- The guard recognizes known filename and path patterns; it is not an OS-level sandbox.
- Detectors favor precision (checksums) over recall; free-form names and addresses need Presidio/GLiNER, which can still miss.
- Sealing protects data at rest, not a compromised local machine.
- This is engineering guidance, not legal advice on HIPAA or tax-record handling.
