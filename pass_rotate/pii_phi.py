"""PII / PHI / financial-data scanner and egress sanitizer.

Layer 1 is stdlib-only and checksum-verified (Luhn, ABA 3-7-1, IBAN mod-97, NPI Luhn-80840, DEA), so it is
quiet during normal coding. Layer 2 (Presidio, GLiNER) is auto-detected and optional. Output never holds
raw values: findings carry kind, line and a placeholder only.
"""
from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path
from typing import Optional

TIERS = ("T0-public", "T1-personal", "T2-financial-pii", "T3-phi-regulated")
MAX_FILE = 5_000_000
MAX_FILES = 2000
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}

# kind -> (tier rank, high_confidence)
KINDS = {
    "us_ssn": (2, True), "us_itin": (2, True), "us_ein": (2, False), "payment_card": (2, True),
    "aba_routing": (2, True), "iban": (2, True), "financial_account": (2, False), "crypto_seed": (2, True),
    "us_npi": (3, True), "us_dea": (3, True), "medical_mrn": (3, False), "medical_mbi": (3, True),
    "medical_icd10": (3, False), "email": (1, False),
    "person": (1, False), "location": (1, False), "date_time": (1, False),
    "medical_license": (3, False), "us_bank_number": (2, False), "us_passport": (2, False),
    "gliner_entity": (2, False),
}
HIGH_CONFIDENCE = {k for k, (_, hc) in KINDS.items() if hc}

# ---------------------------------------------------------------- checksums


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def aba_ok(d: str) -> bool:
    if len(d) != 9 or not d.isdigit():
        return False
    n = [int(c) for c in d]
    return (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])) % 10 == 0 and d != "0" * 9


_IBAN_LEN = {"AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
             "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27,
             "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25,
             "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TR": 26, "AE": 23, "SA": 24, "IL": 23, "BR": 29}


def iban_ok(value: str) -> bool:
    v = re.sub(r"\s+", "", value).upper()
    if _IBAN_LEN.get(v[:2]) != len(v) or not v.isalnum():
        return False
    moved = v[4:] + v[:4]
    num = "".join(str(int(c, 36)) for c in moved)
    return int(num) % 97 == 1


def npi_ok(d: str) -> bool:
    return len(d) == 10 and d.isdigit() and d[0] in "12" and luhn_ok("80840" + d)


def dea_ok(v: str) -> bool:
    if not re.fullmatch(r"[ABFGHJKLMPRSTUX][A-Z9]\d{7}", v):
        return False
    n = [int(c) for c in v[2:]]
    return (n[0] + n[2] + n[4] + 2 * (n[1] + n[3] + n[5])) % 10 == n[6]


def ssn_ok(a: str, g: str, s: str) -> bool:
    return not (a in ("000", "666") or a.startswith("9") or g == "00" or s == "0000")


def _card_ok(digits: str) -> bool:
    n = len(digits)
    if not 13 <= n <= 19 or not luhn_ok(digits) or len(set(digits)) == 1:
        return False
    if digits[0] == "4":
        return n in (13, 16, 19)
    if digits[:2] in ("34", "37"):
        return n == 15
    p2, p4 = int(digits[:2]), int(digits[:4])
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return n == 16
    if digits[:4] == "6011" or digits[:2] == "65":
        return 16 <= n <= 19
    return False


# ---------------------------------------------------------------- layer 1

_CTX = 48  # chars of look-behind context for keyword-gated kinds


def _ctx_before(text: str, start: int, rx: re.Pattern, width: int = _CTX) -> bool:
    return bool(rx.search(text[max(0, start - width):start]))


_R_EIN = re.compile(r"\b(?:ein|fein|tax|employer)\b", re.I)
_R_ABA = re.compile(r"\b(?:routing|aba|ach|wire|rtn)\b", re.I)
_R_NPI = re.compile(r"\b(?:npi|provider|hipaa|clinic)\b", re.I)
_R_DEA = re.compile(r"\b(?:dea|rx|prescrib\w*)\b", re.I)
_R_MED = re.compile(r"\b(?:diagnosis|icd(?:-?10)?|patient|phi|hipaa|chart)\b", re.I)

_RX_SSN = re.compile(r"(?<![\w-])(\d{3})-(\d{2})-(\d{4})(?![\w-])")
_RX_ITIN = re.compile(r"(?<![\w-])(9\d{2})-([789]\d)-(\d{4})(?![\w-])")
_RX_EIN = re.compile(r"(?<![\w-])\d{2}-\d{7}(?![\w-])")
_RX_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
_RX_NINE = re.compile(r"(?<![\w.-])\d{9}(?![\w.-])")
_RX_TEN = re.compile(r"(?<![\w.-])\d{10}(?![\w.-])")
_RX_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])")
_RX_DEA = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{7}(?![A-Za-z0-9])")
_RX_MRN = re.compile(r"\bMRN[:#\s-]+([A-Z0-9-]{5,14})\b", re.I)
_AL = "AC-HJKMNP-RT-Y"
_RX_MBI = re.compile(rf"(?<![A-Za-z0-9])[1-9][{_AL}][{_AL}0-9]\d[{_AL}][{_AL}0-9]\d[{_AL}]{{2}}\d{{2}}(?![A-Za-z0-9])")
_RX_ICD = re.compile(r"(?<![\w.])[A-TV-Z]\d{2}\.\d{1,4}[A-Z]?(?![\w.])")
_RX_FIN = re.compile(r"\b(?:account\s*(?:no\.?|num(?:ber)?|#)|checking|savings|brokerage|401\(?k\)?|ira)\b[^\d\n]{0,20}(\d{8,17})(?!\d)", re.I)
_RX_SEED = re.compile(r"(?:seed\s+phrase|mnemonic|recovery\s+phrase|bip-?39)[^a-z\n]{0,12}((?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8})(?![a-z])", re.I)
_RX_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}(?![\w-])")


def _layer1(text: str) -> list:
    """Return ``[(kind, start, end)]`` with overlaps resolved in priority order."""
    found, claimed = [], []

    def free(s, e):
        return all(e <= cs or s >= ce for cs, ce in claimed)

    def add(kind, s, e):
        if free(s, e):
            claimed.append((s, e))
            found.append((kind, s, e))

    for m in _RX_SEED.finditer(text):
        if len(m.group(1).split()) in (12, 24):
            add("crypto_seed", m.start(1), m.end(1))
    for m in _RX_IBAN.finditer(text):
        if iban_ok(m.group(0)):
            add("iban", m.start(), m.end())
    for m in _RX_CARD.finditer(text):
        if _card_ok(re.sub(r"\D", "", m.group(0))):
            add("payment_card", m.start(), m.end())
    for m in _RX_SSN.finditer(text):
        if ssn_ok(*m.groups()):
            add("us_ssn", m.start(), m.end())
    for m in _RX_ITIN.finditer(text):
        add("us_itin", m.start(), m.end())
    for m in _RX_DEA.finditer(text):
        if dea_ok(m.group(0)) and _ctx_before(text, m.start(), _R_DEA):
            add("us_dea", m.start(), m.end())
    for m in _RX_TEN.finditer(text):
        if npi_ok(m.group(0)) and _ctx_before(text, m.start(), _R_NPI):
            add("us_npi", m.start(), m.end())
    for m in _RX_NINE.finditer(text):
        if aba_ok(m.group(0)) and _ctx_before(text, m.start(), _R_ABA):
            add("aba_routing", m.start(), m.end())
    for m in _RX_EIN.finditer(text):
        if _ctx_before(text, m.start(), _R_EIN):
            add("us_ein", m.start(), m.end())
    for m in _RX_MBI.finditer(text):
        add("medical_mbi", m.start(), m.end())
    for m in _RX_MRN.finditer(text):
        if any(c.isdigit() for c in m.group(1)):
            add("medical_mrn", m.start(1), m.end(1))
    for m in _RX_ICD.finditer(text):
        if _ctx_before(text, m.start(), _R_MED, 80) or _R_MED.search(text[m.end():m.end() + 40]):
            add("medical_icd10", m.start(), m.end())
    for m in _RX_FIN.finditer(text):
        add("financial_account", m.start(1), m.end(1))
    for m in _RX_EMAIL.finditer(text):
        add("email", m.start(), m.end())
    return sorted(found, key=lambda f: f[1])


# ---------------------------------------------------------------- layer 2 (optional)

def engines() -> dict:
    def has(mod):
        try:
            return importlib.util.find_spec(mod) is not None
        except (ImportError, ValueError):
            return False
    return {"layer1": True, "presidio": has("presidio_analyzer"), "gliner": has("gliner")}


_PRESIDIO_MAP = {"PERSON": "person", "LOCATION": "location", "DATE_TIME": "date_time",
                 "MEDICAL_LICENSE": "medical_license", "US_BANK_NUMBER": "us_bank_number",
                 "US_PASSPORT": "us_passport"}
_presidio_engine = None


def _layer2_presidio(text: str) -> list:
    global _presidio_engine
    from presidio_analyzer import AnalyzerEngine  # type: ignore
    if _presidio_engine is None:
        _presidio_engine = AnalyzerEngine()
    res = _presidio_engine.analyze(text=text, language="en", entities=list(_PRESIDIO_MAP), score_threshold=0.6)
    return [(_PRESIDIO_MAP[r.entity_type], r.start, r.end) for r in res if r.entity_type in _PRESIDIO_MAP]


_gliner_model = None
_GLINER_LABELS = ["bank account number", "medical diagnosis", "patient name", "tax identification number",
                  "insurance policy number"]


def _layer2_gliner(text: str) -> list:
    global _gliner_model
    from gliner import GLiNER  # type: ignore
    if _gliner_model is None:
        _gliner_model = GLiNER.from_pretrained("urchade/gliner_multi_pii-v1")
    return [("gliner_entity", e["start"], e["end"]) for e in _gliner_model.predict_entities(text, _GLINER_LABELS)]


def _detect(text: str, use_ner: bool, use_gliner: bool, used: Optional[set] = None) -> list:
    found = _layer1(text)
    if used is not None:
        used.add("layer1")
    extra = []
    for flag, name, fn in ((use_ner, "presidio", _layer2_presidio), (use_gliner, "gliner", _layer2_gliner)):
        if flag and engines().get(name):
            try:
                extra += fn(text)
                if used is not None:
                    used.add(name)
            except Exception:
                continue
    for kind, s, e in extra:
        if all(e <= fs or s >= fe for _, fs, fe in found):
            found.append((kind, s, e))
    return sorted(found, key=lambda f: f[1])


# ---------------------------------------------------------------- public API

def token(kind: str) -> str:
    return kind.upper()


def sanitize_egress(text: str, *, mode: str = "redact", high_confidence_only: bool = True) -> tuple:
    """Fast, stdlib-only sanitizer for ``transform_tool_result``.

    Returns ``(sanitized_text, [{"kind": ..., "count": n}])``. ``mode``: ``redact`` -> ``[REDACTED:US_SSN]``,
    ``pseudonymize`` -> deterministic ``[PII_US_SSN_1]`` (same value, same token within the call).
    """
    if not isinstance(text, str) or not text:
        return text, []
    found = [f for f in _layer1(text) if not high_confidence_only or f[0] in HIGH_CONFIDENCE]
    if not found:
        return text, []
    counts, seen, nxt = {}, {}, {}
    out, pos = [], 0
    for kind, s, e in found:
        counts[kind] = counts.get(kind, 0) + 1
        if mode == "pseudonymize":
            raw = text[s:e]
            if (kind, raw) not in seen:
                nxt[kind] = nxt.get(kind, 0) + 1
                seen[(kind, raw)] = nxt[kind]
            repl = f"[PII_{token(kind)}_{seen[(kind, raw)]}]"
        else:
            repl = f"[REDACTED:{token(kind)}]"
        out.append(text[pos:s])
        out.append(repl)
        pos = e
    out.append(text[pos:])
    return "".join(out), [{"kind": k, "count": n} for k, n in sorted(counts.items())]


def _read_text(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > MAX_FILE:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\0" in raw[:8192]:
        return None
    return raw.decode("utf-8", "ignore")


def _looks_like_path(target: str) -> bool:
    if not target or "\n" in target or len(target) > 4096:
        return False
    try:
        return Path(target).expanduser().exists()
    except OSError:
        return False


def _sources(target: str, is_path: Optional[bool]) -> tuple:
    """Returns ``([(label, text)], skipped_binary)``."""
    path_mode = _looks_like_path(target) if is_path is None else is_path
    if not path_mode:
        return [("text", target)], 0
    p = Path(target).expanduser()
    files = [p] if p.is_file() else []
    if p.is_dir():
        for root, dirs, names in os.walk(p):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            files += [Path(root) / n for n in names]
            if len(files) >= MAX_FILES:
                break
    out, skipped = [], 0
    for f in files[:MAX_FILES]:
        txt = _read_text(f)
        if txt is None:
            skipped += 1
        else:
            out.append((str(f), txt))
    return out, skipped


def scan_pii_phi(target: str, *, is_path: Optional[bool] = None, mode: str = "redact", use_ner: bool = True,
                 use_gliner: bool = False) -> dict:
    """Scan text or a file/dir. Never returns raw PII/PHI: only kinds, counts, lines and placeholders."""
    sources, skipped = _sources(target, is_path)
    counts: dict = {}
    previews: list = []
    used: set = set()
    rank = 0
    high = 0
    for label, text in sources:
        for kind, s, e in _detect(text, use_ner, use_gliner, used):
            counts[kind] = counts.get(kind, 0) + 1
            rank = max(rank, KINDS.get(kind, (1, False))[0])
            high += kind in HIGH_CONFIDENCE
            if len(previews) < 25:
                line = text.count("\n", 0, s) + 1
                previews.append({"source": label if label != "text" else "text", "line": line, "kind": kind,
                                 "redacted": f"[PII_{token(kind)}_{len(previews) + 1}]" if mode == "pseudonymize"
                                 else f"[REDACTED:{token(kind)}]"})
    tier = TIERS[rank]
    if tier == "T3-phi-regulated" or (tier == "T2-financial-pii" and high >= 3):
        handling = "keep_in_private_zone"
    elif tier == "T0-public":
        handling = "ok_for_frontier"
    else:
        handling = "redact_before_egress"
    return {"privacy_tier": tier, "entities": counts, "total_entities": sum(counts.values()),
            "previews": previews, "frontier_safe": tier == "T0-public", "recommended_handling": handling,
            "sources_scanned": len(sources), "skipped_binary_or_large": skipped,
            "engines_used": sorted(used), "engines_available": engines()}
