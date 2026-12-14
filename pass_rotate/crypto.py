"""At-rest encryption for staged secrets and sealed documents. Zero mandatory dependencies.

Backends, best first (``mode="auto"``):

1. ``age`` (X25519): identity in ``<state>/keys/staging.agekey`` (0600, dir 0700). Data moves over
   stdin/stdout, so no secret or plaintext ever appears on argv.
2. ``aesgcm``: ``cryptography`` AES-256-GCM with a 0600 32-byte key and a random 96-bit nonce. The context
   string (``rotation:<id>`` / ``doc:<class>:<id>``) is bound as AAD.
3. ``none``: only when asked for explicitly, or when neither backend exists (flagged ``encrypted: false``).

Envelopes are versioned JSON bytes: ``{"v": 1, "alg": ..., "aad": ..., ...}``.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

MODES = ("auto", "age", "aesgcm", "none")
ENVELOPE_VERSION = 1
ALG_AGE, ALG_AES, ALG_NONE = "age-x25519", "aes-256-gcm", "none"


class CryptoError(RuntimeError):
    pass


# ---------------------------------------------------------------- helpers

def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _keys_dir(state_dir) -> Path:
    d = Path(state_dir).expanduser() / "keys"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(d, 0o700)
        os.chmod(d.parent, 0o700)
    except OSError:
        pass
    return d


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def age_tools() -> Optional[tuple]:
    age, keygen = shutil.which("age"), shutil.which("age-keygen")
    return (age, keygen) if age and keygen else None


def _aesgcm_cls():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except Exception:
        return None


def available_backends() -> dict:
    return {"age": age_tools() is not None, "aesgcm": _aesgcm_cls() is not None}


def resolve_mode(mode: str = "auto") -> str:
    mode = (mode or "auto").strip().lower()
    if mode not in MODES:
        mode = "auto"
    avail = available_backends()
    if mode == "auto":
        return "age" if avail["age"] else "aesgcm" if avail["aesgcm"] else "none"
    if mode in ("age", "aesgcm") and not avail[mode]:
        raise CryptoError(f"encryption backend '{mode}' requested but not available")
    return mode


def _aad_digest(aad: str) -> bytes:
    return hashlib.sha256(aad.encode("utf-8")).digest()


# ---------------------------------------------------------------- age

def _age_identity(state_dir) -> Path:
    return _keys_dir(state_dir) / "staging.agekey"


def init_age_key(state_dir) -> dict:
    """Create the X25519 staging identity if missing. Returns the public recipient only."""
    tools = age_tools()
    if not tools:
        raise CryptoError("age / age-keygen not found on PATH")
    ident = _age_identity(state_dir)
    created = False
    if not ident.exists():
        r = subprocess.run([tools[1], "-o", str(ident)], capture_output=True, text=True, timeout=30)
        if r.returncode != 0 or not ident.exists():
            raise CryptoError("age-keygen failed")
        os.chmod(ident, 0o600)
        created = True
    return {"created": created, "recipient": _age_recipient(state_dir), "identity_mode": "0600"}


def _age_recipient(state_dir) -> str:
    tools = age_tools()
    r = subprocess.run([tools[1], "-y", str(_age_identity(state_dir))], capture_output=True, text=True, timeout=30)
    pub = r.stdout.strip()
    if r.returncode != 0 or not pub.startswith("age1"):
        raise CryptoError("could not derive age recipient")
    return pub


def _age_encrypt(state_dir, data: bytes) -> bytes:
    init_age_key(state_dir)
    r = subprocess.run([age_tools()[0], "-r", _age_recipient(state_dir)], input=data, capture_output=True, timeout=60)
    if r.returncode != 0:
        raise CryptoError("age encryption failed")
    return r.stdout


def _age_decrypt(state_dir, blob: bytes) -> bytes:
    r = subprocess.run([age_tools()[0], "-d", "-i", str(_age_identity(state_dir))], input=blob,
                       capture_output=True, timeout=60)
    if r.returncode != 0:
        raise CryptoError("age decryption failed")
    return r.stdout


# ---------------------------------------------------------------- aes-gcm

def _aes_key(state_dir) -> bytes:
    path = _keys_dir(state_dir) / "staging.key"
    if not path.exists():
        try:
            _write_private(path, os.urandom(32))
        except FileExistsError:
            pass
    key = path.read_bytes()
    if len(key) != 32:
        raise CryptoError("staging key is corrupt")
    return key


# ---------------------------------------------------------------- public API

def seal_bytes(data: bytes, aad: str, state_dir, mode: str = "auto") -> tuple:
    """Encrypt ``data`` bound to context ``aad``. Returns ``(envelope_bytes, info)``."""
    requested = (mode or "auto").strip().lower()
    alg_mode = resolve_mode(requested)
    info = {"mode": alg_mode, "encrypted": alg_mode != "none", "warning": ""}
    env = {"v": ENVELOPE_VERSION, "aad": aad}
    if alg_mode == "age":
        env.update(alg=ALG_AGE, ct_b64=_b64(_age_encrypt(state_dir, _aad_digest(aad) + data)))
    elif alg_mode == "aesgcm":
        import secrets as _s
        nonce = _s.token_bytes(12)
        ct = _aesgcm_cls()(_aes_key(state_dir)).encrypt(nonce, data, aad.encode("utf-8"))
        env.update(alg=ALG_AES, nonce_b64=_b64(nonce), ct_b64=_b64(ct))
    else:
        env.update(alg=ALG_NONE, pt_b64=_b64(data))
        info["warning"] = ("staging is NOT encrypted: " + ("requested mode 'none'" if requested == "none"
                           else "neither age nor cryptography is available"))
    info["alg"] = env["alg"]
    return json.dumps(env, sort_keys=True).encode("utf-8"), info


def parse_envelope(blob: bytes) -> Optional[dict]:
    """Return the envelope dict, or None when ``blob`` is not one (legacy plaintext)."""
    try:
        env = json.loads(blob.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return env if isinstance(env, dict) and env.get("v") == ENVELOPE_VERSION and "alg" in env else None


def unseal_bytes(blob: bytes, aad: str, state_dir) -> bytes:
    env = parse_envelope(blob)
    if env is None:
        raise CryptoError("not a pass-rotate envelope")
    if not hmac.compare_digest(str(env.get("aad", "")).encode(), aad.encode()):
        raise CryptoError("context (AAD) mismatch")
    alg = env["alg"]
    try:
        if alg == ALG_AGE:
            plain = _age_decrypt(state_dir, _unb64(env["ct_b64"]))
            if not hmac.compare_digest(plain[:32], _aad_digest(aad)):
                raise CryptoError("context (AAD) mismatch")
            return plain[32:]
        if alg == ALG_AES:
            cls = _aesgcm_cls()
            if cls is None:
                raise CryptoError("cryptography is not installed")
            return cls(_aes_key(state_dir)).decrypt(_unb64(env["nonce_b64"]), _unb64(env["ct_b64"]), aad.encode("utf-8"))
        if alg == ALG_NONE:
            return _unb64(env["pt_b64"])
    except CryptoError:
        raise
    except Exception:
        raise CryptoError("decryption failed") from None
    raise CryptoError(f"unknown algorithm {alg!r}")


def secure_wipe(path) -> bool:
    """Overwrite file bytes with zeros, fsync, unlink. True once the file is gone."""
    p = Path(path)
    try:
        size = p.stat().st_size
        with open(p, "r+b") as fh:
            remaining = size
            while remaining > 0:
                n = min(remaining, 1 << 20)
                fh.write(b"\0" * n)
                remaining -= n
            fh.flush()
            os.fsync(fh.fileno())
    except FileNotFoundError:
        return True
    except OSError:
        pass
    try:
        p.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return not p.exists()


def status(state_dir, mode: str = "auto") -> dict:
    avail = available_backends()
    try:
        selected = resolve_mode(mode)
        err = ""
    except CryptoError as exc:
        selected, err = "none", str(exc)
    out = {"requested": mode, "selected": selected, "encrypted": selected != "none", "available": avail,
           "age_path": (age_tools() or ("", ""))[0]}
    if err:
        out["warning"] = err
    elif selected == "none":
        out["warning"] = "no encryption backend available; staged secrets would be plaintext (0600)"
    return out
