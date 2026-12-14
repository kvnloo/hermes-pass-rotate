"""Small stdlib helpers: origins, atomic 0600 files, hashing, masking. Nothing here logs a secret."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha1_hex_upper(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest().upper()  # noqa: S324 - HIBP k-anonymity protocol


def normalize_origin(url: str) -> str:
    """``scheme://host[:port]`` (default ports stripped) for https URLs and loopback http URLs; else ''."""
    value = (url or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urlsplit(value)
        scheme, host, port = (parts.scheme or "").lower(), (parts.hostname or "").lower(), parts.port
    except ValueError:
        return ""
    if not host or scheme not in ("http", "https"):
        return ""
    if scheme == "http" and host not in _LOOPBACK:
        return ""
    if ":" in host:
        host = f"[{host}]"
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def mask_secret(value: str) -> str:
    """``prefix****suffix`` - never more than 4 chars each side, and nothing for short values."""
    if len(value) >= 16:
        return f"{value[:4]}****{value[-4:]}"
    if len(value) >= 8:
        return f"{value[:2]}****"
    return "****"


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def atomic_write(path: Path, data: str | bytes, mode: int = 0o600) -> None:
    """Write ``data`` to ``path`` via a same-dir temp file created 0600, fsync'd, then renamed."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    ensure_private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj) -> None:
    atomic_write(path, json.dumps(obj, indent=2, sort_keys=True))


def wipe_file(path: Path) -> bool:
    """Overwrite with zeros, fsync, unlink. Returns True when the file is gone."""
    try:
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            fh.write(b"\0" * size)
            fh.flush()
            os.fsync(fh.fileno())
    except FileNotFoundError:
        return True
    except OSError:
        pass
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return not path.exists()


def scrub(text: str, secrets: list[str] | tuple[str, ...]) -> str:
    """Remove every known secret from free text (error messages, CLI stderr)."""
    for s in secrets:
        if s and len(s) >= 4:
            text = text.replace(s, "«redacted»")
    return text
