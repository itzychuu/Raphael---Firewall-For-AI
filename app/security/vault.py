"""OS-backed secret vault and dynamic DLP fingerprint registry for RAPHAEL.

Secrets are stored in the OS credential store (via `keyring`, e.g. Windows Credential
Manager) when available, with an environment-variable fallback. Exact values and
encoded variants are tracked in memory only as redaction candidates — never returned
by management APIs, never logged, and never exposed to LLMs.
"""
import base64
import logging
import os
import threading
from typing import Dict, List, Optional, Set
from urllib.parse import quote

logger = logging.getLogger("raphael.vault")

SERVICE_NAME = "raphael-security-gateway"

# Known connector secret keys managed by the vault
MANAGED_SECRET_NAMES: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "RAPHAEL_CLOUD_API_KEY",
    "EMAIL_IMAP_PASSWORD",
    "EMAIL_SMTP_PASSWORD",
    "TELEGRAM_BOT_TOKEN",
    "DISCORD_BOT_TOKEN",
    "REDDIT_ACCESS_TOKEN",
    "X_BEARER_TOKEN",
)

try:
    import keyring as _keyring  # type: ignore
    _KEYRING_AVAILABLE = True
except Exception:
    _keyring = None
    _KEYRING_AVAILABLE = False

_LOCK = threading.Lock()
_VOLATILE_CACHE: Dict[str, str] = {}


def _is_valid_secret_name(name: str) -> bool:
    return bool(name) and len(name) <= 64 and all(c.isupper() or c.isdigit() or c == "_" for c in name)


def get_secret(name: str, env_fallback: bool = True) -> Optional[str]:
    """Retrieve a secret from OS keyring, volatile cache, or optional env var."""
    key = (name or "").strip().upper()
    if not key:
        return None
    if _KEYRING_AVAILABLE:
        try:
            val = _keyring.get_password(SERVICE_NAME, key)
            if val:
                with _LOCK:
                    _VOLATILE_CACHE[key] = val
                return val
        except Exception as exc:
            logger.debug(f"Keyring read skipped for {key}: {exc}")
    with _LOCK:
        cached = _VOLATILE_CACHE.get(key)
    if cached:
        return cached
    if env_fallback:
        env_val = os.getenv(key, "").strip()
        if env_val:
            return env_val
    return None


def set_secret(name: str, value: str) -> str:
    """Store a secret in OS keyring (or volatile in-memory cache if keyring unavailable).
    Returns storage backend used ('keyring' or 'memory').
    """
    key = (name or "").strip().upper()
    val = (value or "").strip()
    if not _is_valid_secret_name(key):
        raise ValueError("Secret name must use uppercase letters, digits, and underscores only.")
    if not val:
        raise ValueError("Secret value cannot be empty.")

    with _LOCK:
        _VOLATILE_CACHE[key] = val

    if _KEYRING_AVAILABLE:
        try:
            _keyring.set_password(SERVICE_NAME, key, val)
            return "keyring"
        except Exception as exc:
            logger.warning(f"Keyring write failed for {key}; kept in memory only: {exc}")
    return "memory"


def delete_secret(name: str) -> bool:
    """Remove a secret from OS keyring and in-memory cache."""
    key = (name or "").strip().upper()
    removed = False
    with _LOCK:
        if key in _VOLATILE_CACHE:
            del _VOLATILE_CACHE[key]
            removed = True
    if _KEYRING_AVAILABLE:
        try:
            _keyring.delete_password(SERVICE_NAME, key)
            removed = True
        except Exception:
            pass
    return removed


def has_secret(name: str) -> bool:
    return bool(get_secret(name))


def list_configured_secrets() -> List[Dict[str, object]]:
    """Return metadata for managed secrets (names and configured booleans only — never values)."""
    items: List[Dict[str, object]] = []
    for name in MANAGED_SECRET_NAMES:
        items.append({
            "name": name,
            "configured": has_secret(name),
            "backend": "keyring" if _KEYRING_AVAILABLE else "env_or_memory",
        })
    return items


def get_secret_variants_for_dlp() -> List[str]:
    """Return exact, base64, and URL-encoded forms of configured secrets (>= 8 chars)
    so Output DLP can redact leaked credentials even without matching a regex.
    """
    raw_values: Set[str] = set()
    with _LOCK:
        for val in _VOLATILE_CACHE.values():
            if val and len(val) >= 8:
                raw_values.add(val)

    for name in MANAGED_SECRET_NAMES:
        env_val = os.getenv(name, "").strip()
        if env_val and len(env_val) >= 8:
            raw_values.add(env_val)

    variants: Set[str] = set()
    for val in raw_values:
        variants.add(val)
        try:
            b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
            if len(b64) >= 10:
                variants.add(b64)
            url_enc = quote(val, safe="")
            if url_enc != val:
                variants.add(url_enc)
        except Exception:
            pass

    # Longest first so partial overlaps don't leave trailing characters
    return sorted(variants, key=len, reverse=True)
