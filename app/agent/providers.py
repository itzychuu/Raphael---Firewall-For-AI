"""Cloud LLM provider routing and SSRF-safe configuration for RAPHAEL."""
from dataclasses import dataclass
import ipaddress
import logging
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import requests

logger = logging.getLogger("raphael.providers")

DEFAULT_CLOUD_TIMEOUT = int(os.getenv("RAPHAEL_CLOUD_TIMEOUT", "60"))
DEFAULT_ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_ANTHROPIC_MAX_TOKENS = 1024

_SECRET_SCRUB_RE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{8,}|AIza[A-Za-z0-9_\-]{12,}|Bearer\s+[A-Za-z0-9_\-\.]{8,})"
)


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    label: str
    kind: str  # "ollama" | "openai_compat" | "anthropic"
    default_model: str
    default_base_url: str
    env_key_vars: tuple[str, ...]
    requires_api_key: bool = True
    allows_custom_base_url: bool = False


PROVIDER_SPECS: Dict[str, ProviderSpec] = {
    "ollama": ProviderSpec(
        id="ollama",
        label="Ollama (Local)",
        kind="ollama",
        default_model=os.getenv("RAPHAEL_OLLAMA_MODEL", "qwen3:4b-instruct"),
        default_base_url=os.getenv("RAPHAEL_OLLAMA_URL", "http://127.0.0.1:11434/api/chat"),
        env_key_vars=(),
        requires_api_key=False,
    ),
    "openai": ProviderSpec(
        id="openai",
        label="OpenAI",
        kind="openai_compat",
        default_model="gpt-4o-mini",
        default_base_url="https://api.openai.com/v1",
        env_key_vars=("OPENAI_API_KEY",),
    ),
    "anthropic": ProviderSpec(
        id="anthropic",
        label="Anthropic",
        kind="anthropic",
        default_model="claude-sonnet-4-20250514",
        default_base_url="https://api.anthropic.com/v1/messages",
        env_key_vars=("ANTHROPIC_API_KEY",),
    ),
    "gemini": ProviderSpec(
        id="gemini",
        label="Google Gemini",
        kind="openai_compat",
        default_model="gemini-2.5-flash",
        default_base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        env_key_vars=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ),
    "openrouter": ProviderSpec(
        id="openrouter",
        label="OpenRouter",
        kind="openai_compat",
        default_model="openai/gpt-4o-mini",
        default_base_url="https://openrouter.ai/api/v1",
        env_key_vars=("OPENROUTER_API_KEY",),
    ),
    "custom": ProviderSpec(
        id="custom",
        label="Custom (OpenAI-Compatible)",
        kind="openai_compat",
        default_model=os.getenv("RAPHAEL_CLOUD_MODEL", ""),
        default_base_url=os.getenv("RAPHAEL_CLOUD_BASE_URL", ""),
        env_key_vars=("RAPHAEL_CLOUD_API_KEY",),
        requires_api_key=False,
        allows_custom_base_url=True,
    ),
}

ALLOWED_PROVIDERS = tuple(PROVIDER_SPECS.keys())


def _scrub_error_text(text: str, api_key: Optional[str] = None) -> str:
    """Remove any API key or bearer token material from error messages."""
    cleaned = (text or "").strip().replace("\r", " ").replace("\n", " ")
    if api_key and len(api_key) >= 4:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    cleaned = _SECRET_SCRUB_RE.sub("[REDACTED]", cleaned)
    return cleaned[:240]


def normalize_provider(provider: Optional[str]) -> str:
    """Return a validated lowercase provider id, defaulting to 'ollama'."""
    if not provider or not provider.strip():
        return "ollama"
    pid = provider.strip().lower()
    if pid not in PROVIDER_SPECS:
        raise ValueError(f"Unsupported provider '{pid}'. Allowed: {', '.join(ALLOWED_PROVIDERS)}")
    return pid


def resolve_api_key(provider: str, request_api_key: Optional[str] = None) -> Optional[str]:
    """Resolve API key from request header first, then environment variables."""
    if request_api_key and request_api_key.strip():
        return request_api_key.strip()
    spec = PROVIDER_SPECS.get(provider)
    if not spec:
        return None
    for env_var in spec.env_key_vars:
        val = os.getenv(env_var, "").strip()
        if val:
            return val
    return None


def get_provider_catalog() -> List[Dict[str, Any]]:
    """Return safe provider metadata without ever exposing API key values."""
    catalog: List[Dict[str, Any]] = []
    for spec in PROVIDER_SPECS.values():
        env_configured = any(bool(os.getenv(k, "").strip()) for k in spec.env_key_vars)
        default_url = (
            os.getenv("RAPHAEL_CLOUD_BASE_URL", spec.default_base_url)
            if spec.id == "custom"
            else spec.default_base_url
        )
        default_model = (
            os.getenv("RAPHAEL_CLOUD_MODEL", spec.default_model)
            if spec.id == "custom"
            else spec.default_model
        )
        catalog.append({
            "id": spec.id,
            "label": spec.label,
            "default_model": default_model,
            "default_base_url": default_url,
            "requires_api_key": spec.requires_api_key,
            "allows_custom_base_url": spec.allows_custom_base_url,
            "env_key_configured": env_configured,
        })
    return catalog


def _is_loopback_host(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def validate_custom_base_url(base_url: str, env: Optional[str] = None) -> str:
    """Validate a custom OpenAI-compatible base URL to prevent unsafe SSRF targets."""
    cleaned = (base_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("Custom provider requires a Base URL (e.g., https://api.groq.com/openai/v1).")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    runtime_env = (env or os.getenv("RAPHAEL_ENV", "development")).strip().lower()

    if not host:
        raise ValueError("Invalid base URL: missing hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Invalid base URL: embedded credentials are not permitted.")
    if scheme not in ("https", "http"):
        raise ValueError("Invalid base URL: only https:// (or loopback http:// in dev) is permitted.")

    if scheme == "http":
        if runtime_env == "production" or not _is_loopback_host(host):
            raise ValueError("Custom base URL must use https:// (http:// is only allowed for localhost in development).")

    # Block cloud metadata / link-local / unspecified IP ranges
    if host in ("metadata.google.internal", "metadata"):
        raise ValueError("Invalid base URL: target host is not permitted.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_link_local or ip.is_unspecified or ip.is_multicast):
        raise ValueError("Invalid base URL: target IP range is not permitted.")

    return cleaned


def normalize_openai_chat_url(base_url: str) -> str:
    """Convert an OpenAI-compatible base URL into its /chat/completions endpoint."""
    cleaned = base_url.strip().rstrip("/")
    if cleaned.endswith("/chat/completions"):
        return cleaned
    return f"{cleaned}/chat/completions"


def _extract_http_error_detail(response: Optional[requests.Response], api_key: Optional[str]) -> str:
    if response is None:
        return ""
    try:
        data = response.json()
        if isinstance(data, dict):
            err = data.get("error")
            if isinstance(err, dict) and err.get("message"):
                return _scrub_error_text(str(err["message"]), api_key)
            if isinstance(err, str):
                return _scrub_error_text(err, api_key)
            if data.get("message"):
                return _scrub_error_text(str(data["message"]), api_key)
    except Exception:
        pass
    return _scrub_error_text(response.text, api_key)


def call_provider_messages(
    provider: str,
    messages: List[Dict[str, str]],
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: int = DEFAULT_CLOUD_TIMEOUT,
) -> str:
    """Send chat messages to a configured cloud LLM provider."""
    pid = normalize_provider(provider)
    spec = PROVIDER_SPECS[pid]
    if pid == "ollama":
        raise ValueError("Use Ollama path directly for provider 'ollama'.")

    resolved_key = resolve_api_key(pid, api_key)
    if spec.requires_api_key and not resolved_key:
        raise RuntimeError(
            f"Missing API key for {spec.label}. Enter it in Model Settings or set {spec.env_key_vars[0]} in .env."
        )

    selected_model = (model or spec.default_model).strip()
    if pid == "custom" and not selected_model:
        selected_model = os.getenv("RAPHAEL_CLOUD_MODEL", "").strip()
    if not selected_model:
        raise RuntimeError(f"Missing model name for {spec.label}.")

    if spec.allows_custom_base_url:
        raw_base = (base_url or spec.default_base_url or os.getenv("RAPHAEL_CLOUD_BASE_URL", "")).strip()
        target_base = validate_custom_base_url(raw_base)
    else:
        target_base = spec.default_base_url

    try:
        if spec.kind == "anthropic":
            system_parts = [m["content"] for m in messages if m.get("role") == "system" and m.get("content")]
            chat_messages = [
                {"role": "assistant" if m.get("role") == "assistant" else "user", "content": m.get("content", "")}
                for m in messages
                if m.get("role") != "system"
            ]
            headers = {
                "Content-Type": "application/json",
                "x-api-key": resolved_key or "",
                "anthropic-version": DEFAULT_ANTHROPIC_VERSION,
            }
            payload: Dict[str, Any] = {
                "model": selected_model,
                "max_tokens": DEFAULT_ANTHROPIC_MAX_TOKENS,
                "messages": chat_messages,
            }
            if system_parts:
                payload["system"] = "\n\n".join(system_parts)

            resp = requests.post(target_base, headers=headers, json=payload, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
            blocks = data.get("content") or []
            return "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text")

        # OpenAI-compatible Chat Completions API (OpenAI, Gemini, OpenRouter, Custom)
        url = normalize_openai_chat_url(target_base)
        headers = {"Content-Type": "application/json"}
        if resolved_key:
            headers["Authorization"] = f"Bearer {resolved_key}"

        payload = {
            "model": selected_model,
            "messages": messages,
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise RuntimeError(f"{spec.label} returned an empty completion response.")
        message_obj = choices[0].get("message") or {}
        content = message_obj.get("content", "")
        if isinstance(content, list):
            content = "".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
        return str(content)

    except requests.exceptions.Timeout as exc:
        logger.error(f"Cloud provider timeout ({pid}, model={selected_model})")
        raise RuntimeError(f"{spec.label} request timed out after {timeout}s.") from exc
    except requests.exceptions.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else "unknown"
        detail = _extract_http_error_detail(exc.response, resolved_key)
        logger.error(f"Cloud provider HTTP error ({pid}, status={status_code}): {detail}")
        suffix = f" ({detail})" if detail else ""
        raise RuntimeError(f"{spec.label} error (HTTP {status_code}){suffix}") from exc
    except requests.exceptions.RequestException as exc:
        detail = _scrub_error_text(str(exc), resolved_key)
        logger.error(f"Cloud provider connection error ({pid}): {detail}")
        raise RuntimeError(f"{spec.label} connection error: {detail}") from exc
