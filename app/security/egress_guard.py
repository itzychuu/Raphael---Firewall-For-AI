"""Central SSRF & egress URL safety validator shared by browser, social, and cloud providers."""
import ipaddress
import os
import socket
from typing import Iterable, Optional
from urllib.parse import urlparse

_BLOCKED_HOSTNAMES = frozenset({
    "metadata.google.internal",
    "metadata",
    "metadata.internal",
    "169.254.169.254",
})


def _host_matches_allowlist(host: str, allow_domains: Iterable[str]) -> bool:
    host_l = host.lower().strip(".")
    for raw in allow_domains:
        d = raw.lower().strip().lstrip(".")
        if not d:
            continue
        if host_l == d or host_l.endswith("." + d):
            return True
    return False


def _is_loopback_literal_or_localhost(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_forbidden_ip(ip_obj: ipaddress._BaseAddress, allow_loopback: bool, allow_private: bool) -> bool:
    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    if ip_obj.is_loopback and not allow_loopback:
        return True
    if ip_obj.is_private and not ip_obj.is_loopback and not allow_private:
        return True
    return False


def validate_egress_url(
    url: str,
    *,
    env: Optional[str] = None,
    allow_http_loopback: bool = False,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
    allow_domains: Optional[Iterable[str]] = None,
) -> str:
    """Validate an outbound URL to prevent SSRF, metadata theft, and unauthorized egress."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    runtime_env = (env or os.getenv("RAPHAEL_ENV", "development")).strip().lower()

    if not host:
        raise ValueError("Invalid URL: missing hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Invalid URL: embedded credentials are not permitted.")
    if scheme not in ("https", "http"):
        raise ValueError("Invalid URL: only https:// (or allowed loopback http://) is permitted.")

    is_local_host = _is_loopback_literal_or_localhost(host)
    if scheme == "http":
        if not (allow_http_loopback and runtime_env != "production" and is_local_host):
            raise ValueError("URL must use https:// (http:// is only allowed for localhost in development).")

    if host in _BLOCKED_HOSTNAMES:
        raise ValueError("Invalid URL: target host is blocked by egress policy.")

    allow_list = [d for d in (allow_domains or []) if d and d.strip()]
    if allow_list and not _host_matches_allowlist(host, allow_list):
        raise ValueError(f"Navigation blocked: domain '{host}' is not in the configured allowlist.")

    allow_loopback_ip = allow_http_loopback and runtime_env != "production"

    # Literal IP check
    ip_literal = None
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal, allow_loopback=allow_loopback_ip, allow_private=allow_private_ips):
            raise ValueError("Invalid URL: target IP range is blocked by egress policy.")
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
        for info in infos:
            resolved_ip_str = info[4][0]
            try:
                resolved_ip = ipaddress.ip_address(resolved_ip_str)
            except ValueError:
                continue
            if _is_forbidden_ip(resolved_ip, allow_loopback=allow_loopback_ip, allow_private=allow_private_ips):
                raise ValueError(f"Invalid URL: hostname '{host}' resolves to blocked IP '{resolved_ip_str}'.")

    return cleaned.rstrip("/") if cleaned.endswith("/") and parsed.path == "/" else cleaned
