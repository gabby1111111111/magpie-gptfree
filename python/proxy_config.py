"""Shared proxy resolution for the Magpie GPTFree Python workers.

Single resolution entry for login, text, image, and quota-sweep requests:
an explicit value wins, then environment variables (standard names first,
then the MAGPIE_*_PROXY names the Magpie plugin host actually sets), then
the historical auto-detect of common local proxy ports. A configured proxy
is never silently skipped, and a proxy failure is never silently retried
as a direct connection — see format_proxy_aware_error().

Credential safety: a proxy URL may carry userinfo
(http://user:pass@host:port) for standard HTTP(S) proxy auth. The full URL
must never reach logs, error snapshots, or pool stats — use
mask_proxy_url() / redact_proxy_secrets() before any proxy URL leaves
this module.
"""

from __future__ import annotations

import os
import socket
from urllib.parse import urlparse, urlunparse

# Standard names first: Magpie's spawn wrapper copies MAGPIE_*_PROXY back
# to the standard names for child processes, so when both spellings exist
# they carry the same value; the standard name is the one a user sets by
# hand, and the MAGPIE_* names are the ones the plugin host actually sets.
PROXY_ENV_KEYS = (
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "MAGPIE_HTTPS_PROXY",
    "MAGPIE_HTTP_PROXY",
    "MAGPIE_ALL_PROXY",
)

_LOCAL_PROXY_PORTS = (7890, 7897, 10809, 10808)

# Transport-level failure markers. Deliberately narrow: an upstream HTTP
# status (401/403/429/...) or TLS error is the upstream's answer, not a
# proxy-connection failure, and must keep its own message.
_PROXY_ERROR_MARKERS = (
    "failed to connect",
    "connection refused",
    "connection reset",
    "connection aborted",
    "connection error",
    "timed out",
    "timeout",
    "proxy",
    "connect",
    "econnrefused",
    "econnreset",
    "econnaborted",
    "network is unreachable",
    "name or service not known",
    "temporary failure in name resolution",
    "407",
    "proxy authentication",
    "proxy error",
    "tunnel connection failed",
)


class ProxyConnectionError(Exception):
    """A request failed while a proxy was configured.

    The message names the (masked) proxy that failed. The raw proxy URL,
    including any credentials, is never stored on the exception.
    """

    def __init__(self, message: str, proxy_url: str = "") -> None:
        super().__init__(message)
        self.proxy_url = mask_proxy_url(proxy_url)


def resolve_proxy(custom_proxy: str = "") -> str:
    """Resolve proxy like the DSH worker: explicit value then environment/system."""
    if custom_proxy and str(custom_proxy).strip():
        return str(custom_proxy).strip()
    for env_key in PROXY_ENV_KEYS:
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    # Check if common local proxy ports are listening
    for port in _LOCAL_PROXY_PORTS:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return f"http://127.0.0.1:{port}"
        except OSError:
            continue
    return ""


def mask_proxy_url(raw: str) -> str:
    """Render a proxy URL safe for logs and error messages.

    The password is always masked; a bare username alone is masked too.
    A URL without userinfo is returned unchanged; an unparsable value is
    replaced rather than echoed back.
    """
    value = str(raw or "").strip()
    if not value:
        return ""
    try:
        parsed = urlparse(value)
    except ValueError:
        return "[invalid-proxy-url]"
    if not parsed.hostname:
        return "[invalid-proxy-url]"
    if not parsed.username and not parsed.password:
        return value
    host = parsed.hostname
    if parsed.port:
        host = f"{host}:{parsed.port}"
    if parsed.password:
        netloc = f"{parsed.username}:***@{host}"
    else:
        netloc = f"***@{host}"
    return urlunparse((parsed.scheme, netloc, parsed.path or "", "", "", ""))


def redact_proxy_secrets(text: str, proxy_url: str = "") -> str:
    """Remove proxy credentials from free-form text.

    Replaces the full raw proxy URL with its masked form, and any bare
    ``user:pass@`` pair the underlying HTTP stack may have echoed back.
    """
    out = str(text or "")
    raw = str(proxy_url or "").strip()
    if not raw:
        return out
    if raw in out:
        out = out.replace(raw, mask_proxy_url(raw))
    try:
        parsed = urlparse(raw)
    except ValueError:
        return out
    if parsed.username or parsed.password:
        from urllib.parse import unquote

        pairs = set()
        try:
            pairs.add(f"{unquote(parsed.username)}:{unquote(parsed.password)}@")
        except Exception:
            pass
        pairs.add(f"{parsed.username}:{parsed.password}@")
        for pair in pairs:
            if len(pair) > 1 and pair in out:
                out = out.replace(pair, f"{parsed.username or '***'}:***@")
    return out


def is_proxy_connection_error(exc: BaseException) -> bool:
    """True when the exception looks like a transport-level proxy failure."""
    msg = str(exc or "").lower()
    return any(marker in msg for marker in _PROXY_ERROR_MARKERS)


def format_proxy_aware_error(exc: BaseException, proxy_url: str = ""):
    """Return ``(message, error_code)`` for an exception raised with a proxy.

    When a proxy was configured and the failure is a transport-level
    proxy/connection error, the message explicitly names the (masked)
    proxy and the code is ``"proxy_failure"`` so callers can tell it apart
    from an upstream rejection. Otherwise the message is returned with any
    proxy credentials redacted and an empty code.
    """
    proxy = str(proxy_url or "").strip()
    if proxy and is_proxy_connection_error(exc):
        detail = redact_proxy_secrets(str(exc), proxy)
        return (f"代理 {mask_proxy_url(proxy)} 连接失败：{detail}", "proxy_failure")
    return (redact_proxy_secrets(str(exc), proxy), "")
