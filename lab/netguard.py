"""SSRF guard for outbound probes, plus sanitising of external strings before storage."""

import ipaddress
import re
import socket
import urllib.parse
import urllib.request

MAX_REDIRECTS = 5
MAX_TEXT_LEN = 300
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
MARKDOWN_ACTIVE = re.compile(r"([`*_\[\]<>|\\])")


class UnsafeURL(ValueError):
    """URL rejected by the SSRF policy."""


def validate_public_https(url: str, resolver=socket.getaddrinfo) -> None:
    """Allow only https on port 443 to hosts whose every resolved address is globally routable."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise UnsafeURL(f"scheme '{parts.scheme}' not allowed")
    if not parts.hostname:
        raise UnsafeURL("no host")
    if parts.port not in (None, 443):
        raise UnsafeURL(f"port {parts.port} not allowed")
    if parts.username or parts.password:
        raise UnsafeURL("credentials in URL not allowed")
    try:
        infos = resolver(parts.hostname, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as err:
        raise UnsafeURL(f"cannot resolve {parts.hostname}: {err}") from err
    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise UnsafeURL(f"{parts.hostname} resolved to nothing")
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise UnsafeURL(f"{parts.hostname} resolves to non-public address {ip}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def __init__(self, resolver):
        super().__init__()
        self._resolver = resolver

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_public_https(newurl, self._resolver)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_opener(resolver=socket.getaddrinfo):
    """Opener callable compatible with lab.http.request(opener=...); validates every hop."""
    opener = urllib.request.build_opener(_SafeRedirectHandler(resolver))

    def open_(req, timeout):
        validate_public_https(req.full_url, resolver)
        return opener.open(req, timeout=timeout)
    return open_


def sanitize_text(value, limit: int = MAX_TEXT_LEN) -> str:
    """Make an external string safe to embed in Markdown/JSON consumed by humans and the dashboard."""
    text = CONTROL_CHARS.sub(" ", str(value))
    text = MARKDOWN_ACTIVE.sub(r"\\\1", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"
