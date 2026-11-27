import socket
import urllib.request

import pytest

from lab.netguard import UnsafeURL, _SafeRedirectHandler, safe_opener, sanitize_text, validate_public_https


def resolver_for(*addresses):
    def resolve(host, port, **kwargs):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, 1, 6, "", (a, port)) for a in addresses]
    return resolve


PUBLIC = resolver_for("93.184.215.14")


def test_should_allow_public_https_host():
    validate_public_https("https://agentdoor.shop/health", PUBLIC)
    validate_public_https("https://example.com:443/", PUBLIC)


@pytest.mark.parametrize("url, reason", [
    ("http://example.com", "scheme"),
    ("file:///etc/passwd", "scheme"),
    ("https://example.com:8443/", "port"),
    ("https://user:pw@example.com/", "credentials"),
    ("https:///nohost", "no host"),
])
def test_should_reject_disallowed_url_shapes(url, reason):
    with pytest.raises(UnsafeURL, match=reason):
        validate_public_https(url, PUBLIC)


@pytest.mark.parametrize("address", [
    "169.254.169.254",  # cloud metadata
    "127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "100.64.0.1", "0.0.0.0", "::1", "fd00::1",
    "fe80::1", "224.0.0.1",
])
def test_should_reject_hosts_resolving_to_non_public_addresses(address):
    with pytest.raises(UnsafeURL, match="non-public"):
        validate_public_https("https://evil.example/", resolver_for(address))


def test_should_reject_when_any_resolved_address_is_private():
    with pytest.raises(UnsafeURL):
        validate_public_https("https://mixed.example/", resolver_for("93.184.215.14", "10.1.1.1"))


def test_should_reject_unresolvable_host():
    def failing(host, port, **kwargs):
        raise socket.gaierror("nodename nor servname provided")
    with pytest.raises(UnsafeURL, match="cannot resolve"):
        validate_public_https("https://nowhere.invalid/", failing)


def test_redirect_to_private_address_is_blocked():
    handler = _SafeRedirectHandler(resolver_for("169.254.169.254"))
    req = urllib.request.Request("https://public.example/")
    with pytest.raises(UnsafeURL):
        handler.redirect_request(req, None, 302, "Found", {}, "https://metadata.internal/latest")


def test_redirect_downgrade_to_http_is_blocked():
    handler = _SafeRedirectHandler(PUBLIC)
    with pytest.raises(UnsafeURL, match="scheme"):
        handler.redirect_request(urllib.request.Request("https://a.example/"), None, 301, "Moved", {},
                                 "http://a.example/")


def test_safe_opener_validates_initial_url_before_connecting():
    open_ = safe_opener(resolver_for("127.0.0.1"))
    with pytest.raises(UnsafeURL):
        open_(urllib.request.Request("https://localhost.example/"), timeout=1)


def test_sanitize_text_neutralises_markdown_and_control_chars_and_caps_length():
    assert sanitize_text("a\nb\x00c") == "a b c"
    assert sanitize_text("[click](http://x) <img> `code` *b* |t|") == \
        r"\[click\](http://x) \<img\> \`code\` \*b\* \|t\|"
    assert len(sanitize_text("x" * 1000)) == 300


def test_pinned_connection_connects_to_validated_ip_not_a_fresh_lookup(monkeypatch):
    from lab.netguard import _PinnedHTTPSConnection
    seen = {}

    def fake_create_connection(address, timeout):
        seen["address"] = address
        raise ConnectionRefusedError("stop here")
    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    conn = _PinnedHTTPSConnection("site.example", resolver=resolver_for("93.184.215.14"), timeout=1)
    with pytest.raises(ConnectionRefusedError):
        conn.connect()
    assert seen["address"] == ("93.184.215.14", 443)


def test_pinned_connection_refuses_rebound_private_address(monkeypatch):
    from lab.netguard import _PinnedHTTPSConnection
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("must not connect"))
    conn = _PinnedHTTPSConnection("site.example", resolver=resolver_for("10.0.0.7"), timeout=1)
    with pytest.raises(UnsafeURL):
        conn.connect()


def test_safe_opener_uses_pinned_handler():
    from lab.netguard import _PinnedHTTPSHandler
    open_ = safe_opener(PUBLIC)
    handlers = open_.__closure__[0].cell_contents.handlers
    assert any(isinstance(h, _PinnedHTTPSHandler) for h in handlers)
