import pytest

from bot_signal.extended.headers import server_client_context_from_headers
from bot_signal.extended.request_signals import (
    HttpVersion,
    build_request_signals,
    http_version_from_via,
    is_automation_client_hints_brand,
    is_http1_browser,
    is_missing_accept_language,
    is_missing_client_hints,
)

# Header sets as Fly.io's proxy delivered them to an echo app (lowercased names, proxy headers last).

HEADLESS_CHROMIUM = {
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 "
    "Safari/537.36",
    "sec-ch-ua": '"Chromium";v="156", "Not-A.Brand";v="24", "HeadlessChrome";v="156"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Linux"',
    "upgrade-insecure-requests": "1",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "sec-fetch-site": "none",
    "sec-fetch-mode": "navigate",
    "sec-fetch-user": "?1",
    "sec-fetch-dest": "document",
    "accept-encoding": "gzip, deflate, br, zstd",
    "priority": "u=0, i",
    "host": "example.fly.dev",
    "fly-client-ip": "203.0.113.9",
    "x-forwarded-proto": "https",
    "via": "2 fly.io",
}
HEADED_CHROMIUM = {
    **{name: value for name, value in HEADLESS_CHROMIUM.items()},
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 "
    "Safari/537.36",
    "sec-ch-ua": '"Chromium";v="156", "Not-A.Brand";v="24", "Google Chrome";v="156"',
    "accept-language": "en-US,en;q=0.9",
}
FIREFOX = {
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "en-US,en;q=0.5",
    "accept-encoding": "gzip, deflate, br, zstd",
    "sec-fetch-dest": "document",
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
    "sec-fetch-user": "?1",
    "priority": "u=0, i",
    "fly-client-ip": "203.0.113.9",
    "x-forwarded-proto": "https",
    "via": "2 fly.io",
}
SAFARI_IOS = {
    "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.5 Mobile/15E148 Safari/604.1",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "en-GB,en;q=0.9",
    "sec-fetch-site": "none",
    "sec-fetch-mode": "navigate",
    "sec-fetch-dest": "document",
    "via": "2 fly.io",
}
ANDROID_WEBVIEW = {
    "user-agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A; wv) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Version/4.0 Chrome/156.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/450.0.0.0;]",
    "accept-language": "en-US,en;q=0.9",
    "via": "2 fly.io",
}
CURL = {"user-agent": "curl/8.10.0", "accept": "*/*", "via": "1.1 fly.io"}
SPOOFED_CHROME_SCRIPT = {
    "user-agent": HEADED_CHROMIUM["user-agent"],
    "accept-language": "en-US,en;q=0.9",
    "accept": "*/*",
    "via": "1.1 fly.io",
}


def triggered(headers: dict[str, str], is_secure: bool | None = True) -> set[str]:
    context = server_client_context_from_headers(headers, client_ip=headers.get("fly-client-ip"))
    http_version = http_version_from_via(headers.get("via"), "fly.io")
    return {signal.id for signal in build_request_signals(context, http_version, is_secure) if signal.triggered}


def test_flags_headless_chromium() -> None:
    assert triggered(HEADLESS_CHROMIUM) == {"automation-client-hints-brand", "missing-accept-language"}


@pytest.mark.parametrize("headers", [HEADED_CHROMIUM, FIREFOX, SAFARI_IOS, ANDROID_WEBVIEW])
def test_leaves_real_browsers_alone(headers: dict[str, str]) -> None:
    assert triggered(headers) == set()


def test_leaves_non_browser_clients_to_upstreams_signals() -> None:
    assert triggered(CURL) == set()


def test_flags_a_script_spoofing_chrome() -> None:
    assert triggered(SPOOFED_CHROME_SCRIPT) == {"missing-client-hints", "http1-browser"}
    # Without knowing the connection was HTTPS, a missing sec-ch-ua proves nothing.
    assert triggered(SPOOFED_CHROME_SCRIPT, is_secure=None) == {"http1-browser"}
    assert triggered(SPOOFED_CHROME_SCRIPT, is_secure=False) == {"http1-browser"}


def test_parses_the_http_version_from_flys_via_entry() -> None:
    assert http_version_from_via("2 fly.io", "fly.io") == HttpVersion.HTTP_2
    assert http_version_from_via("1.1 fly.io", "fly.io") == HttpVersion.HTTP_1_1
    assert http_version_from_via("HTTP/1.0 corp-proxy, 1.1 fly.io", "fly.io") == HttpVersion.HTTP_1_1
    assert http_version_from_via("1.1 fly.io, 1.1 other-proxy", "fly.io") is None
    assert http_version_from_via(None, "fly.io") is None
    assert http_version_from_via("", "fly.io") is None
    with pytest.raises(ValueError):
        http_version_from_via("9 fly.io", "fly.io")


def test_signal_predicates() -> None:
    assert is_automation_client_hints_brand('"HeadlessChrome";v="156"') is True
    assert is_automation_client_hints_brand('"Google Chrome";v="156", "Chromium";v="156"') is False
    assert is_automation_client_hints_brand(None) is False
    assert is_missing_accept_language(HEADED_CHROMIUM["user-agent"], "") is True
    assert is_missing_accept_language("curl/8.10.0", None) is False
    assert is_missing_client_hints(FIREFOX["user-agent"], None, True) is False
    assert is_missing_client_hints(HEADED_CHROMIUM["user-agent"], HEADED_CHROMIUM["sec-ch-ua"], True) is False
    assert is_http1_browser(FIREFOX["user-agent"], HttpVersion.HTTP_2) is False
    assert is_http1_browser(FIREFOX["user-agent"], None) is False
    assert is_http1_browser(FIREFOX["user-agent"], HttpVersion.HTTP_1_0) is True
