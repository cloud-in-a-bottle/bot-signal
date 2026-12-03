import enum
import re

from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.tls import UserAgentFamily, get_user_agent_family, is_browser_like_user_agent
from bot_signal.server.types import ServerClientContext, ServerSignal

# Our signals, measured against headless and headed Chromium behind Fly.io's proxy. Not in upstream.


class HttpVersion(enum.Enum):
    HTTP_1_0 = "HTTP_1_0"
    HTTP_1_1 = "HTTP_1_1"
    HTTP_2 = "HTTP_2"
    HTTP_3 = "HTTP_3"


_VIA_PROTOCOLS = {
    "1.0": HttpVersion.HTTP_1_0,
    "1.1": HttpVersion.HTTP_1_1,
    "2": HttpVersion.HTTP_2,
    "2.0": HttpVersion.HTTP_2,
    "3": HttpVersion.HTTP_3,
}


def http_version_from_via(via: str | None, proxy_name: str) -> HttpVersion | None:
    """The client's HTTP version as recorded by the proxy `proxy_name` in the last `Via` entry (eg `2 fly.io`).

    None when the last entry isn't that proxy's, since then it doesn't describe the client's connection.
    """
    if not via:
        return None
    parts = via.split(",")[-1].split()
    if len(parts) < 2 or parts[1].lower() != proxy_name.lower():
        return None
    protocol = parts[0].upper().removeprefix("HTTP/")
    if protocol not in _VIA_PROTOCOLS:
        raise ValueError(f"unrecognized protocol in Via entry from {proxy_name}: {via!r}")
    return _VIA_PROTOCOLS[protocol]


_AUTOMATION_BRAND = re.compile(r'"[^"]*Headless[^"]*"\s*;\s*v=', re.IGNORECASE | re.ASCII)
_CHROMIUM_FAMILIES = (UserAgentFamily.CHROME, UserAgentFamily.CHROME_HEADLESS, UserAgentFamily.EDGE)
# Android WebView (`; wv)`) can omit Client Hints, depending on the app and version.
_ANDROID_WEBVIEW = re.compile(r";\s*wv\)", re.ASCII)


def is_automation_client_hints_brand(sec_ch_ua: str | None) -> bool:
    """`sec-ch-ua` names an automation brand, eg `"HeadlessChrome";v="156"` (new headless Chromium)."""
    return bool(sec_ch_ua) and _AUTOMATION_BRAND.search(sec_ch_ua or "") is not None


def is_missing_accept_language(user_agent: str | None, accept_language: str | None) -> bool:
    """A browser User-Agent without Accept-Language, which browsers always send (headless Chromium doesn't)."""
    return is_browser_like_user_agent(user_agent) and not accept_language


def is_missing_client_hints(user_agent: str | None, sec_ch_ua: str | None, is_secure: bool | None) -> bool:
    """A Chromium User-Agent without `sec-ch-ua` over HTTPS, where Chromium (89+) always sends it."""
    if is_secure is not True or not user_agent or sec_ch_ua:
        return False
    return get_user_agent_family(user_agent) in _CHROMIUM_FAMILIES and _ANDROID_WEBVIEW.search(user_agent) is None


def is_http1_browser(user_agent: str | None, http_version: HttpVersion | None) -> bool:
    """A browser User-Agent on HTTP/1.x, where browsers use HTTP/2 or 3 if the server offers it."""
    return http_version in (HttpVersion.HTTP_1_0, HttpVersion.HTTP_1_1) and is_browser_like_user_agent(user_agent)


def signal(
    signal_id: str, description: str, triggered: bool, weight: float, confidence: ConfidenceLevel
) -> ServerSignal:
    return ServerSignal(signal_id, description, triggered, weight, confidence, weight if triggered else 0.0)


def build_request_signals(
    context: ServerClientContext, http_version: HttpVersion | None, is_secure: bool | None
) -> tuple[ServerSignal, ...]:
    return (
        signal(
            "automation-client-hints-brand",
            "sec-ch-ua names an automation brand (eg HeadlessChrome)",
            is_automation_client_hints_brand(context.sec_ch_ua),
            0.9,
            ConfidenceLevel.HIGH,
        ),
        signal(
            "missing-client-hints",
            "Chromium User-Agent without sec-ch-ua over HTTPS",
            is_missing_client_hints(context.user_agent, context.sec_ch_ua, is_secure),
            0.55,
            ConfidenceLevel.MEDIUM,
        ),
        signal(
            "missing-accept-language",
            "Browser User-Agent without Accept-Language",
            is_missing_accept_language(context.user_agent, context.accept_language),
            0.45,
            ConfidenceLevel.MEDIUM,
        ),
        signal(
            "http1-browser",
            "Browser User-Agent over HTTP/1.x",
            is_http1_browser(context.user_agent, http_version),
            0.2,
            ConfidenceLevel.LOW,
        ),
    )
