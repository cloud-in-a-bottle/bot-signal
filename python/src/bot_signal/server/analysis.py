import re

from bot_signal.js_compat import js_trim
from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.timezone import (
    is_accept_language_geo_mismatch,
    is_datacenter_browser_mismatch,
    is_timezone_mismatch,
)
from bot_signal.server.tls import (
    UserAgentFamily,
    find_tls_fingerprint_entry,
    get_user_agent_family,
    is_browser_like_user_agent,
    is_known_suspicious_tls_fingerprint,
    is_missing_tls_fingerprint,
    is_tls_user_agent_mismatch,
)
from bot_signal.server.types import CrawlerVerificationStatus, ServerClientContext, ServerDetectorOptions, ServerSignal
from bot_signal.user_agent import is_bot_user_agent

# Ported from src/server/analysis.ts.

SCRIPTING_FAMILIES = (UserAgentFamily.CURL, UserAgentFamily.PYTHON, UserAgentFamily.GO, UserAgentFamily.JAVA)

_FLAGS = re.IGNORECASE | re.ASCII


def _create_signal(
    id: str, description: str, triggered: bool, weight: float, confidence: ConfidenceLevel
) -> ServerSignal:
    return ServerSignal(
        id=id,
        description=description,
        triggered=triggered,
        weight=weight,
        confidence=confidence,
        score=weight if triggered else 0.0,
    )


def is_scripting_user_agent(user_agent: str | None) -> bool:
    """Explicit scripting-library User-Agent (curl, Python, Go, or Java)."""
    return get_user_agent_family(user_agent) in SCRIPTING_FAMILIES


_UA_CHROME_MAJOR = re.compile(r"(?:Chrome|Chromium)/(\d+)", re.ASCII)
_HINT_MAJOR = re.compile(r'"(?:Chromium|Google Chrome|Microsoft Edge)";v="(\d+)', _FLAGS)


def is_client_hints_mismatch(user_agent: str | None, sec_ch_ua: str | None) -> bool:
    """Chromium UA version disagrees with the `sec-ch-ua` brand/version header."""
    if not user_agent or not sec_ch_ua:
        return False

    family = get_user_agent_family(user_agent)
    if family not in (UserAgentFamily.CHROME, UserAgentFamily.CHROME_HEADLESS, UserAgentFamily.EDGE):
        return False

    ua_match = _UA_CHROME_MAJOR.search(user_agent)
    ua_major = ua_match.group(1) if ua_match else None
    hint_majors = [match.group(1) for match in _HINT_MAJOR.finditer(sec_ch_ua)]
    return bool(ua_major and len(hint_majors) > 0 and any(hint_major != ua_major for hint_major in hint_majors))


def is_client_user_agent_mismatch(user_agent: str | None, client_user_agent: str | None) -> bool:
    """HTTP User-Agent disagrees with the value observed by browser JavaScript."""
    normalized_user_agent = js_trim(user_agent) if user_agent is not None else None
    normalized_client_user_agent = js_trim(client_user_agent) if client_user_agent is not None else None
    return bool(
        normalized_user_agent
        and normalized_client_user_agent
        and normalized_user_agent != normalized_client_user_agent
    )


_Q_PARAMETER = re.compile(r"^q=", _FLAGS)
_Q_VALUE = re.compile(r"^q=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)\Z", _FLAGS)


def _first_accepted_language(accept_language: str) -> str | None:
    preferred: str | None = None
    preferred_quality = -1.0
    wildcard_quality = -1.0

    for part in accept_language.split(","):
        language, *parameters = js_trim(part).split(";")
        normalized_language = js_trim(language).lower()
        if not normalized_language:
            continue

        quality_parameter = next((p for p in parameters if _Q_PARAMETER.search(js_trim(p))), None)
        quality_match = _Q_VALUE.search(js_trim(quality_parameter)) if quality_parameter is not None else None
        if quality_parameter is not None and quality_match is None:
            continue

        quality = float(quality_match.group(1)) if quality_match else 1.0
        if normalized_language == "*":
            wildcard_quality = max(wildcard_quality, quality)
            continue
        if quality > 0 and quality > preferred_quality:
            preferred = normalized_language
            preferred_quality = quality

    return None if wildcard_quality >= preferred_quality else preferred


def is_client_language_mismatch(
    accept_language: str | None, client_language: str | None, client_languages: tuple[str, ...] | None
) -> bool:
    """Accept-Language's preferred value disagrees with Navigator language data."""
    if not accept_language or (not client_language and not client_languages):
        return False

    preferred = _first_accepted_language(accept_language)
    if not preferred:
        return False

    return bool(
        (client_language and client_language.lower() != preferred)
        or (client_languages and client_languages[0] and client_languages[0].lower() != preferred)
    )


_CLAIMED_PLATFORMS = (
    (re.compile(r"Android", _FLAGS), "android"),
    (re.compile(r"CrOS", _FLAGS), "chrome os"),
    (re.compile(r"Windows", _FLAGS), "windows"),
    (re.compile(r"(?:iPhone|iPad|iPod)", _FLAGS), "ios"),
    (re.compile(r"(?:Macintosh|Mac OS X)", _FLAGS), "macos"),
    (re.compile(r"Linux", _FLAGS), "linux"),
)

# Upstream's `(?:\b|$)`, with `$` as Python's `\Z`.
_NORMALIZED_PLATFORMS = (
    (re.compile(r"^android(?:\b|\Z)", re.ASCII), "android"),
    (re.compile(r"^(?:cros|chrome os)(?:\b|\Z)", re.ASCII), "chrome os"),
    (re.compile(r"^(?:windows|win(?:16|32|64|ce)?)(?:\b|\Z)", re.ASCII), "windows"),
    (re.compile(r"^(?:iphone|ipad|ipod|ios)(?:\b|\Z)", re.ASCII), "ios"),
    (re.compile(r"^(?:mac(?:intel|ppc)?|macos|mac os)(?:\b|\Z)", re.ASCII), "macos"),
    (re.compile(r"^linux(?:\b|\Z)", re.ASCII), "linux"),
)
_SURROUNDING_QUOTES = re.compile(r'^"|"\Z')


def _claimed_platform(user_agent: str) -> str | None:
    for pattern, platform in _CLAIMED_PLATFORMS:
        if pattern.search(user_agent):
            return platform
    return None


def _normalize_platform(platform: str) -> str | None:
    value = _SURROUNDING_QUOTES.sub("", js_trim(platform)).lower()
    for pattern, normalized in _NORMALIZED_PLATFORMS:
        if pattern.search(value):
            return normalized
    return None


def _platform_matches(actual: str | None, expected: str, allow_legacy_aliases: bool) -> bool:
    return (
        actual is None
        or actual == expected
        or (allow_legacy_aliases and expected == "android" and actual == "linux")
        or (allow_legacy_aliases and expected == "chrome os" and actual == "linux")
        or (allow_legacy_aliases and expected == "ios" and actual == "macos")
    )


def is_client_platform_mismatch(
    user_agent: str | None, client_platform: str | None, sec_ch_ua_platform: str | None
) -> bool:
    """UA operating-system claim conflicts with JS platform or Client Hints."""
    if not user_agent:
        return False

    expected = _claimed_platform(user_agent)
    if expected is None:
        return False

    client = _normalize_platform(client_platform) if client_platform else None
    hint = _normalize_platform(sec_ch_ua_platform) if sec_ch_ua_platform else None
    return not _platform_matches(client, expected, True) or not _platform_matches(hint, expected, False)


_MOBILE_HINT = re.compile(r"^\?[01]\Z")
_MOBILE_USER_AGENT = re.compile(r"(?:Mobi|iPhone|iPod)", _FLAGS)


def is_client_hints_mobile_mismatch(user_agent: str | None, sec_ch_ua_mobile: str | None) -> bool:
    """sec-ch-ua-mobile conflicts with the User-Agent's mobile claim."""
    if not user_agent or not sec_ch_ua_mobile or not _MOBILE_HINT.search(js_trim(sec_ch_ua_mobile)):
        return False
    return (js_trim(sec_ch_ua_mobile) == "?1") != (_MOBILE_USER_AGENT.search(user_agent) is not None)


def is_missing_browser_headers(context: ServerClientContext, require_browser_headers: bool) -> bool:
    """Browser UA missing one or more Fetch Metadata headers, when explicitly required."""
    return (
        require_browser_headers
        and is_browser_like_user_agent(context.user_agent)
        and (not context.sec_fetch_site or not context.sec_fetch_mode or not context.sec_fetch_dest)
    )


def build_server_signals(
    context: ServerClientContext, options: ServerDetectorOptions = ServerDetectorOptions()
) -> tuple[ServerSignal, ...]:
    """Evaluates every server-side heuristic and returns the weighted signal list."""
    suspicious_tls_fingerprints = options.suspicious_tls_fingerprints
    suspicious_tls_fingerprint_entries = options.suspicious_tls_fingerprint_entries
    suspicious_tls_entry = (
        find_tls_fingerprint_entry(
            context.tls_fingerprint,
            suspicious_tls_fingerprints,
            context.tls_fingerprint_type,
            suspicious_tls_fingerprint_entries,
        )
        if context.tls_fingerprint
        else None
    )
    tls_confidence = suspicious_tls_entry.confidence if suspicious_tls_entry is not None else ConfidenceLevel.HIGH

    return (
        _create_signal(
            "scripting-user-agent",
            "User-Agent claims a scripting HTTP client",
            is_scripting_user_agent(context.user_agent),
            0.75,
            ConfidenceLevel.MEDIUM,
        ),
        _create_signal(
            "bot-user-agent",
            "User-Agent claims a known bot, HTTP, or automation client",
            is_bot_user_agent(context.user_agent),
            0.9,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "crawler-identity-spoofed",
            "Trusted edge conclusively rejected the claimed crawler identity",
            context.crawler_verification_status == CrawlerVerificationStatus.SPOOFED,
            0.95,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "client-hints-mismatch",
            "User-Agent version conflicts with sec-ch-ua",
            is_client_hints_mismatch(context.user_agent, context.sec_ch_ua),
            0.65,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "client-user-agent-mismatch",
            "HTTP User-Agent conflicts with the browser-reported User-Agent",
            is_client_user_agent_mismatch(context.user_agent, context.client_user_agent),
            0.8,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "client-language-mismatch",
            "Accept-Language conflicts with browser-reported languages",
            is_client_language_mismatch(context.accept_language, context.client_language, context.client_languages),
            0.45,
            ConfidenceLevel.MEDIUM,
        ),
        _create_signal(
            "client-platform-mismatch",
            "User-Agent OS conflicts with browser or Client Hints platform",
            is_client_platform_mismatch(context.user_agent, context.client_platform, context.sec_ch_ua_platform),
            0.55,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "client-hints-mobile-mismatch",
            "sec-ch-ua-mobile conflicts with the User-Agent",
            is_client_hints_mobile_mismatch(context.user_agent, context.sec_ch_ua_mobile),
            0.55,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "missing-browser-headers",
            "Browser-like User-Agent is missing Fetch Metadata headers",
            is_missing_browser_headers(context, options.require_browser_headers),
            0.35,
            ConfidenceLevel.MEDIUM,
        ),
        _create_signal(
            "timezone-mismatch",
            "Client-reported timezone does not match GeoIP timezone",
            is_timezone_mismatch(context.ip_timezone, context.client_timezone, options.timezone_tolerance_minutes),
            # Below the default 0.5 threshold on purpose: a lone timezone mismatch is routine for VPN users and
            # travelers, so it corroborates rather than blocks on its own.
            0.45,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "known-suspicious-tls",
            f"TLS fingerprint matches {suspicious_tls_entry.label}"
            if suspicious_tls_entry is not None
            else "TLS fingerprint matches a known automation/scripting client",
            is_known_suspicious_tls_fingerprint(
                context.tls_fingerprint,
                suspicious_tls_fingerprints,
                context.tls_fingerprint_type,
                suspicious_tls_fingerprint_entries,
            ),
            0.55,
            tls_confidence,
        ),
        _create_signal(
            "tls-user-agent-mismatch",
            "TLS fingerprint is inconsistent with the declared user agent",
            is_tls_user_agent_mismatch(
                context.tls_fingerprint,
                context.user_agent,
                suspicious_tls_fingerprints,
                context.tls_fingerprint_type,
                suspicious_tls_fingerprint_entries,
            ),
            0.5,
            tls_confidence,
        ),
        _create_signal(
            "missing-tls-fingerprint",
            "Browser-like user agent without a TLS fingerprint",
            is_missing_tls_fingerprint(context.tls_fingerprint, context.user_agent, options.require_tls_fingerprint),
            0.25,
            ConfidenceLevel.MEDIUM,
        ),
        _create_signal(
            "accept-language-geo-mismatch",
            "Accept-Language does not include the GeoIP country",
            is_accept_language_geo_mismatch(context.accept_language, context.ip_country),
            0.2,
            ConfidenceLevel.LOW,
        ),
        _create_signal(
            "datacenter-browser-mismatch",
            "Datacenter/hosting IP with a residential browser user agent",
            is_datacenter_browser_mismatch(context.is_datacenter_ip, context.user_agent),
            0.35,
            ConfidenceLevel.MEDIUM,
        ),
        _create_signal(
            "abuse-listed-ip",
            "IP appears on the AbuseIPDB 30-day blocklist",
            bool(context.is_abuse_listed_ip),
            0.6,
            ConfidenceLevel.HIGH,
        ),
        _create_signal(
            "icloud-private-relay",
            "IP is an iCloud Private Relay egress address",
            bool(context.is_icloud_private_relay),
            0.15,
            ConfidenceLevel.LOW,
        ),
    )
