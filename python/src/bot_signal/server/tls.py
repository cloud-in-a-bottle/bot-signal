import enum
import re

import attr

from bot_signal.js_compat import js_trim
from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.user_agent import get_scripting_user_agent_kind

# Ported from src/server/tls.ts.


class TlsFingerprintType(enum.Enum):
    JA3 = "JA3"
    JA4 = "JA4"


class UserAgentFamily(enum.Enum):
    CHROME = "CHROME"
    CHROME_HEADLESS = "CHROME_HEADLESS"
    EDGE = "EDGE"
    FIREFOX = "FIREFOX"
    SAFARI = "SAFARI"
    CURL = "CURL"
    PYTHON = "PYTHON"
    GO = "GO"
    JAVA = "JAVA"
    SCRIPTING = "SCRIPTING"
    UNKNOWN = "UNKNOWN"


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class TlsFingerprintEntry:
    id: str
    label: str
    # None means JA3.
    fingerprint_type: TlsFingerprintType | None = None
    hash: str | None = None
    prefix: str | None = None
    families: tuple[UserAgentFamily, ...]
    confidence: ConfidenceLevel


# Curated automation and scripting TLS fingerprints (JA3 hash or prefix). Upstream ships none.
KNOWN_SUSPICIOUS_TLS_FINGERPRINTS: tuple[TlsFingerprintEntry, ...] = ()

_JA3_HASH_PATTERN = re.compile(r"^[0-9a-f]{32}\Z")


def is_valid_ja3_hash(value: str) -> bool:
    """Whether a string is a well-formed JA3 hash (32-character lowercase MD5)."""
    return _JA3_HASH_PATTERN.search(js_trim(value).lower()) is not None


_BROWSER_UA_FAMILIES = (
    UserAgentFamily.CHROME,
    UserAgentFamily.CHROME_HEADLESS,
    UserAgentFamily.EDGE,
    UserAgentFamily.FIREFOX,
    UserAgentFamily.SAFARI,
)

_F = UserAgentFamily
_UA_FAMILY_COMPATIBILITY: dict[UserAgentFamily, tuple[UserAgentFamily, ...]] = {
    _F.CHROME: (_F.CHROME, _F.CHROME_HEADLESS, _F.EDGE),
    _F.CHROME_HEADLESS: (_F.CHROME, _F.CHROME_HEADLESS, _F.EDGE),
    _F.EDGE: (_F.CHROME, _F.EDGE, _F.CHROME_HEADLESS),
    _F.FIREFOX: (_F.FIREFOX,),
    _F.SAFARI: (_F.SAFARI,),
    _F.CURL: (_F.CURL, _F.SCRIPTING),
    _F.PYTHON: (_F.PYTHON, _F.SCRIPTING),
    _F.GO: (_F.GO, _F.SCRIPTING),
    _F.JAVA: (_F.JAVA, _F.SCRIPTING),
    _F.SCRIPTING: (_F.SCRIPTING, _F.PYTHON, _F.CURL, _F.GO, _F.JAVA),
    _F.UNKNOWN: (),
}

_FLAGS = re.IGNORECASE | re.ASCII
_HEADLESS_CHROME = re.compile(r"HeadlessChrome", _FLAGS)
_EDGE = re.compile(r"Edg/", _FLAGS)
_CHROME_SLASH = re.compile(r"Chrome/", _FLAGS)
_FIREFOX = re.compile(r"Firefox/", _FLAGS)
_SAFARI = re.compile(r"Safari/", _FLAGS)
_CHROME = re.compile(r"Chrome", _FLAGS)


def normalize_tls_fingerprint(fingerprint: str) -> str:
    """Lowercases and trims a JA3/JA4 fingerprint for comparison."""
    return js_trim(fingerprint).lower()


def get_user_agent_family(user_agent: str | None) -> UserAgentFamily:
    """Coarse client family from a User-Agent string (CHROME, CURL, PYTHON, ...)."""
    if not user_agent:
        return UserAgentFamily.UNKNOWN

    scripting_family = get_scripting_user_agent_kind(user_agent)
    if scripting_family is not None:
        return UserAgentFamily[scripting_family.name]

    if _HEADLESS_CHROME.search(user_agent):
        return UserAgentFamily.CHROME_HEADLESS
    if _EDGE.search(user_agent):
        return UserAgentFamily.EDGE
    if _CHROME_SLASH.search(user_agent):
        return UserAgentFamily.CHROME
    if _FIREFOX.search(user_agent):
        return UserAgentFamily.FIREFOX
    if _SAFARI.search(user_agent) and not _CHROME.search(user_agent):
        return UserAgentFamily.SAFARI
    return UserAgentFamily.UNKNOWN


def is_browser_like_user_agent(user_agent: str | None) -> bool:
    """Whether the User-Agent claims to be a real browser (Chrome/Edge/Firefox/Safari)."""
    return get_user_agent_family(user_agent) in _BROWSER_UA_FAMILIES


def find_tls_fingerprint_entry(
    fingerprint: str,
    extra_fingerprints: tuple[str, ...] = (),
    fingerprint_type: TlsFingerprintType | None = None,
    extra_entries: tuple[TlsFingerprintEntry, ...] = (),
) -> TlsFingerprintEntry | None:
    """Finds the curated (or caller-supplied) entry matching a TLS fingerprint."""
    fingerprint_type = fingerprint_type or TlsFingerprintType.JA3
    normalized = normalize_tls_fingerprint(fingerprint)

    for entry in (*KNOWN_SUSPICIOUS_TLS_FINGERPRINTS, *extra_entries):
        if (entry.fingerprint_type or TlsFingerprintType.JA3) != fingerprint_type:
            continue
        normalized_hash = normalize_tls_fingerprint(entry.hash) if entry.hash else None
        if normalized_hash and normalized == normalized_hash:
            return entry

        normalized_prefix = normalize_tls_fingerprint(entry.prefix) if entry.prefix else None
        if normalized_prefix and normalized.startswith(normalized_prefix):
            return entry

    for extra in extra_fingerprints:
        normalized_extra = normalize_tls_fingerprint(extra)
        if not normalized_extra:
            continue
        if normalized == normalized_extra or normalized.startswith(normalized_extra):
            return TlsFingerprintEntry(
                id="custom",
                label="Custom suspicious TLS fingerprint",
                families=(UserAgentFamily.SCRIPTING,),
                confidence=ConfidenceLevel.HIGH,
            )

    return None


def is_known_suspicious_tls_fingerprint(
    fingerprint: str | None,
    extra_fingerprints: tuple[str, ...] = (),
    fingerprint_type: TlsFingerprintType | None = None,
    extra_entries: tuple[TlsFingerprintEntry, ...] = (),
) -> bool:
    """Whether the fingerprint matches a known automation/scripting TLS client."""
    if not fingerprint:
        return False
    return find_tls_fingerprint_entry(fingerprint, extra_fingerprints, fingerprint_type, extra_entries) is not None


def is_curated_or_caller_entry(entry: TlsFingerprintEntry, extra_entries: tuple[TlsFingerprintEntry, ...]) -> bool:
    """Upstream's `[...KNOWN_SUSPICIOUS_TLS_FINGERPRINTS, ...extraEntries].includes(entry)`, which is by identity."""
    return any(candidate is entry for candidate in (*KNOWN_SUSPICIOUS_TLS_FINGERPRINTS, *extra_entries))


def is_tls_user_agent_mismatch(
    fingerprint: str | None,
    user_agent: str | None,
    extra_fingerprints: tuple[str, ...] = (),
    fingerprint_type: TlsFingerprintType | None = None,
    extra_entries: tuple[TlsFingerprintEntry, ...] = (),
) -> bool:
    """Whether a recognized TLS fingerprint contradicts the declared User-Agent, eg a curl JA3 with a Chrome UA."""
    if not fingerprint or not user_agent:
        return False

    entry = find_tls_fingerprint_entry(fingerprint, extra_fingerprints, fingerprint_type, extra_entries)
    if entry is None:
        return False
    if entry.id == "custom" and not is_curated_or_caller_entry(entry, extra_entries):
        return False

    ua_family = get_user_agent_family(user_agent)
    if ua_family == UserAgentFamily.UNKNOWN:
        return False

    compatible_families = _UA_FAMILY_COMPATIBILITY[ua_family]
    return not any(family in compatible_families for family in entry.families)


def is_missing_tls_fingerprint(fingerprint: str | None, user_agent: str | None, require_tls_fingerprint: bool) -> bool:
    """Browser-like UA arriving without a TLS fingerprint (only when `require_tls_fingerprint`)."""
    if not require_tls_fingerprint:
        return False
    return is_browser_like_user_agent(user_agent) and not fingerprint
