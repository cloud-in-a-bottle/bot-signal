import enum

import attr

from bot_signal.automation import AutomationAssessment
from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.geoip import GeoIpDatabase
from bot_signal.server.tls import TlsFingerprintEntry, TlsFingerprintType

# Ported from src/server/types.ts.


class CrawlerVerificationStatus(enum.Enum):
    """Result of crawler identity verification performed by trusted edge infrastructure."""

    VERIFIED = "VERIFIED"
    SPOOFED = "SPOOFED"
    UNVERIFIED = "UNVERIFIED"


@attr.s(auto_attribs=True, frozen=True)
class ServerSignal:
    # Upstream's signal id, eg `scripting-user-agent`.
    id: str
    description: str
    triggered: bool
    weight: float
    confidence: ConfidenceLevel
    score: float


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class ServerClientContext:
    # Client IP address: enables GeoIP lookup and blocklist checks when set.
    client_ip: str | None = None
    # IANA timezone from GeoIP lookup of the client IP (eg `America/New_York`).
    ip_timezone: str | None = None
    # Timezone reported by the client via header, cookie, or JS beacon.
    client_timezone: str | None = None
    # JA3/JA4 hash or raw JA3 string from the TLS terminator.
    tls_fingerprint: str | None = None
    # None means JA3.
    tls_fingerprint_type: TlsFingerprintType | None = None
    user_agent: str | None = None
    # User-Agent reported by browser JavaScript, for header/realm comparison.
    client_user_agent: str | None = None
    accept_language: str | None = None
    # navigator.language reported by a client beacon.
    client_language: str | None = None
    # navigator.languages reported by a client beacon.
    client_languages: tuple[str, ...] | None = None
    # navigator.platform reported by a client beacon.
    client_platform: str | None = None
    # Chromium User-Agent Client Hints header (`sec-ch-ua`).
    sec_ch_ua: str | None = None
    sec_ch_ua_platform: str | None = None
    # `?0` or `?1`.
    sec_ch_ua_mobile: str | None = None
    sec_fetch_site: str | None = None
    sec_fetch_mode: str | None = None
    sec_fetch_dest: str | None = None
    # ISO 3166-1 alpha-2 country code from GeoIP.
    ip_country: str | None = None
    # Whether the IP is a known datacenter/hosting range (auto-detected or manual).
    is_datacenter_ip: bool | None = None
    # Whether the IP appears on the bundled AbuseIPDB 30-day blocklist.
    is_abuse_listed_ip: bool | None = None
    # Whether the IP is in Apple's iCloud Private Relay egress ranges.
    is_icloud_private_relay: bool | None = None
    # Trusted-edge verdict for Web Bot Auth, reverse/forward DNS, or published crawler IP-range verification. Use
    # SPOOFED only when infrastructure can conclusively reject a claimed identity. Only SPOOFED adds suspicion.
    crawler_verification_status: CrawlerVerificationStatus | None = None


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class EnrichedServerContext(ServerClientContext):
    # Upstream declares this in src/server/enrich.ts.
    datacenter_provider: str | None = None
    icloud_relay_country: str | None = None


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class ServerDetectorOptions:
    # Offset tolerance in minutes when comparing IP vs client timezone.
    timezone_tolerance_minutes: int = 60
    # Suspicion score threshold below which `is_legit_client` is true.
    score_threshold: float = 0.5
    # Additional JA3/JA4 hashes or raw fingerprint prefixes to treat as suspicious.
    suspicious_tls_fingerprints: tuple[str, ...] = ()
    # Family-labelled JA3/JA4 entries used for TLS/UA consistency checks.
    suspicious_tls_fingerprint_entries: tuple[TlsFingerprintEntry, ...] = ()
    # When true, flags browser-like user agents that omit a TLS fingerprint. Leave off when the TLS terminator in
    # front of the app doesn't forward one (eg Fly.io's proxy): there, every request lacks it.
    require_tls_fingerprint: bool = False
    # When true, flags browser UAs missing the standard Sec-Fetch metadata headers.
    require_browser_headers: bool = False
    # Directory containing the `*.csv` blocklists. None means the bundled data (see `get_default_ip_data_dir`).
    data_dir: str | None = None
    # GeoIP database for country/timezone lookups of `client_ip`. None skips the lookup (upstream's
    # `lookupGeo: false`); upstream bundles a database instead, see README.md.
    geoip_database: GeoIpDatabase | None = None
    # When false, skips the bundled abuse/datacenter/iCloud relay list checks.
    check_ip_lists: bool = True


@attr.s(auto_attribs=True, frozen=True)
class ServerClientResult:
    suspicion_score: float
    confidence: ConfidenceLevel
    signals: tuple[ServerSignal, ...]
    is_legit_client: bool
    # Best-effort request-client attribution with evidence and alternatives.
    automation: AutomationAssessment
    context: EnrichedServerContext
