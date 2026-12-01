# Python port of bot-signal's server-side detection (src/server.ts). Ported from upstream okasi/bot-signal at commit
# a20136484a7ab91e7b6f6f29386e7fc5fe594659 (2026-11-30, package version 2.0.18); see python/README.md for syncing.

from bot_signal.automation import AutomationAssessment, AutomationConfidence, AutomationKind
from bot_signal.server.analysis import (
    build_server_signals,
    is_client_hints_mismatch,
    is_client_hints_mobile_mismatch,
    is_client_language_mismatch,
    is_client_platform_mismatch,
    is_client_user_agent_mismatch,
    is_missing_browser_headers,
    is_scripting_user_agent,
)
from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.enrich import enrich_server_context
from bot_signal.server.geoip import GeoIpDatabase, IpGeoResult, lookup_client_ip_geo
from bot_signal.server.headers import server_client_context_from_headers
from bot_signal.server.ip_lists import (
    IpKind,
    IpListChecker,
    IpListMatchResult,
    IpListStats,
    ParsedIp,
    create_ip_list_checker,
    get_default_ip_data_dir,
    get_ip_list_checker,
    parse_ip,
    preload_ip_lists,
    reset_ip_list_checker_cache,
)
from bot_signal.server.scoring import (
    aggregate_server_suspicion_score,
    detect_server_client,
    detect_server_client_async,
    resolve_server_confidence,
)
from bot_signal.server.timezone import (
    get_timezone_offset_minutes,
    is_accept_language_geo_mismatch,
    is_datacenter_browser_mismatch,
    is_timezone_mismatch,
)
from bot_signal.server.tls import (
    KNOWN_SUSPICIOUS_TLS_FINGERPRINTS,
    TlsFingerprintEntry,
    TlsFingerprintType,
    UserAgentFamily,
    find_tls_fingerprint_entry,
    get_user_agent_family,
    is_browser_like_user_agent,
    is_known_suspicious_tls_fingerprint,
    is_missing_tls_fingerprint,
    is_tls_user_agent_mismatch,
    is_valid_ja3_hash,
    normalize_tls_fingerprint,
)
from bot_signal.server.types import (
    CrawlerVerificationStatus,
    EnrichedServerContext,
    ServerClientContext,
    ServerClientResult,
    ServerDetectorOptions,
    ServerSignal,
)
from bot_signal.user_agent import is_bot_user_agent

UPSTREAM_COMMIT = "a20136484a7ab91e7b6f6f29386e7fc5fe594659"

__all__ = [
    "KNOWN_SUSPICIOUS_TLS_FINGERPRINTS",
    "UPSTREAM_COMMIT",
    "AutomationAssessment",
    "AutomationConfidence",
    "AutomationKind",
    "ConfidenceLevel",
    "CrawlerVerificationStatus",
    "EnrichedServerContext",
    "GeoIpDatabase",
    "IpGeoResult",
    "IpKind",
    "IpListChecker",
    "IpListMatchResult",
    "IpListStats",
    "ParsedIp",
    "ServerClientContext",
    "ServerClientResult",
    "ServerDetectorOptions",
    "ServerSignal",
    "TlsFingerprintEntry",
    "TlsFingerprintType",
    "UserAgentFamily",
    "aggregate_server_suspicion_score",
    "build_server_signals",
    "create_ip_list_checker",
    "detect_server_client",
    "detect_server_client_async",
    "enrich_server_context",
    "find_tls_fingerprint_entry",
    "get_default_ip_data_dir",
    "get_ip_list_checker",
    "get_timezone_offset_minutes",
    "get_user_agent_family",
    "is_accept_language_geo_mismatch",
    "is_bot_user_agent",
    "is_browser_like_user_agent",
    "is_client_hints_mismatch",
    "is_client_hints_mobile_mismatch",
    "is_client_language_mismatch",
    "is_client_platform_mismatch",
    "is_client_user_agent_mismatch",
    "is_datacenter_browser_mismatch",
    "is_known_suspicious_tls_fingerprint",
    "is_missing_browser_headers",
    "is_missing_tls_fingerprint",
    "is_scripting_user_agent",
    "is_timezone_mismatch",
    "is_tls_user_agent_mismatch",
    "is_valid_ja3_hash",
    "lookup_client_ip_geo",
    "normalize_tls_fingerprint",
    "parse_ip",
    "preload_ip_lists",
    "reset_ip_list_checker_cache",
    "resolve_server_confidence",
    "server_client_context_from_headers",
]
