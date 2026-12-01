from bot_signal.automation import (
    AutomationAssessment,
    AutomationConfidence,
    AutomationKind,
    create_automation_assessment,
)
from bot_signal.server.analysis import SCRIPTING_FAMILIES, build_server_signals
from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.enrich import enrich_server_context, to_enriched_context
from bot_signal.server.tls import (
    TlsFingerprintEntry,
    UserAgentFamily,
    find_tls_fingerprint_entry,
    get_user_agent_family,
    is_curated_or_caller_entry,
    is_tls_user_agent_mismatch,
)
from bot_signal.server.types import (
    CrawlerVerificationStatus,
    ServerClientContext,
    ServerClientResult,
    ServerDetectorOptions,
    ServerSignal,
)
from bot_signal.user_agent import BotUserAgentKind, get_bot_user_agent_kind

# Ported from src/server/scoring.ts.


def aggregate_server_suspicion_score(signals: tuple[ServerSignal, ...]) -> float:
    """Combines triggered signal weights into one score: `1 - prod(1 - weight)`.

    That's an independent-probability union, so extra signals always raise the score but never past 1.
    """
    triggered = [signal for signal in signals if signal.triggered]
    if len(triggered) == 0:
        return 0
    score = 1.0
    for signal in triggered:
        score *= 1 - signal.weight
    return 1 - score


def resolve_server_confidence(signals: tuple[ServerSignal, ...], suspicion_score: float) -> ConfidenceLevel:
    """Confidence in the verdict based on high-confidence signal hits and score."""
    triggered_high = sum(1 for signal in signals if signal.triggered and signal.confidence == ConfidenceLevel.HIGH)
    if triggered_high >= 1 or suspicion_score >= 0.7:
        return ConfidenceLevel.HIGH
    if suspicion_score >= 0.35:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def upstream_name(kind: UserAgentFamily | BotUserAgentKind) -> str:
    """Upstream's spelling of a family or kind (eg `chrome-headless`), for human-readable evidence."""
    return kind.name.lower().replace("_", "-")


def _classify_server_automation(
    context: ServerClientContext,
    suspicious_tls_fingerprints: tuple[str, ...],
    suspicious_tls_fingerprint_entries: tuple[TlsFingerprintEntry, ...],
) -> AutomationAssessment:
    if context.crawler_verification_status == CrawlerVerificationStatus.VERIFIED:
        crawler_verification_evidence: str | None = "Trusted edge verified an automated crawler identity"
    elif context.crawler_verification_status == CrawlerVerificationStatus.SPOOFED:
        crawler_verification_evidence = "Trusted edge conclusively rejected the claimed crawler identity"
    else:
        crawler_verification_evidence = None
    crawler_evidence = (crawler_verification_evidence,) if crawler_verification_evidence else ()

    ua_family = get_user_agent_family(context.user_agent)
    tls_entry = (
        find_tls_fingerprint_entry(
            context.tls_fingerprint,
            suspicious_tls_fingerprints,
            context.tls_fingerprint_type,
            suspicious_tls_fingerprint_entries,
        )
        if context.tls_fingerprint
        else None
    )
    has_family_label = tls_entry is not None and is_curated_or_caller_entry(
        tls_entry, suspicious_tls_fingerprint_entries
    )
    tls_supports_ua = bool(
        has_family_label
        and context.tls_fingerprint
        and context.user_agent
        and not is_tls_user_agent_mismatch(
            context.tls_fingerprint,
            context.user_agent,
            suspicious_tls_fingerprints,
            context.tls_fingerprint_type,
            suspicious_tls_fingerprint_entries,
        )
    )

    if ua_family in SCRIPTING_FAMILIES:
        return create_automation_assessment(
            True,
            AutomationKind[ua_family.name],
            AutomationConfidence.HIGH if crawler_verification_evidence else AutomationConfidence.MEDIUM,
            (
                f"User-Agent claims {upstream_name(ua_family)}",
                *crawler_evidence,
                *((f"TLS fingerprint is compatible with {upstream_name(ua_family)}",) if tls_supports_ua else ()),
            ),
        )

    bot_ua_kind = get_bot_user_agent_kind(context.user_agent)
    if bot_ua_kind is not None:
        alternatives = (
            (AutomationKind.PATCHRIGHT, AutomationKind.PLAYWRIGHT, AutomationKind.PUPPETEER, AutomationKind.SELENIUM)
            if bot_ua_kind == BotUserAgentKind.BROWSER_AUTOMATION
            else ()
        )
        return create_automation_assessment(
            True,
            AutomationKind.UNKNOWN
            if bot_ua_kind in (BotUserAgentKind.CRAWLER, BotUserAgentKind.HTTP_CLIENT)
            else AutomationKind[bot_ua_kind.name],
            AutomationConfidence.HIGH,
            (
                f"User-Agent claims {upstream_name(bot_ua_kind)}",
                *crawler_evidence,
                *(
                    (f"TLS fingerprint is compatible with {upstream_name(ua_family)}",)
                    if tls_supports_ua and ua_family != UserAgentFamily.UNKNOWN
                    else ()
                ),
            ),
            alternatives,
        )

    if crawler_verification_evidence:
        return create_automation_assessment(
            True, AutomationKind.UNKNOWN, AutomationConfidence.HIGH, (crawler_verification_evidence,)
        )

    return create_automation_assessment(False, AutomationKind.UNKNOWN, AutomationConfidence.LOW, ())


def detect_server_client(
    context: ServerClientContext, options: ServerDetectorOptions = ServerDetectorOptions()
) -> ServerClientResult:
    """Scores an already-enriched request context.

    Use this when you have your own GeoIP/blocklist pipeline; otherwise prefer `detect_server_client_async`, which
    fills the context from `client_ip`.
    """
    signals = build_server_signals(context, options)
    suspicion_score = aggregate_server_suspicion_score(signals)
    return ServerClientResult(
        suspicion_score=suspicion_score,
        confidence=resolve_server_confidence(signals, suspicion_score),
        signals=signals,
        is_legit_client=suspicion_score < options.score_threshold,
        automation=_classify_server_automation(
            context, options.suspicious_tls_fingerprints, options.suspicious_tls_fingerprint_entries
        ),
        context=to_enriched_context(context),
    )


async def detect_server_client_async(
    context: ServerClientContext, options: ServerDetectorOptions = ServerDetectorOptions()
) -> ServerClientResult:
    """Scores a request in one call: when `client_ip` is set, first fills the context with GeoIP country/timezone and
    bundled blocklist matches (datacenter ranges, AbuseIPDB, iCloud Private Relay).

    Async only to mirror upstream's API: it does no I/O once the IP lists are loaded (call `preload_ip_lists` at
    startup, or the first call parses them on the event loop), and lookups take microseconds.
    """
    return detect_server_client(enrich_server_context(context, options), options)
