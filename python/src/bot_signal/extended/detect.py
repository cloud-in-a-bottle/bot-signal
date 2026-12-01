import attr

from bot_signal.automation import AutomationKind
from bot_signal.extended.network_type import (
    NetworkMatch,
    NetworkType,
    NetworkTypeChecker,
    get_network_type_checker,
)
from bot_signal.extended.request_signals import HttpVersion, build_request_signals, is_automation_client_hints_brand
from bot_signal.server.enrich import enrich_server_context
from bot_signal.server.scoring import aggregate_server_suspicion_score, detect_server_client, resolve_server_confidence
from bot_signal.server.types import ServerClientContext, ServerClientResult, ServerDetectorOptions, ServerSignal

# Our detection pipeline: upstream's (`bot_signal.server`), unchanged, plus our options. Not in upstream.

UPSTREAM_ABUSE_LISTED_IP_WEIGHT = 0.6


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class RequestExtras:
    """Inputs upstream's context doesn't have, which come from the proxy in front of the app."""

    # The client's HTTP version at the proxy's edge (eg from Fly.io's `Via`).
    http_version: HttpVersion | None = None
    # Whether the client connected over HTTPS (Chromium only sends Client Hints to secure origins).
    is_secure: bool | None = None


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class ExtendedDetectorOptions:
    # Upstream's options; its `geoip_database` is the one to set for GeoIP (see `geoip_release`).
    server: ServerDetectorOptions = ServerDetectorOptions()
    # Classify the client IP with our maintained network lists (`network_type`), and use them instead of upstream's
    # archived ipcat datacenter list for `is_datacenter_ip` and the `datacenter-browser-mismatch` signal.
    use_network_types: bool = True
    # None means the bundled lists (`get_network_type_checker`).
    network_type_checker: NetworkTypeChecker | None = None
    # Add our request header signals (`request_signals`).
    use_request_signals: bool = True
    # Below the 0.5 default threshold, so an AbuseIPDB listing alone (common for shared and CGNAT addresses) doesn't
    # make `is_legit_client` false, but adds to other signals. Upstream's weight is UPSTREAM_ABUSE_LISTED_IP_WEIGHT.
    abuse_listed_ip_weight: float = 0.45

    @classmethod
    def upstream(cls, server: ServerDetectorOptions = ServerDetectorOptions()) -> "ExtendedDetectorOptions":
        """Upstream's behavior: `detect_request` then gives the same result as `detect_server_client_async`."""
        return cls(
            server=server,
            use_network_types=False,
            use_request_signals=False,
            abuse_listed_ip_weight=UPSTREAM_ABUSE_LISTED_IP_WEIGHT,
        )


@attr.s(auto_attribs=True, frozen=True)
class RequestAssessment:
    result: ServerClientResult
    # None when `use_network_types` is off, or there's no valid client IP.
    network: NetworkMatch | None


def _reweight(signal: ServerSignal, weight: float) -> ServerSignal:
    return attr.evolve(signal, weight=weight, score=weight if signal.triggered else 0.0)


def detect_request(
    context: ServerClientContext,
    extras: RequestExtras = RequestExtras(),
    options: ExtendedDetectorOptions = ExtendedDetectorOptions(),
) -> RequestAssessment:
    """Scores a request like upstream's `detect_server_client_async` (enriching the context from `client_ip`), with
    our options applied.
    """
    network = None
    if options.use_network_types and context.client_ip:
        checker = options.network_type_checker or get_network_type_checker()
        network = checker.classify(context.client_ip)
        if network is not None and context.is_datacenter_ip is None:
            # Enrichment keeps fields that are already set, so upstream's datacenter list is then not used.
            context = attr.evolve(context, is_datacenter_ip=network.network_type == NetworkType.DATACENTER)

    enriched = enrich_server_context(context, options.server)
    if network is not None:
        enriched = attr.evolve(
            enriched,
            datacenter_provider=network.provider if network.network_type == NetworkType.DATACENTER else None,
        )
    result = detect_server_client(enriched, options.server)

    signals = tuple(
        _reweight(signal, options.abuse_listed_ip_weight) if signal.id == "abuse-listed-ip" else signal
        for signal in result.signals
    )
    if options.use_request_signals:
        signals += build_request_signals(enriched, extras.http_version, extras.is_secure)
    suspicion_score = aggregate_server_suspicion_score(signals)
    result = attr.evolve(
        result,
        signals=signals,
        suspicion_score=suspicion_score,
        confidence=resolve_server_confidence(signals, suspicion_score),
        is_legit_client=suspicion_score < options.server.score_threshold,
    )

    if options.use_request_signals and is_automation_client_hints_brand(enriched.sec_ch_ua):
        automation = result.automation
        if not automation.is_automated:
            result = attr.evolve(
                result,
                automation=attr.evolve(
                    automation,
                    is_automated=True,
                    kind=AutomationKind.BROWSER_AUTOMATION,
                    evidence=(*automation.evidence, "sec-ch-ua names an automation brand"),
                    alternatives=(
                        AutomationKind.PATCHRIGHT,
                        AutomationKind.PLAYWRIGHT,
                        AutomationKind.PUPPETEER,
                        AutomationKind.SELENIUM,
                    ),
                ),
            )
    return RequestAssessment(result=result, network=network)
