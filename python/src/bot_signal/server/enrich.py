import attr

from bot_signal.server.geoip import lookup_client_ip_geo
from bot_signal.server.ip_lists import get_ip_list_checker
from bot_signal.server.types import EnrichedServerContext, ServerClientContext, ServerDetectorOptions

# Ported from src/server/enrich.ts.


def enrich_server_context(
    context: ServerClientContext, options: ServerDetectorOptions = ServerDetectorOptions()
) -> EnrichedServerContext:
    """Fills missing context fields from `client_ip`: GeoIP country/timezone (when `options.geoip_database` is set)
    and bundled blocklist matches (unless `check_ip_lists` is false). Fields already present are never overwritten.
    """
    enriched = to_enriched_context(context)

    if context.client_ip:
        if options.geoip_database is not None:
            geo = lookup_client_ip_geo(context.client_ip, options.geoip_database)
            if geo is not None:
                enriched = attr.evolve(
                    enriched,
                    ip_country=enriched.ip_country if enriched.ip_country is not None else geo.ip_country,
                    ip_timezone=enriched.ip_timezone if enriched.ip_timezone is not None else geo.ip_timezone,
                )

        if options.check_ip_lists:
            match = get_ip_list_checker(options.data_dir).check(context.client_ip)
            enriched = attr.evolve(
                enriched,
                is_datacenter_ip=_first_set(enriched.is_datacenter_ip, match.is_datacenter_ip),
                is_abuse_listed_ip=_first_set(enriched.is_abuse_listed_ip, match.is_abuse_listed_ip),
                is_icloud_private_relay=_first_set(enriched.is_icloud_private_relay, match.is_icloud_private_relay),
                datacenter_provider=match.datacenter_provider,
                icloud_relay_country=match.icloud_relay_country,
            )

    return enriched


def _first_set(value: bool | None, fallback: bool) -> bool:
    return value if value is not None else fallback


def to_enriched_context(context: ServerClientContext) -> EnrichedServerContext:
    if isinstance(context, EnrichedServerContext):
        return context
    return EnrichedServerContext(**attr.asdict(context, recurse=False))
