import re
import zoneinfo
from datetime import UTC, datetime

from bot_signal.js_compat import js_number, js_trim
from bot_signal.server.intl_locale import get_region_subtag

# Ported from src/server/timezone.ts.


def get_timezone_offset_minutes(time_zone: str, at: datetime | None = None) -> int | None:
    """Current UTC offset in minutes for an IANA timezone, or None when the zone is unknown."""
    try:
        zone = zoneinfo.ZoneInfo(time_zone)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return None
    offset = (at if at is not None else datetime.now(UTC)).astimezone(zone).utcoffset()
    assert offset is not None
    return int(offset.total_seconds() // 60)


def is_timezone_mismatch(ip_timezone: str | None, client_timezone: str | None, tolerance_minutes: int = 60) -> bool:
    """Whether the client-reported timezone disagrees with the GeoIP timezone by more than `tolerance_minutes`.

    Different zone names with the same offset (eg `Europe/Paris` vs `Europe/Berlin`) don't mismatch.
    """
    if not ip_timezone or not client_timezone:
        return False
    if ip_timezone == client_timezone:
        return False

    ip_offset = get_timezone_offset_minutes(ip_timezone)
    client_offset = get_timezone_offset_minutes(client_timezone)
    if ip_offset is None or client_offset is None:
        return False

    return abs(ip_offset - client_offset) > tolerance_minutes


_ACCEPT_LANGUAGE_Q_VALUE = re.compile(r"^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)\Z", re.ASCII)
_ALPHA2 = re.compile(r"^[a-z]{2}\Z")


def _get_accept_language_quality(parameters: list[str]) -> float:
    """Quality (`q`) parameter from an Accept-Language item; invalid q-values mean not usable."""
    trimmed = [js_trim(parameter) for parameter in parameters]
    quality_parameter = next((parameter for parameter in trimmed if parameter.lower().startswith("q=")), None)
    if quality_parameter is None:
        return 1
    quality_text = js_trim(quality_parameter[2:])
    return js_number(quality_text) if _ACCEPT_LANGUAGE_Q_VALUE.search(quality_text) else 0


def _parse_accept_language_tags(accept_language: str) -> list[str]:
    tags = []
    for part in accept_language.split(","):
        raw_tag, *parameters = js_trim(part).split(";")
        tag = js_trim(raw_tag).lower().replace("_", "-")
        if len(tag) > 0 and _get_accept_language_quality(parameters) > 0:
            tags.append(tag)
    return tags


def _get_region_subtag(language_tag: str) -> str | None:
    """Alpha-2 country region from a BCP 47 tag; numeric macroregions aren't country claims."""
    region = get_region_subtag(language_tag)
    region = region.lower() if region is not None else None
    return region if region and _ALPHA2.search(region) else None


def is_accept_language_geo_mismatch(accept_language: str | None, ip_country: str | None) -> bool:
    """Whether no Accept-Language alpha-2 country region matches the GeoIP country.

    Region-less headers (plain `en`) and acceptable wildcards never mismatch.
    """
    if not accept_language or not ip_country:
        return False

    country = ip_country.lower()
    tags = _parse_accept_language_tags(accept_language)
    if "*" in tags:
        return False

    regions = [region for region in map(_get_region_subtag, tags) if region is not None]
    # Region-less tags like plain `en` carry no location claim: not enough information to call a mismatch.
    if len(regions) == 0:
        return False
    return country not in regions


_RESIDENTIAL_BROWSER = re.compile(r"Mozilla/5\.0 \(", re.IGNORECASE | re.ASCII)


def is_datacenter_browser_mismatch(is_datacenter_ip: bool | None, user_agent: str | None) -> bool:
    """Datacenter/hosting IP presenting a residential browser User-Agent."""
    if not is_datacenter_ip:
        return False
    return _RESIDENTIAL_BROWSER.search(user_agent or "") is not None
