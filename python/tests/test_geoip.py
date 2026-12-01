import asyncio
from collections.abc import Iterator
from pathlib import Path

import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet

from bot_signal.server.enrich import enrich_server_context
from bot_signal.server.geoip import GeoIpDatabase, IpGeoResult, lookup_client_ip_geo
from bot_signal.server.scoring import detect_server_client_async
from bot_signal.server.types import ServerClientContext, ServerDetectorOptions

# Ported from test/geoip.test.ts, which mocks doc999tor-fast-geoip's lookup; here, small generated databases stand in.

MaxMindRecord = dict[str, object]


def write_database(path: Path, ip_version: int, records: dict[str, MaxMindRecord]) -> Path:
    writer = MMDBWriter(ip_version=ip_version, database_type="GeoLite2-City", ipv4_compatible=ip_version == 6)
    for network, record in records.items():
        writer.insert_network(IPSet([network]), record)
    writer.to_db_file(str(path))
    return path


def maxmind_record(country: str, timezone: str, city: str, region: str) -> MaxMindRecord:
    return {
        "country": {"iso_code": country},
        "location": {"time_zone": timezone},
        "city": {"names": {"en": city}},
        "subdivisions": [{"iso_code": region, "names": {"en": "Region name"}}],
    }


def flat_record(country: str, timezone: str, city: str, region: str) -> MaxMindRecord:
    return {"country_code": country, "timezone": timezone, "city": city, "state1": region, "state2": ""}


@pytest.fixture
def maxmind_database(tmp_path: Path) -> Iterator[GeoIpDatabase]:
    path = write_database(
        tmp_path / "city.mmdb",
        6,
        {
            "8.8.8.0/24": maxmind_record("US", "America/New_York", "New York", "NY"),
            "192.0.2.0/24": maxmind_record("", "", "", ""),
            "2001:db8::/32": maxmind_record("DE", "Europe/Berlin", "Berlin", "Berlin"),
            "198.51.100.0/24": {"country": {"iso_code": "SE"}},
        },
    )
    database = GeoIpDatabase.open([path])
    yield database
    database.close()


@pytest.fixture
def flat_database(tmp_path: Path) -> Iterator[GeoIpDatabase]:
    database = GeoIpDatabase.open(
        [
            write_database(
                tmp_path / "city-ipv4.mmdb", 4, {"8.8.8.0/24": flat_record("US", "America/Chicago", "Dallas", "Texas")}
            ),
            write_database(
                tmp_path / "city-ipv6.mmdb", 6, {"2001:db8::/32": flat_record("FR", "Europe/Paris", "Paris", "IDF")}
            ),
        ]
    )
    yield database
    database.close()


def test_maps_geo_lookup_fields(maxmind_database: GeoIpDatabase) -> None:
    assert lookup_client_ip_geo("8.8.8.8", maxmind_database) == IpGeoResult(
        ip_country="US", ip_timezone="America/New_York", city="New York", region="NY"
    )


def test_returns_none_when_lookup_misses_or_the_ip_is_invalid(maxmind_database: GeoIpDatabase) -> None:
    assert lookup_client_ip_geo("203.0.113.1", maxmind_database) is None
    assert lookup_client_ip_geo("not-an-ip", maxmind_database) is None


def test_omits_empty_geo_fields(maxmind_database: GeoIpDatabase) -> None:
    assert lookup_client_ip_geo("192.0.2.1", maxmind_database) == IpGeoResult(None, None, None, None)
    assert lookup_client_ip_geo("198.51.100.1", maxmind_database) == IpGeoResult("SE", None, None, None)


def test_looks_up_ipv6_and_ipv4_mapped_addresses(maxmind_database: GeoIpDatabase) -> None:
    berlin = lookup_client_ip_geo("2001:db8::1", maxmind_database)
    assert berlin is not None and berlin.ip_timezone == "Europe/Berlin"
    mapped = lookup_client_ip_geo("::ffff:8.8.8.8", maxmind_database)
    assert mapped is not None and mapped.ip_country == "US"


def test_reads_split_flat_layout_databases(flat_database: GeoIpDatabase) -> None:
    assert lookup_client_ip_geo("8.8.8.8", flat_database) == IpGeoResult("US", "America/Chicago", "Dallas", "Texas")
    assert lookup_client_ip_geo("2001:db8::1", flat_database) == IpGeoResult("FR", "Europe/Paris", "Paris", "IDF")
    assert lookup_client_ip_geo("2001:db9::1", flat_database) is None


def test_fails_on_an_unrecognized_record_layout(tmp_path: Path) -> None:
    database = GeoIpDatabase.open([write_database(tmp_path / "odd.mmdb", 4, {"8.8.8.0/24": {"something": "else"}})])
    with pytest.raises(ValueError, match="unrecognized GeoIP record layout"):
        lookup_client_ip_geo("8.8.8.8", database)


def test_needs_a_database() -> None:
    with pytest.raises(ValueError):
        GeoIpDatabase.open([])


def test_enrichment_fills_geo_fields_without_overwriting(maxmind_database: GeoIpDatabase) -> None:
    options = ServerDetectorOptions(geoip_database=maxmind_database, check_ip_lists=False)
    enriched = enrich_server_context(ServerClientContext(client_ip="8.8.8.8"), options)
    assert (enriched.ip_country, enriched.ip_timezone) == ("US", "America/New_York")
    kept = enrich_server_context(ServerClientContext(client_ip="8.8.8.8", ip_country="CA"), options)
    assert (kept.ip_country, kept.ip_timezone) == ("CA", "America/New_York")


def test_geo_timezone_feeds_the_timezone_signal(maxmind_database: GeoIpDatabase) -> None:
    options = ServerDetectorOptions(geoip_database=maxmind_database, check_ip_lists=False)
    context = ServerClientContext(client_ip="8.8.8.8", client_timezone="Asia/Tokyo", accept_language="en-GB")
    result = asyncio.run(detect_server_client_async(context, options))
    triggered = {signal.id for signal in result.signals if signal.triggered}
    assert triggered == {"timezone-mismatch", "accept-language-geo-mismatch"}
