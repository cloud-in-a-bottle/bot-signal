from collections.abc import Mapping, Sequence
from pathlib import Path

import attr
import maxminddb
from maxminddb.reader import Reader

from bot_signal.server.ip_lists import IpKind, parse_ip

# Ported from src/server/geoip.ts. Upstream bundles an npm GeoLite2 database (doc999tor-fast-geoip); here the caller
# supplies MaxMind-format (.mmdb) City databases. See README.md.


@attr.s(auto_attribs=True, frozen=True)
class IpGeoResult:
    ip_country: str | None
    ip_timezone: str | None
    city: str | None
    region: str | None


@attr.s(auto_attribs=True, frozen=True, eq=False)
class GeoIpDatabase:
    """One or more opened City databases, tried in order.

    Reads both MaxMind's layout (GeoLite2-City, GeoIP2-City: `country.iso_code`, `location.time_zone`, ...) and the
    flat layout of sapics/ip-location-db's City databases (`country_code`, `timezone`, ...), which split IPv4 and IPv6
    into separate files.
    """

    readers: tuple[Reader, ...]

    @classmethod
    def open(cls, paths: Sequence[Path]) -> "GeoIpDatabase":
        if len(paths) == 0:
            raise ValueError("GeoIpDatabase needs at least one database")
        return cls(readers=tuple(maxminddb.open_database(str(path)) for path in paths))

    def close(self) -> None:
        for reader in self.readers:
            reader.close()


def _text(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"expected a string in the GeoIP record, got {value!r}")
    return value or None


def _child(record: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = record.get(key)
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError(f"expected a map at {key!r} in the GeoIP record, got {value!r}")
    return value


def _english_name(record: Mapping[str, object]) -> str | None:
    return _text(_child(record, "names").get("en"))


def _parse_record(record: Mapping[str, object]) -> IpGeoResult:
    if "country_code" in record:
        return IpGeoResult(
            ip_country=_text(record.get("country_code")),
            ip_timezone=_text(record.get("timezone")),
            city=_text(record.get("city")),
            region=_text(record.get("state1")),
        )
    if "country" in record or "location" in record or "city" in record:
        subdivisions = record.get("subdivisions")
        first_subdivision = subdivisions[0] if isinstance(subdivisions, list) and len(subdivisions) > 0 else None
        if first_subdivision is not None and not isinstance(first_subdivision, Mapping):
            raise ValueError(f"expected a map in the GeoIP record's subdivisions, got {first_subdivision!r}")
        return IpGeoResult(
            ip_country=_text(_child(record, "country").get("iso_code")),
            ip_timezone=_text(_child(record, "location").get("time_zone")),
            city=_english_name(_child(record, "city")),
            region=_text(first_subdivision.get("iso_code")) if first_subdivision is not None else None,
        )
    raise ValueError(f"unrecognized GeoIP record layout: {sorted(record)}")


def lookup_client_ip_geo(ip: str, database: GeoIpDatabase) -> IpGeoResult | None:
    """Looks up country, timezone, city, and region for an IP. Returns None when the IP is unknown or invalid."""
    parsed = parse_ip(ip)
    if parsed is None:
        return None
    # IPv4-mapped IPv6 input arrives here as IPv4.
    address = parsed.canonical if parsed.kind == IpKind.IPV4 else ip.split("%")[0].strip()
    for reader in database.readers:
        if parsed.kind == IpKind.IPV6 and reader.metadata().ip_version != 6:
            continue
        record = reader.get(address)
        if record is None:
            continue
        if not isinstance(record, Mapping):
            raise ValueError(f"expected a map as the GeoIP record for {ip}, got {record!r}")
        return _parse_record(record)
    return None
