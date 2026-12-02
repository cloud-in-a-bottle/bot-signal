"""Downloads sapics/ip-location-db's current GeoLite2 City databases into a directory, checks them, and writes
SHA256SUMS and ATTRIBUTION.txt next to them, for .github/workflows/python-geoip-release.yml to publish as a release.

Usage (from python/): uv run python scripts/build_geoip_release.py OUTPUT_DIR
"""

import hashlib
import sys
import time
import urllib.request
from pathlib import Path

import maxminddb

from bot_signal.extended.geoip_release import GEOIP_ASSETS
from bot_signal.extended.release_assets import CHECKSUMS_ASSET, parse_checksums
from bot_signal.server.geoip import GeoIpDatabase, lookup_client_ip_geo

SOURCE_URL = "https://github.com/sapics/ip-location-db/releases/download/latest"
MAX_AGE_DAYS = 21
# Well-known addresses whose country is stable, per database.
EXPECTED_COUNTRIES = {
    "geolite2-city-ipv4.mmdb": {"8.8.8.8": "US", "81.2.69.160": "GB", "5.9.0.1": "DE"},
    "geolite2-city-ipv6.mmdb": {"2001:4860:4860::8888": "US", "2a01:4f8::1": "DE"},
}
MIN_NODE_COUNT = {"geolite2-city-ipv4.mmdb": 1_000_000, "geolite2-city-ipv6.mmdb": 500_000}
ATTRIBUTION = """\
This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.

The GeoLite2 City databases here are repackaged by sapics/ip-location-db
(https://github.com/sapics/ip-location-db) and are licensed under the Creative Commons
Attribution-ShareAlike 4.0 International License (https://creativecommons.org/licenses/by-sa/4.0/).
Use is also subject to MaxMind's GeoLite2 End User License Agreement
(https://www.maxmind.com/en/geolite2/eula).
"""


def check(path: Path) -> None:
    reader = maxminddb.open_database(str(path))
    metadata = reader.metadata()
    reader.close()
    age_days = (time.time() - metadata.build_epoch) / 86400
    if age_days > MAX_AGE_DAYS:
        raise ValueError(f"{path.name} was built {age_days:.0f} days ago")
    if metadata.node_count < MIN_NODE_COUNT[path.name]:
        raise ValueError(f"{path.name} has only {metadata.node_count} nodes")
    database = GeoIpDatabase.open([path])
    for ip, country in EXPECTED_COUNTRIES[path.name].items():
        geo = lookup_client_ip_geo(ip, database)
        if geo is None or geo.ip_country != country or not geo.ip_timezone:
            raise ValueError(f"{path.name}: {ip} looked up as {geo}, expected {country} with a timezone")
    database.close()


def main(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    lines = []
    for asset in GEOIP_ASSETS:
        with urllib.request.urlopen(f"{SOURCE_URL}/{asset}", timeout=300) as response:
            data: bytes = response.read()
        (output / asset).write_bytes(data)
        check(output / asset)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {asset}\n")
    (output / CHECKSUMS_ASSET).write_text("".join(lines), encoding="utf-8")
    assert set(parse_checksums("".join(lines))) == set(GEOIP_ASSETS)
    (output / "ATTRIBUTION.txt").write_text(ATTRIBUTION, encoding="utf-8")
    print("".join(lines), end="")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
