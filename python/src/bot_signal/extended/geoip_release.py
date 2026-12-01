import argparse
import hashlib
import sys
import urllib.request
from collections.abc import Mapping
from pathlib import Path

import maxminddb

from bot_signal.server.geoip import GeoIpDatabase

# Downloads the GeoLite2 City databases that .github/workflows/python-geoip-release.yml publishes as release assets on
# the fork, and verifies their sha256. Not in upstream, which bundles its GeoIP data in an npm dependency.
#
# The data is GeoLite2 by MaxMind, repackaged by sapics/ip-location-db, under CC BY-SA 4.0: "This product includes
# GeoLite2 data created by MaxMind, available from https://www.maxmind.com".

RELEASES_URL = "https://github.com/cloud-in-a-bottle/bot-signal/releases/download"
GEOIP_ASSETS = ("geolite2-city-ipv4.mmdb", "geolite2-city-ipv6.mmdb")
CHECKSUMS_ASSET = "SHA256SUMS"

# The release `download_geoip_release` fetches by default, and its assets' sha256.
DEFAULT_GEOIP_RELEASE = "geoip-2026-12-01"
DEFAULT_GEOIP_SHA256: Mapping[str, str] = {
    "geolite2-city-ipv4.mmdb": "683b72ff99149c22ee7219dafa80fa8adf6acefbb40f02c13141a63f57b71af4",
    "geolite2-city-ipv6.mmdb": "bc2e65a9a4ada1938cb7b34b22c8eaeb71e3e89062ea2b09a4f1fdc570e78a51",
}


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        data: bytes = response.read()
    return data


def parse_checksums(text: str) -> dict[str, str]:
    """Parses `sha256sum` output (`<hex>  <name>` per line)."""
    checksums = {}
    for line in text.splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            checksums[name.lstrip("*")] = digest.lower()
    return checksums


def download_geoip_release(
    destination: Path, tag: str = DEFAULT_GEOIP_RELEASE, expected_sha256: Mapping[str, str] | None = None
) -> None:
    """Downloads a release's GeoIP databases into `destination` (a directory) and verifies their sha256.

    The default release is checked against hashes pinned in this package. For another tag, pass `expected_sha256`, or
    it's checked against that release's own SHA256SUMS asset (which only guards against corrupted downloads).
    """
    if expected_sha256 is None:
        if tag == DEFAULT_GEOIP_RELEASE:
            expected_sha256 = DEFAULT_GEOIP_SHA256
        else:
            expected_sha256 = parse_checksums(_fetch(f"{RELEASES_URL}/{tag}/{CHECKSUMS_ASSET}").decode("utf-8"))
    destination.mkdir(parents=True, exist_ok=True)
    for asset in GEOIP_ASSETS:
        if asset not in expected_sha256:
            raise ValueError(f"no sha256 for {asset} in release {tag}")
        data = _fetch(f"{RELEASES_URL}/{tag}/{asset}")
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected_sha256[asset]:
            raise ValueError(f"{asset} from release {tag} has sha256 {digest}, expected {expected_sha256[asset]}")
        partial = destination / f"{asset}.partial"
        partial.write_bytes(data)
        maxminddb.open_database(str(partial)).close()
        partial.replace(destination / asset)


def open_geoip_directory(directory: Path) -> GeoIpDatabase:
    """Opens the databases `download_geoip_release` put in `directory`."""
    return GeoIpDatabase.open([directory / asset for asset in GEOIP_ASSETS])


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="python -m bot_signal.extended.geoip_release",
        description="Download and verify the GeoLite2 City databases (CC BY-SA 4.0, MaxMind) from a fork release.",
    )
    parser.add_argument("destination", type=Path, help="directory to put the .mmdb files in")
    parser.add_argument("--tag", default=DEFAULT_GEOIP_RELEASE, help=f"release tag (default {DEFAULT_GEOIP_RELEASE})")
    args = parser.parse_args(argv)
    download_geoip_release(args.destination, args.tag)
    print(f"downloaded {', '.join(GEOIP_ASSETS)} from {args.tag} into {args.destination}", file=sys.stderr)


if __name__ == "__main__":
    main()
