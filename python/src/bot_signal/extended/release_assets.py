import hashlib
import urllib.request
from collections.abc import Mapping

# Downloads assets from the fork's GitHub releases (see geoip_release, browser_release). Not in upstream.

RELEASES_URL = "https://github.com/cloud-in-a-bottle/bot-signal/releases/download"
CHECKSUMS_ASSET = "SHA256SUMS"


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


def release_checksums(tag: str) -> dict[str, str]:
    """A release's own SHA256SUMS, which only guards against corrupted downloads."""
    return parse_checksums(_fetch(f"{RELEASES_URL}/{tag}/{CHECKSUMS_ASSET}").decode("utf-8"))


def fetch_verified(tag: str, asset: str, expected_sha256: Mapping[str, str]) -> bytes:
    """Downloads a release asset, raising unless its sha256 is the expected one."""
    if asset not in expected_sha256:
        raise ValueError(f"no sha256 for {asset} in release {tag}")
    data = _fetch(f"{RELEASES_URL}/{tag}/{asset}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256[asset]:
        raise ValueError(f"{asset} from release {tag} has sha256 {digest}, expected {expected_sha256[asset]}")
    return data
