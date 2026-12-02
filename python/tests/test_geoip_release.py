import hashlib
from pathlib import Path

import pytest

from bot_signal.extended import geoip_release, release_assets
from bot_signal.extended.geoip_release import download_geoip_release, open_geoip_directory
from bot_signal.extended.release_assets import parse_checksums
from bot_signal.server.geoip import lookup_client_ip_geo
from tests.test_geoip import flat_record, write_database


@pytest.fixture
def release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, bytes]:
    v4 = write_database(tmp_path / "v4.mmdb", 4, {"8.8.8.0/24": flat_record("US", "America/Chicago", "", "")})
    v6 = write_database(tmp_path / "v6.mmdb", 6, {"2001:db8::/32": flat_record("FR", "Europe/Paris", "", "")})
    assets = {"geolite2-city-ipv4.mmdb": v4.read_bytes(), "geolite2-city-ipv6.mmdb": v6.read_bytes()}
    assets["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in assets.items()
    ).encode()
    fetched: list[str] = []

    def fetch(url: str) -> bytes:
        fetched.append(url)
        return assets[url.rsplit("/", 1)[1]]

    monkeypatch.setattr(release_assets, "_fetch", fetch)
    return assets


def test_downloads_and_verifies_a_release(release: dict[str, bytes], tmp_path: Path) -> None:
    download_geoip_release(tmp_path / "geoip", "geoip-test")
    database = open_geoip_directory(tmp_path / "geoip")
    assert (geo := lookup_client_ip_geo("8.8.8.8", database)) is not None and geo.ip_timezone == "America/Chicago"
    assert (geo := lookup_client_ip_geo("2001:db8::1", database)) is not None and geo.ip_country == "FR"


def test_rejects_a_mismatched_hash(release: dict[str, bytes], tmp_path: Path) -> None:
    expected = parse_checksums(release["SHA256SUMS"].decode())
    expected["geolite2-city-ipv6.mmdb"] = "0" * 64
    with pytest.raises(ValueError, match="sha256"):
        download_geoip_release(tmp_path / "geoip", "geoip-test", expected)
    assert not (tmp_path / "geoip" / "geolite2-city-ipv6.mmdb").exists()


def test_the_default_release_is_pinned() -> None:
    assert geoip_release.DEFAULT_GEOIP_RELEASE.startswith("geoip-")
    assert set(geoip_release.DEFAULT_GEOIP_SHA256) == set(geoip_release.GEOIP_ASSETS)
