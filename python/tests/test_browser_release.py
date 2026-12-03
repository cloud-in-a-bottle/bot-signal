import hashlib
from pathlib import Path

import pytest

from bot_signal.extended import browser_release, release_assets
from bot_signal.extended.browser_release import BROWSER_ASSET, download_browser_bundle

BUNDLE = b'var BotSignal=(()=>{"use strict";})();\n'


@pytest.fixture
def fetched(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    urls: list[str] = []
    assets = {BROWSER_ASSET: BUNDLE, "SHA256SUMS": f"{hashlib.sha256(BUNDLE).hexdigest()}  {BROWSER_ASSET}\n".encode()}

    def fetch(url: str) -> bytes:
        urls.append(url)
        return assets[url.rsplit("/", 1)[1]]

    monkeypatch.setattr(release_assets, "_fetch", fetch)
    return urls


def test_downloads_a_release_checked_against_its_checksums(fetched: list[str], tmp_path: Path) -> None:
    download_browser_bundle(tmp_path / "static" / "bot-signal.js", "browser-9.9.9-abcdef0")
    assert (tmp_path / "static" / "bot-signal.js").read_bytes() == BUNDLE
    assert fetched == [
        f"{release_assets.RELEASES_URL}/browser-9.9.9-abcdef0/SHA256SUMS",
        f"{release_assets.RELEASES_URL}/browser-9.9.9-abcdef0/{BROWSER_ASSET}",
    ]


def test_rejects_a_mismatched_hash(fetched: list[str], tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="sha256"):
        download_browser_bundle(tmp_path / "bot-signal.js", "browser-9.9.9-abcdef0", "0" * 64)
    assert not (tmp_path / "bot-signal.js").exists()


def test_checks_the_default_release_against_the_pinned_hash(fetched: list[str], tmp_path: Path) -> None:
    # The fake bundle isn't the pinned one, and SHA256SUMS isn't consulted.
    with pytest.raises(ValueError, match=browser_release.DEFAULT_BROWSER_SHA256):
        download_browser_bundle(tmp_path / "bot-signal.js")
    assert fetched == [f"{release_assets.RELEASES_URL}/{browser_release.DEFAULT_BROWSER_RELEASE}/{BROWSER_ASSET}"]


def test_the_default_release_names_its_upstream_version() -> None:
    assert browser_release.DEFAULT_BROWSER_RELEASE.startswith(
        f"browser-{browser_release.DEFAULT_BROWSER_UPSTREAM_VERSION}-"
    )
