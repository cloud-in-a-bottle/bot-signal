import argparse
import sys
from collections.abc import Mapping
from pathlib import Path

from bot_signal.extended.release_assets import fetch_verified, release_checksums

# Downloads upstream's browser bundle (dist/browser.global.js: the IIFE build with the `BotSignal` global), which
# .github/workflows/python-browser-release.yml builds from the fork's TypeScript and publishes as release assets, and
# verifies its sha256. bot-signal is MIT-licensed, (c) okasi; the release includes its LICENSE. Not in upstream.

BROWSER_ASSET = "browser.global.js"

# The release `download_browser_bundle` fetches by default, the upstream version it was built from, and its sha256.
# Built from upstream commit a201364 and byte-identical to npm's bot-signal@2.0.18 dist/browser.global.js.
DEFAULT_BROWSER_RELEASE = "browser-2.0.18-a201364"
DEFAULT_BROWSER_UPSTREAM_VERSION = "2.0.18"
DEFAULT_BROWSER_SHA256 = "836f791e1f0b7dcbeebcc79e5aad5f42da5b40a4d3d9097836dcaca03c448522"


def download_browser_bundle(
    destination_file: Path, tag: str = DEFAULT_BROWSER_RELEASE, expected_sha256: str | None = None
) -> None:
    """Downloads a release's browser bundle to `destination_file` and verifies its sha256.

    The default release is checked against the hash pinned in this package. For another tag, pass `expected_sha256`,
    or it's checked against that release's own SHA256SUMS asset (which only guards against corrupted downloads).
    """
    checksums: Mapping[str, str]
    if expected_sha256 is not None:
        checksums = {BROWSER_ASSET: expected_sha256.lower()}
    elif tag == DEFAULT_BROWSER_RELEASE:
        checksums = {BROWSER_ASSET: DEFAULT_BROWSER_SHA256}
    else:
        checksums = release_checksums(tag)
    data = fetch_verified(tag, BROWSER_ASSET, checksums)
    destination_file.parent.mkdir(parents=True, exist_ok=True)
    partial = destination_file.with_name(f"{destination_file.name}.partial")
    partial.write_bytes(data)
    partial.replace(destination_file)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="python -m bot_signal.extended.browser_release",
        description="Download and verify bot-signal's browser bundle (browser.global.js) from a fork release.",
    )
    parser.add_argument("destination_file", type=Path, help="where to write the bundle, eg static/bot-signal.js")
    parser.add_argument(
        "--tag", default=DEFAULT_BROWSER_RELEASE, help=f"release tag (default {DEFAULT_BROWSER_RELEASE})"
    )
    parser.add_argument("--sha256", help="expected sha256 (default: pinned for the default tag, else SHA256SUMS)")
    args = parser.parse_args(argv)
    download_browser_bundle(args.destination_file, args.tag, args.sha256)
    print(f"downloaded {BROWSER_ASSET} from {args.tag} to {args.destination_file}", file=sys.stderr)


if __name__ == "__main__":
    main()
