"""Rebuilds src/bot_signal/extended/data/network_ranges.csv: the IP ranges of datacenters/hosting, VPN providers and
Tor exits, for `bot_signal.extended.network_type`. Run weekly by .github/workflows/python-network-ranges.yml.

Usage (from python/): uv run python scripts/build_network_ranges.py [OUTPUT]

Sources, all CC0 1.0 (public domain dedication, so no attribution is required):
- ipverse/as-metadata: a category (isp, hosting, business, ...) and network role per ASN.
- ipverse/as-ip-blocks: the prefixes each ASN announces.
- rezmoss/cloud-provider-ip-addresses: cloud and hosting providers' official ranges, plus Mullvad VPN and Tor exits.
- lord-alfred/ipranges: Proton VPN's ranges.
"""

import csv
import heapq
import io
import ipaddress
import json
import sys
import tarfile
import urllib.request
from collections.abc import Iterable
from pathlib import Path

import attr

AS_METADATA_URL = "https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json"
AS_IP_BLOCKS_URL = "https://github.com/ipverse/as-ip-blocks/releases/latest/download/as-ip-blocks.tar.gz"
PROVIDERS_URL = (
    "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main/all_providers/all_providers.csv"
)
PROTONVPN_URL = "https://raw.githubusercontent.com/lord-alfred/ipranges/main/protonvpn/ipv4_merged.txt"

DEFAULT_OUTPUT = Path(__file__).parent.parent / "src" / "bot_signal" / "extended" / "data" / "network_ranges.csv"

# ipverse's `hosting` category is a heuristic. Transit and access-provider ASNs in it include ISPs with real users (eg
# Vodafone Spain, regional fibre ISPs), so only these roles count, plus the allowlist below.
HOSTING_ROLES = {"stub", "content_network", None}
HOSTING_ASN_ALLOWLIST = {
    8075: "Microsoft",
    14061: "DigitalOcean",
    14618: "Amazon",
    15169: "Google",
    16276: "OVH",
    16509: "Amazon",
    20473: "Vultr",
    24940: "Hetzner",
    396982: "Google Cloud",
    63949: "Akamai Linode",
    9009: "M247",
    60068: "Datacamp",
}
# Hosting ASNs whose addresses are mostly real users' egress: Cloudflare (WARP) and Apple (Private Relay).
HOSTING_ASN_DENYLIST = {13335, 714}
# rezmoss providers that aren't datacenter traffic from a visitor's point of view: Apple's relay egress (upstream's
# iCloud list covers it), Zscaler's corporate proxies, and Google's general ranges (including Google One VPN).
PROVIDER_DENYLIST = {"apple_private_relay", "zscaler", "googleservices"}
PROVIDER_TYPES = {"mullvad": "VPN", "tor": "TOR"}

# Higher wins where ranges overlap; then the narrower range.
PRIORITY = {"TOR": 3, "VPN": 2, "DATACENTER": 1}


@attr.s(auto_attribs=True, frozen=True)
class Labelled:
    start: int
    end: int
    version: int
    network_type: str
    provider: str
    # Within a type, official provider ranges beat ASN-derived ones.
    source_rank: int


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=600) as response:
        data: bytes = response.read()
    return data


def network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(cidr.strip(), strict=False)


def labelled(cidr: str, network_type: str, provider: str, source_rank: int) -> Labelled:
    net = network(cidr)
    return Labelled(
        int(net.network_address), int(net.broadcast_address), net.version, network_type, provider, source_rank
    )


def hosting_asns(metadata: list[dict[str, object]]) -> dict[int, str]:
    asns: dict[int, str] = {}
    for entry in metadata:
        asn = entry["asn"]
        info = entry["metadata"]
        assert isinstance(asn, int)
        if not isinstance(info, dict) or asn in HOSTING_ASN_DENYLIST:
            continue
        if asn in HOSTING_ASN_ALLOWLIST or (info["category"] == "hosting" and info["networkRole"] in HOSTING_ROLES):
            asns[asn] = f"AS{asn} {info['description']}"
    for asn in HOSTING_ASN_ALLOWLIST:
        if asn not in asns:
            raise ValueError(f"allowlisted AS{asn} is missing from ipverse's metadata")
    return asns


def asn_ranges(blocks: bytes, asns: dict[int, str]) -> Iterable[Labelled]:
    with tarfile.open(fileobj=io.BytesIO(blocks), mode="r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) != 3 or parts[2] not in ("ipv4-aggregated.txt", "ipv6-aggregated.txt"):
                continue
            asn = int(parts[1])
            if asn not in asns:
                continue
            extracted = archive.extractfile(member)
            assert extracted is not None
            for line in extracted.read().decode("utf-8").splitlines():
                if line.strip() and not line.startswith("#"):
                    yield labelled(line, "DATACENTER", asns[asn], 0)


def provider_ranges(providers_csv: str) -> Iterable[Labelled]:
    for row in csv.DictReader(io.StringIO(providers_csv)):
        provider = row["provider"]
        if provider not in PROVIDER_DENYLIST:
            yield labelled(row["cidr"], PROVIDER_TYPES.get(provider, "DATACENTER"), provider, 1)


def disjoint(ranges: list[Labelled]) -> list[Labelled]:
    """Splits overlapping ranges into disjoint ones, each labelled by the highest-priority range covering it."""
    ranges = sorted(ranges, key=lambda r: r.start)
    boundaries = sorted({r.start for r in ranges} | {r.end + 1 for r in ranges})
    result: list[Labelled] = []
    active: list[tuple[int, int, int, int, int]] = []  # (-priority, -source_rank, size, index, end)
    next_range = 0
    for left, right in zip(boundaries, boundaries[1:]):
        while next_range < len(ranges) and ranges[next_range].start == left:
            r = ranges[next_range]
            heapq.heappush(active, (-PRIORITY[r.network_type], -r.source_rank, r.end - r.start, next_range, r.end))
            next_range += 1
        while active and active[0][4] < left:
            heapq.heappop(active)
        if not active:
            continue
        top = ranges[active[0][3]]
        previous = result[-1] if result else None
        if (
            previous is not None
            and previous.end + 1 == left
            and (previous.network_type, previous.provider) == (top.network_type, top.provider)
        ):
            result[-1] = attr.evolve(previous, end=right - 1)
        else:
            result.append(attr.evolve(top, start=left, end=right - 1))
    return result


def main(output: Path) -> None:
    metadata = json.loads(fetch(AS_METADATA_URL))
    asns = hosting_asns(metadata)
    ranges = [*asn_ranges(fetch(AS_IP_BLOCKS_URL), asns), *provider_ranges(fetch(PROVIDERS_URL).decode("utf-8"))]
    ranges += [labelled(line, "VPN", "protonvpn", 1) for line in fetch(PROTONVPN_URL).decode().split() if line]

    rows = []
    for version in (4, 6):
        for r in disjoint([r for r in ranges if r.version == version]):
            address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
            rows.append(f"{address(r.start)},{address(r.end)},{r.network_type},{r.provider.replace(',', ' ')}\n")
    counts = {t: sum(1 for row in rows if f",{t}," in row) for t in PRIORITY}
    if counts["DATACENTER"] < 50_000 or counts["VPN"] < 500 or counts["TOR"] < 500:
        raise ValueError(f"suspiciously few ranges: {counts}")

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as file:
        file.write(f"# Built by python/scripts/build_network_ranges.py from CC0 sources (see there). {counts}\n")
        file.write("# start,end,network_type,provider\n")
        file.writelines(rows)
    print(f"wrote {len(rows)} ranges to {output}: {counts}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUTPUT)
