import bisect
import enum
import ipaddress
from pathlib import Path

import attr

from bot_signal.server.ip_lists import IpKind, IpListChecker, get_ip_list_checker, parse_ip

# Classifies a client IP by the kind of network it's in, from our data/network_ranges.csv (rebuilt weekly by
# scripts/build_network_ranges.py) and upstream's iCloud Private Relay list. Not in upstream.

DEFAULT_NETWORK_RANGES_PATH = Path(__file__).parent / "data" / "network_ranges.csv"


class NetworkType(enum.Enum):
    # Apple's relay egress, from upstream's list: real Safari users.
    ICLOUD_PRIVATE_RELAY = "ICLOUD_PRIVATE_RELAY"
    TOR = "TOR"
    # Mullvad and Proton VPN only: most commercial VPNs run in datacenters, and come out as DATACENTER.
    VPN = "VPN"
    # Cloud, hosting and colocation networks.
    DATACENTER = "DATACENTER"
    # None of the above: residential and mobile ISPs, but also businesses, universities, and anything the lists miss.
    # There's no free, redistributable source that tells mobile networks apart, so there's no MOBILE.
    RESIDENTIAL = "RESIDENTIAL"


@attr.s(auto_attribs=True, frozen=True)
class NetworkMatch:
    network_type: NetworkType
    # eg `aws`, `AS24940 Hetzner Online GmbH`, `mullvad`, or the relay's country code; None for RESIDENTIAL.
    provider: str | None


@attr.s(auto_attribs=True, frozen=True)
class _Ranges:
    # Disjoint and sorted, so a bisect on the starts finds the only candidate.
    starts: list[int]
    ends: list[int]
    labels: list[tuple[NetworkType, str]]

    def find(self, value: int) -> tuple[NetworkType, str] | None:
        index = bisect.bisect_right(self.starts, value) - 1
        if index >= 0 and value <= self.ends[index]:
            return self.labels[index]
        return None


def _load_ranges(path: Path) -> dict[IpKind, _Ranges]:
    rows: dict[IpKind, list[tuple[int, int, tuple[NetworkType, str]]]] = {IpKind.IPV4: [], IpKind.IPV6: []}
    labels: dict[tuple[str, str], tuple[NetworkType, str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        start_text, end_text, type_text, provider = line.split(",", 3)
        start, end = ipaddress.ip_address(start_text), ipaddress.ip_address(end_text)
        if start.version != end.version or int(start) > int(end):
            raise ValueError(f"bad range in {path}: {line!r}")
        label = labels.setdefault((type_text, provider), (NetworkType[type_text], provider))
        rows[IpKind.IPV4 if start.version == 4 else IpKind.IPV6].append((int(start), int(end), label))
    ranges = {}
    for kind, kind_rows in rows.items():
        kind_rows.sort(key=lambda row: row[0])
        for previous, current in zip(kind_rows, kind_rows[1:]):
            if current[0] <= previous[1]:
                raise ValueError(f"overlapping ranges in {path} at {current[0]}")
        ranges[kind] = _Ranges([row[0] for row in kind_rows], [row[1] for row in kind_rows], [r[2] for r in kind_rows])
    if not ranges[IpKind.IPV4].starts or not ranges[IpKind.IPV6].starts:
        raise ValueError(f"no IPv4 or no IPv6 ranges in {path}")
    return ranges


@attr.s(auto_attribs=True, frozen=True)
class NetworkTypeChecker:
    _ranges: dict[IpKind, _Ranges]
    # Upstream's lists, for iCloud Private Relay.
    _upstream_lists: IpListChecker

    @classmethod
    def load(
        cls, path: Path = DEFAULT_NETWORK_RANGES_PATH, upstream_data_dir: str | None = None
    ) -> "NetworkTypeChecker":
        return cls(ranges=_load_ranges(path), upstream_lists=get_ip_list_checker(upstream_data_dir))

    def classify(self, ip: str) -> NetworkMatch | None:
        """The network type of an IPv4 or IPv6 address; None if it isn't one."""
        parsed = parse_ip(ip)
        if parsed is None:
            return None
        relay = self._upstream_lists.check(ip)
        if relay.is_icloud_private_relay:
            return NetworkMatch(NetworkType.ICLOUD_PRIVATE_RELAY, relay.icloud_relay_country)
        label = self._ranges[parsed.kind].find(parsed.value)
        if label is None:
            return NetworkMatch(NetworkType.RESIDENTIAL, None)
        return NetworkMatch(*label)


_cached_checker: NetworkTypeChecker | None = None


def get_network_type_checker() -> NetworkTypeChecker:
    """The checker for the bundled data, loaded on first use (about a second; call it at startup)."""
    global _cached_checker
    if _cached_checker is None:
        _cached_checker = NetworkTypeChecker.load()
    return _cached_checker


def get_network_type(ip: str) -> NetworkMatch | None:
    """The network type of a client IP (IPv4 or IPv6) per the bundled lists; None if it isn't an IP address."""
    return get_network_type_checker().classify(ip)
