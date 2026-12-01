import enum
import re
from pathlib import Path

import attr

from bot_signal.js_compat import JS_WHITESPACE, js_is_integer, js_number, js_trim

# Ported from src/server/ipLists.ts.

_DATA_FILENAMES = ("abuse_ip_db_30d_ips.csv", "datacenter_ip_ranges.csv", "icloud_private_relay_ip_ranges.csv")


@attr.s(auto_attribs=True, frozen=True)
class IpListMatchResult:
    """Result of matching one IP against the bundled blocklists."""

    # IP falls inside a known datacenter/hosting provider range.
    is_datacenter_ip: bool
    # IP appears on the AbuseIPDB 30-day blocklist.
    is_abuse_listed_ip: bool
    # IP is an iCloud Private Relay egress address.
    is_icloud_private_relay: bool
    # Provider name when `is_datacenter_ip` is true (eg `Amazon AWS`).
    datacenter_provider: str | None = None
    # ISO country code of the relay egress when `is_icloud_private_relay` is true.
    icloud_relay_country: str | None = None


@attr.s(auto_attribs=True, frozen=True)
class IpListStats:
    abuse_ip_count: int
    datacenter_range_count: int
    icloud_relay_range_count: int


# ---------------------------------------------------------------------------------------------------------------------
# IP parsing. IPv4 addresses become 32-bit ints, IPv6 addresses 128-bit ints.
# ---------------------------------------------------------------------------------------------------------------------


class IpKind(enum.Enum):
    IPV4 = "IPV4"
    IPV6 = "IPV6"


@attr.s(auto_attribs=True, frozen=True)
class ParsedIp:
    kind: IpKind
    value: int
    canonical: str


_IPV4_MAPPED_PREFIX = 0xFFFF << 32
_IPV4_MAPPED_MASK = ~0xFFFFFFFF & ((1 << 128) - 1)
_DIGITS = re.compile(r"^\d+\Z", re.ASCII)
_HEX_GROUP = re.compile(r"^[0-9a-f]{1,4}\Z")


def _ipv4_canonical(value: int) -> str:
    return f"{(value >> 24) & 0xFF}.{(value >> 16) & 0xFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _ipv6_canonical(value: int) -> str:
    return ":".join(f"{(value >> (index * 16)) & 0xFFFF:x}" for index in range(7, -1, -1))


# The parsers return (kind, value) rather than a ParsedIp, and leave out the canonical text: loading the lists parses
# ~450k addresses, so this keeps startup to about a second.


def _parse_ipv4(address: str) -> tuple[IpKind, int] | None:
    parts = address.split(".")
    if len(parts) != 4:
        return None

    value = 0
    for part in parts:
        if len(part) == 0 or len(part) > 3 or not _DIGITS.search(part):
            return None
        octet = int(part)
        if octet > 255 or (len(part) > 1 and part.startswith("0")):
            return None
        value = value * 256 + octet

    return IpKind.IPV4, value


def _split_groups(segment: str) -> list[str] | None:
    if segment == "":
        return []
    groups = segment.split(":")
    return groups if all(_HEX_GROUP.search(group) for group in groups) else None


def _parse_ipv6(address: str) -> tuple[IpKind, int] | None:
    # Strip zone index (fe80::1%eth0): irrelevant for list matching.
    input_ = address.split("%")[0].lower()

    # Embedded IPv4 tail (::ffff:192.0.2.1) becomes two trailing hex groups.
    if "." in input_:
        last_colon = input_.rfind(":")
        tail_v4 = _parse_ipv4(input_[last_colon + 1 :])
        if tail_v4 is None:
            return None
        high = (tail_v4[1] >> 16) & 0xFFFF
        low = tail_v4[1] & 0xFFFF
        input_ = f"{input_[:last_colon]}:{high:x}:{low:x}"

    double_colon_split = input_.split("::")
    if len(double_colon_split) > 2:
        return None

    head = _split_groups(double_colon_split[0])
    tail = _split_groups(double_colon_split[1]) if len(double_colon_split) == 2 else []
    if head is None or tail is None:
        return None

    missing = 8 - len(head) - len(tail)
    if (missing < 1) if len(double_colon_split) == 2 else (missing != 0):
        return None

    value = 0
    for group in [*head, *(["0"] * missing), *tail]:
        value = (value << 16) | int(group, 16)

    # IPv4-mapped (::ffff:a.b.c.d) becomes IPv4 so all lists apply.
    if (value & _IPV4_MAPPED_MASK) == _IPV4_MAPPED_PREFIX:
        return IpKind.IPV4, value & 0xFFFFFFFF

    return IpKind.IPV6, value


def _parse_ip_value(address: str) -> tuple[IpKind, int] | None:
    trimmed = js_trim(address)
    if len(trimmed) == 0:
        return None
    return _parse_ipv6(trimmed) if ":" in trimmed else _parse_ipv4(trimmed)


def parse_ip(address: str) -> ParsedIp | None:
    """Parses an IPv4 or IPv6 address, or returns None for anything that isn't one.

    IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) normalize to IPv4 so proxies handing over mapped addresses still
    match.
    """
    parsed = _parse_ip_value(address)
    if parsed is None:
        return None
    kind, value = parsed
    canonical = _ipv4_canonical(value) if kind == IpKind.IPV4 else _ipv6_canonical(value)
    return ParsedIp(kind=kind, value=value, canonical=canonical)


def _address_key(kind: IpKind, value: int) -> int:
    """One int per address, distinct across IPv4 and IPv6 (upstream keys its abuse set by canonical text)."""
    return value if kind == IpKind.IPV4 else value | (1 << 128)


# ---------------------------------------------------------------------------------------------------------------------
# Interval matching: lists are parsed once into sorted arrays, lookups are binary searches. IPv4 and IPv6 live in
# separate arrays (different spaces). Each array is stored as parallel lists of starts, ends and payloads.
# ---------------------------------------------------------------------------------------------------------------------


@attr.s(auto_attribs=True)
class _Intervals:
    starts: list[int] = attr.Factory(list)
    ends: list[int] = attr.Factory(list)
    payloads: list[str] = attr.Factory(list)

    def append(self, start: int, end: int, payload: str) -> None:
        self.starts.append(start)
        self.ends.append(end)
        self.payloads.append(payload)

    def sort(self) -> None:
        # Stable, like JavaScript's sort, so duplicates keep file order.
        order = sorted(range(len(self.starts)), key=self.starts.__getitem__)
        self.starts = [self.starts[index] for index in order]
        self.ends = [self.ends[index] for index in order]
        self.payloads = [self.payloads[index] for index in order]

    def find(self, value: int) -> str | None:
        # Like upstream, this assumes the intervals don't overlap.
        starts, ends = self.starts, self.ends
        low = 0
        high = len(starts) - 1
        while low <= high:
            middle = (low + high) >> 1
            if value < starts[middle]:
                high = middle - 1
            elif value > ends[middle]:
                low = middle + 1
            else:
                return self.payloads[middle]
        return None


@attr.s(auto_attribs=True)
class _IntervalSet:
    v4: _Intervals = attr.Factory(_Intervals)
    v6: _Intervals = attr.Factory(_Intervals)
    size: int = 0


def _add_cidr(interval_set: _IntervalSet, cidr: str, payload: str) -> None:
    parts = cidr.split("/")
    if len(parts) < 2:
        return
    address, prefix_text = parts[0], parts[1]

    prefix = js_number(prefix_text)
    parsed = _parse_ip_value(address)
    if parsed is None or not js_is_integer(prefix) or prefix < 0:
        return

    kind, value = parsed
    if kind == IpKind.IPV4:
        if prefix > 32:
            return
        size = 2 ** (32 - int(prefix))
        start = (value // size) * size
        interval_set.v4.append(start, start + size - 1, payload)
    else:
        if prefix > 128:
            return
        host_bits = 128 - int(prefix)
        start = (value >> host_bits) << host_bits
        interval_set.v6.append(start, start + (1 << host_bits) - 1, payload)

    interval_set.size += 1


def _add_range(interval_set: _IntervalSet, start_ip: str, end_ip: str, payload: str) -> None:
    start = _parse_ip_value(start_ip)
    end = _parse_ip_value(end_ip)
    if start is None or end is None or start[0] != end[0] or start[1] > end[1]:
        return
    (interval_set.v4 if start[0] == IpKind.IPV4 else interval_set.v6).append(start[1], end[1], payload)
    interval_set.size += 1


def _finalize_interval_set(interval_set: _IntervalSet) -> _IntervalSet:
    interval_set.v4.sort()
    interval_set.v6.sort()
    return interval_set


def _match_interval_set(interval_set: _IntervalSet, kind: IpKind, value: int) -> str | None:
    return (interval_set.v4 if kind == IpKind.IPV4 else interval_set.v6).find(value)


# ---------------------------------------------------------------------------------------------------------------------
# CSV loading
# ---------------------------------------------------------------------------------------------------------------------


def get_default_ip_data_dir() -> str:
    """Absolute path of the bundled `data/` directory.

    Walks up from this module: an installed wheel has it at `bot_signal/data/` (copied in at build time), and a
    checkout of the repo has it at the top-level `data/`, which upstream updates weekly.
    """
    directory = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = directory / "data"
        if (candidate / "datacenter_ip_ranges.csv").is_file():
            return str(candidate)
        directory = directory.parent
    raise FileNotFoundError(f"bot-signal: no data/datacenter_ip_ranges.csv found above {Path(__file__).parent}")


def _read_data_file(data_dir: str, filename: str) -> str:
    # Upstream treats a missing file as empty; we fail instead, so a broken install can't silently match nothing.
    return (Path(data_dir) / filename).read_text(encoding="utf-8")


def _data_lines(content: str) -> list[str]:
    lines = []
    for raw_line in content.split("\n"):
        line = js_trim(raw_line)
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


_ABUSE_SEPARATOR = re.compile(f"[{JS_WHITESPACE}#]")


def _load_abuse_ips(content: str) -> set[int]:
    """Bare IPs, optionally annotated (`1.2.3.4  # TH AS23969 provider`)."""
    ips: set[int] = set()
    for line in _data_lines(content):
        separator = _ABUSE_SEPARATOR.search(line)
        parsed = _parse_ip_value(line if separator is None else line[: separator.start()])
        if parsed is not None:
            ips.add(_address_key(*parsed))
    return ips


def _load_datacenter_ranges(content: str) -> _IntervalSet:
    """`start,end,provider,url` rows from ipcat datacenters.csv."""
    interval_set = _IntervalSet()
    for line in _data_lines(content):
        columns = [js_trim(column) for column in line.split(",")]
        start = columns[0]
        end = columns[1] if len(columns) > 1 else ""
        provider = columns[2] if len(columns) > 2 else "unknown"
        if start and end:
            _add_range(interval_set, start, end, provider)
    return _finalize_interval_set(interval_set)


def _load_icloud_relay_ranges(content: str) -> _IntervalSet:
    """`cidr,country` rows from Apple's egress-ip-ranges.csv (IPv4 and IPv6)."""
    interval_set = _IntervalSet()
    payloads: dict[str, str] = {}
    for line in _data_lines(content):
        columns = [js_trim(column) for column in line.split(",")]
        country = columns[1] if len(columns) > 1 else ""
        _add_cidr(interval_set, columns[0], payloads.setdefault(country, country))
    return _finalize_interval_set(interval_set)


@attr.s(auto_attribs=True, frozen=True)
class IpListChecker:
    """Pre-parsed blocklist matcher. Create once and reuse; see `get_ip_list_checker`."""

    # Entry counts loaded from the data directory.
    stats: IpListStats
    _abuse_ips: frozenset[int]
    _datacenter_ranges: _IntervalSet
    _icloud_relay_ranges: _IntervalSet

    def check(self, ip: str) -> IpListMatchResult:
        """Match an IPv4 or IPv6 address against all bundled lists. Invalid input matches nothing."""
        parsed = _parse_ip_value(ip)
        if parsed is None:
            return IpListMatchResult(is_datacenter_ip=False, is_abuse_listed_ip=False, is_icloud_private_relay=False)

        kind, value = parsed
        datacenter_provider = _match_interval_set(self._datacenter_ranges, kind, value)
        icloud_relay_country = _match_interval_set(self._icloud_relay_ranges, kind, value)
        return IpListMatchResult(
            is_datacenter_ip=datacenter_provider is not None,
            is_abuse_listed_ip=_address_key(kind, value) in self._abuse_ips,
            is_icloud_private_relay=icloud_relay_country is not None,
            datacenter_provider=datacenter_provider,
            icloud_relay_country=icloud_relay_country or None,
        )


def create_ip_list_checker(data_dir: str | None = None) -> IpListChecker:
    """Builds a blocklist matcher from the CSVs in `data_dir` (default: the bundled data).

    Parsing happens once here; `check` calls are then O(log n) binary searches. Prefer `get_ip_list_checker`, which
    caches the parsed lists.
    """
    data_dir = data_dir if data_dir is not None else get_default_ip_data_dir()
    abuse_ips = _load_abuse_ips(_read_data_file(data_dir, _DATA_FILENAMES[0]))
    datacenter_ranges = _load_datacenter_ranges(_read_data_file(data_dir, _DATA_FILENAMES[1]))
    icloud_relay_ranges = _load_icloud_relay_ranges(_read_data_file(data_dir, _DATA_FILENAMES[2]))

    if len(abuse_ips) + datacenter_ranges.size + icloud_relay_ranges.size == 0:
        # Upstream only warns here.
        raise ValueError(f"bot-signal: no IP list data found in {data_dir}")

    return IpListChecker(
        stats=IpListStats(
            abuse_ip_count=len(abuse_ips),
            datacenter_range_count=datacenter_ranges.size,
            icloud_relay_range_count=icloud_relay_ranges.size,
        ),
        abuse_ips=frozenset(abuse_ips),
        datacenter_ranges=datacenter_ranges,
        icloud_relay_ranges=icloud_relay_ranges,
    )


_cached_checker: IpListChecker | None = None
_cached_data_dir: str | None = None


def get_ip_list_checker(data_dir: str | None = None) -> IpListChecker:
    """Returns a cached `IpListChecker` for `data_dir`, creating it on first use (or when `data_dir` changes)."""
    global _cached_checker, _cached_data_dir
    resolved_data_dir = data_dir if data_dir is not None else get_default_ip_data_dir()
    if _cached_checker is None or _cached_data_dir != resolved_data_dir:
        _cached_checker = create_ip_list_checker(resolved_data_dir)
        _cached_data_dir = resolved_data_dir
    return _cached_checker


def preload_ip_lists(data_dir: str | None = None) -> IpListStats:
    """Parses the IP lists into the shared cache, so the first request doesn't pay for it. Call once at startup."""
    return get_ip_list_checker(data_dir).stats


def reset_ip_list_checker_cache() -> None:
    """Clears the cached checker; used by tests that swap data directories."""
    global _cached_checker, _cached_data_dir
    _cached_checker = None
    _cached_data_dir = None
