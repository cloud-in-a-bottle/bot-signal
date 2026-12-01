import json
import time
from pathlib import Path

from bot_signal.server.ip_lists import get_default_ip_data_dir, get_ip_list_checker

# Runs against the real data/*.csv, so it also checks each weekly upstream data update.


def test_loads_as_many_entries_as_upstreams_manifest_counts() -> None:
    # The manifest counts rows written; the lists have had no duplicate or unparseable rows so far.
    data_dir = get_default_ip_data_dir()
    manifest = json.loads((Path(data_dir) / "manifest.json").read_text(encoding="utf-8"))
    stats = get_ip_list_checker(data_dir).stats
    assert stats.abuse_ip_count == manifest["abuseIpCount"]
    assert stats.datacenter_range_count == manifest["datacenterRangeCount"]
    assert stats.icloud_relay_range_count == manifest["icloudRelayRangeCount"]


def test_lookups_are_fast() -> None:
    checker = get_ip_list_checker()
    addresses = ["8.8.8.8", "3.0.0.1", "172.224.226.1", "2a02:26f7:b000:4000::1f3", "::ffff:1.2.3.4"]
    start = time.perf_counter()
    for _ in range(2000):
        for address in addresses:
            checker.check(address)
    assert (time.perf_counter() - start) / (2000 * len(addresses)) < 0.0005
