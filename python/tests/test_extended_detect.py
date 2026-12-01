from collections.abc import Iterator
from pathlib import Path

import attr
import pytest

from bot_signal.automation import AutomationKind
from bot_signal.extended.detect import (
    UPSTREAM_ABUSE_LISTED_IP_WEIGHT,
    ExtendedDetectorOptions,
    RequestExtras,
    detect_request,
)
from bot_signal.extended.headers import server_client_context_from_headers
from bot_signal.extended.network_type import NetworkMatch, NetworkType, NetworkTypeChecker
from bot_signal.extended.request_signals import HttpVersion
from bot_signal.server.ip_lists import reset_ip_list_checker_cache
from bot_signal.server.scoring import detect_server_client
from bot_signal.server.types import ServerClientContext, ServerDetectorOptions
from tests.test_request_signals import HEADED_CHROMIUM, HEADLESS_CHROMIUM
from tests.test_server import CHROME_UA, create_fixture_data_dir

NETWORK_RANGES = """\
# start,end,network_type,provider
3.0.0.0,3.0.255.255,DATACENTER,aws
5.9.0.0,5.9.255.255,DATACENTER,AS24940 Hetzner Online GmbH
10.0.0.0,10.0.0.255,VPN,mullvad
10.0.1.0,10.0.1.255,TOR,tor
2a01:4f8::,2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff,DATACENTER,AS24940 Hetzner Online GmbH
"""


@pytest.fixture
def data_dir(tmp_path: Path) -> Iterator[str]:
    reset_ip_list_checker_cache()
    yield create_fixture_data_dir(tmp_path / "upstream")
    reset_ip_list_checker_cache()


@pytest.fixture
def checker(tmp_path: Path, data_dir: str) -> NetworkTypeChecker:
    path = tmp_path / "network_ranges.csv"
    path.write_text(NETWORK_RANGES, encoding="utf-8")
    return NetworkTypeChecker.load(path, data_dir)


def options(
    checker: NetworkTypeChecker, data_dir: str, use_network_types: bool = True, abuse_listed_ip_weight: float = 0.45
) -> ExtendedDetectorOptions:
    return ExtendedDetectorOptions(
        server=ServerDetectorOptions(data_dir=data_dir),
        network_type_checker=checker,
        use_network_types=use_network_types,
        abuse_listed_ip_weight=abuse_listed_ip_weight,
    )


def test_classifies_network_types(checker: NetworkTypeChecker) -> None:
    assert checker.classify("3.0.0.1") == NetworkMatch(NetworkType.DATACENTER, "aws")
    assert checker.classify("::ffff:5.9.1.1") == NetworkMatch(NetworkType.DATACENTER, "AS24940 Hetzner Online GmbH")
    assert checker.classify("2a01:4f8::1") == NetworkMatch(NetworkType.DATACENTER, "AS24940 Hetzner Online GmbH")
    assert checker.classify("10.0.0.7") == NetworkMatch(NetworkType.VPN, "mullvad")
    assert checker.classify("10.0.1.7") == NetworkMatch(NetworkType.TOR, "tor")
    assert checker.classify("172.224.226.1") == NetworkMatch(NetworkType.ICLOUD_PRIVATE_RELAY, "GB")
    assert checker.classify("8.8.8.8") == NetworkMatch(NetworkType.RESIDENTIAL, None)
    assert checker.classify("2001:db8::1") == NetworkMatch(NetworkType.RESIDENTIAL, None)
    assert checker.classify("not-an-ip") is None


def test_rejects_overlapping_ranges(tmp_path: Path, data_dir: str) -> None:
    path = tmp_path / "overlapping.csv"
    path.write_text(NETWORK_RANGES + "3.0.1.0,3.0.1.255,VPN,x\n", encoding="utf-8")
    with pytest.raises(ValueError, match="overlapping"):
        NetworkTypeChecker.load(path, data_dir)


def test_uses_our_datacenter_list_instead_of_upstreams(checker: NetworkTypeChecker, data_dir: str) -> None:
    # 5.9.0.1 is only in our list; 3.1.0.1 only in upstream's fixture (3.0.0.0-3.1.255.255).
    ours = detect_request(
        ServerClientContext(client_ip="5.9.0.1", user_agent=CHROME_UA, accept_language="en"),
        options=options(checker, data_dir),
    )
    assert ours.network == NetworkMatch(NetworkType.DATACENTER, "AS24940 Hetzner Online GmbH")
    assert ours.result.context.is_datacenter_ip is True
    assert ours.result.context.datacenter_provider == "AS24940 Hetzner Online GmbH"
    assert {s.id for s in ours.result.signals if s.triggered} == {"datacenter-browser-mismatch"}

    not_ours = detect_request(
        ServerClientContext(client_ip="3.1.0.1", user_agent=CHROME_UA), options=options(checker, data_dir)
    )
    assert not_ours.result.context.is_datacenter_ip is False
    assert not_ours.result.context.datacenter_provider is None
    upstream = detect_request(
        ServerClientContext(client_ip="3.1.0.1", user_agent=CHROME_UA),
        options=options(checker, data_dir, use_network_types=False),
    )
    assert upstream.network is None
    assert upstream.result.context.datacenter_provider == "Amazon AWS"


def test_an_abuse_listing_alone_does_not_decide(checker: NetworkTypeChecker, data_dir: str) -> None:
    context = ServerClientContext(client_ip="198.51.100.10", user_agent=CHROME_UA, accept_language="en-US")
    ours = detect_request(context, options=options(checker, data_dir)).result
    abuse = next(s for s in ours.signals if s.id == "abuse-listed-ip")
    assert (abuse.triggered, abuse.weight) == (True, 0.45)
    assert ours.is_legit_client is True

    upstream = detect_request(context, options=options(checker, data_dir, abuse_listed_ip_weight=0.6)).result
    assert upstream.is_legit_client is False
    assert UPSTREAM_ABUSE_LISTED_IP_WEIGHT == 0.6

    with_another = detect_request(
        attr.evolve(context, accept_language=None), options=options(checker, data_dir)
    ).result
    assert with_another.is_legit_client is False


def test_flags_headless_chromium_end_to_end(checker: NetworkTypeChecker, data_dir: str) -> None:
    context = server_client_context_from_headers(HEADLESS_CHROMIUM, client_ip="8.8.8.8")
    extras = RequestExtras(http_version=HttpVersion.HTTP_2, is_secure=True)
    result = detect_request(context, extras, options(checker, data_dir)).result
    assert result.is_legit_client is False
    triggered = {s.id for s in result.signals if s.triggered}
    assert triggered == {"bot-user-agent", "automation-client-hints-brand", "missing-accept-language"}
    assert result.automation.kind == AutomationKind.BROWSER_AUTOMATION


def test_headless_brand_alone_attributes_automation(checker: NetworkTypeChecker, data_dir: str) -> None:
    # A headless browser with its User-Agent overridden still sends the HeadlessChrome brand.
    headers = {**HEADLESS_CHROMIUM, "user-agent": HEADED_CHROMIUM["user-agent"], "accept-language": "en-US"}
    context = server_client_context_from_headers(headers, client_ip="8.8.8.8")
    result = detect_request(context, RequestExtras(is_secure=True), options(checker, data_dir)).result
    assert detect_server_client(context).is_legit_client is True
    assert result.is_legit_client is False
    assert result.automation.is_automated is True
    assert result.automation.kind == AutomationKind.BROWSER_AUTOMATION
    assert "sec-ch-ua names an automation brand" in result.automation.evidence


def test_leaves_a_headed_browser_legit(checker: NetworkTypeChecker, data_dir: str) -> None:
    context = server_client_context_from_headers(HEADED_CHROMIUM, client_ip="8.8.8.8")
    extras = RequestExtras(http_version=HttpVersion.HTTP_2, is_secure=True)
    result = detect_request(context, extras, options(checker, data_dir)).result
    assert result.suspicion_score == 0
    assert result.is_legit_client is True
