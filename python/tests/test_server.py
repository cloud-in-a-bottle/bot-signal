import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import attr
import pytest

from bot_signal.automation import AutomationConfidence, AutomationKind
from bot_signal.server import tls
from bot_signal.server.analysis import (
    build_server_signals,
    is_client_hints_mismatch,
    is_client_hints_mobile_mismatch,
    is_client_language_mismatch,
    is_client_platform_mismatch,
    is_client_user_agent_mismatch,
    is_missing_browser_headers,
    is_scripting_user_agent,
)
from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.enrich import enrich_server_context
from bot_signal.server.ip_lists import (
    IpKind,
    ParsedIp,
    create_ip_list_checker,
    get_default_ip_data_dir,
    get_ip_list_checker,
    parse_ip,
    preload_ip_lists,
    reset_ip_list_checker_cache,
)
from bot_signal.server.scoring import (
    aggregate_server_suspicion_score,
    detect_server_client,
    detect_server_client_async,
    resolve_server_confidence,
)
from bot_signal.server.timezone import (
    get_timezone_offset_minutes,
    is_accept_language_geo_mismatch,
    is_datacenter_browser_mismatch,
    is_timezone_mismatch,
)
from bot_signal.server.tls import (
    KNOWN_SUSPICIOUS_TLS_FINGERPRINTS,
    TlsFingerprintEntry,
    TlsFingerprintType,
    UserAgentFamily,
    find_tls_fingerprint_entry,
    get_user_agent_family,
    is_browser_like_user_agent,
    is_known_suspicious_tls_fingerprint,
    is_missing_tls_fingerprint,
    is_tls_user_agent_mismatch,
    is_valid_ja3_hash,
    normalize_tls_fingerprint,
)
from bot_signal.server.types import (
    CrawlerVerificationStatus,
    ServerClientContext,
    ServerClientResult,
    ServerDetectorOptions,
    ServerSignal,
)
from bot_signal.user_agent import is_bot_user_agent

# Ported from test/server.test.ts: same inputs and expectations, test for test.

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
)
HEADLESS_UA = "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/140.0.0.0 Safari/537.36"
C = ServerClientContext
O = ServerDetectorOptions  # noqa: E741


def create_fixture_data_dir(directory: Path) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "abuse_ip_db_30d_ips.csv").write_text(
        "198.51.100.10\n203.0.113.20      # TH  AS23969   TOT Public Company Limited\n", encoding="utf-8"
    )
    (directory / "icloud_private_relay_ip_ranges.csv").write_text(
        " 172.224.226.0/27 , GB \n2a02:26f7:b000:4000::/64,US\nnot-a-cidr,ZZ\n192.0.2.0/not-a-prefix,ZZ\n"
        "192.0.2.0/33,ZZ\n2a02:26f7::/129,ZZ\n",
        encoding="utf-8",
    )
    (directory / "datacenter_ip_ranges.csv").write_text(
        "3.0.0.0,3.1.255.255,Amazon AWS,http://www.amazon.com/aws/\n"
        " 4.0.0.0 , 4.0.0.255 , Google Cloud , https://cloud.google.com/\n"
        "5.0.0.255,5.0.0.0,Reversed Range,https://example.com/\n"
        "6.0.0.0,2001:db8::1,Mixed Range,https://example.com/\n"
        "2001:db8::,2001:db8::ff,IPv6 Host,https://example.com/\n"
        "2001:db8::2,2001:db8::1,IPv6 Reversed,https://example.com/\n",
        encoding="utf-8",
    )
    return str(directory)


def create_sparse_data_dir(directory: Path, abuse: str = "", datacenter: str = "", icloud: str = "") -> str:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "abuse_ip_db_30d_ips.csv").write_text(abuse, encoding="utf-8")
    (directory / "datacenter_ip_ranges.csv").write_text(datacenter, encoding="utf-8")
    (directory / "icloud_private_relay_ip_ranges.csv").write_text(icloud, encoding="utf-8")
    return str(directory)


def signal(result: ServerClientResult | tuple[ServerSignal, ...], signal_id: str) -> ServerSignal:
    signals = result.signals if isinstance(result, ServerClientResult) else result
    return next(s for s in signals if s.id == signal_id)


@pytest.fixture
def data_dir(tmp_path: Path) -> Iterator[str]:
    reset_ip_list_checker_cache()
    yield create_fixture_data_dir(tmp_path / "data")
    reset_ip_list_checker_cache()


def install_known(monkeypatch: pytest.MonkeyPatch, *entries: TlsFingerprintEntry) -> None:
    monkeypatch.setattr(tls, "KNOWN_SUSPICIOUS_TLS_FINGERPRINTS", entries)


# --- ip list checker ---------------------------------------------------------------------------------------------


def test_detects_abuse_listed_ips(data_dir: str) -> None:
    checker = create_ip_list_checker(data_dir)
    assert checker.check("198.51.100.10").is_abuse_listed_ip is True
    assert checker.check("8.8.8.8").is_abuse_listed_ip is False


def test_parses_abuse_entries_with_trailing_annotations(data_dir: str) -> None:
    checker = create_ip_list_checker(data_dir)
    assert checker.check("203.0.113.20").is_abuse_listed_ip is True
    assert checker.stats.abuse_ip_count == 2


def test_detects_datacenter_ranges(data_dir: str) -> None:
    match = create_ip_list_checker(data_dir).check("3.0.0.1")
    assert match.is_datacenter_ip is True
    assert match.datacenter_provider == "Amazon AWS"


def test_trims_datacenter_csv_columns_and_ignores_reversed_ranges(data_dir: str) -> None:
    checker = create_ip_list_checker(data_dir)
    trimmed_match = checker.check("4.0.0.1")
    reversed_match = checker.check("5.0.0.100")
    assert trimmed_match.is_datacenter_ip is True
    assert trimmed_match.datacenter_provider == "Google Cloud"
    assert reversed_match.is_datacenter_ip is False
    assert checker.stats.datacenter_range_count == 3


def test_detects_ipv6_datacenter_ranges(data_dir: str) -> None:
    match = create_ip_list_checker(data_dir).check("2001:db8::42")
    assert match.is_datacenter_ip is True
    assert match.datacenter_provider == "IPv6 Host"


def test_detects_icloud_private_relay_ranges(data_dir: str) -> None:
    match = create_ip_list_checker(data_dir).check("172.224.226.1")
    assert match.is_icloud_private_relay is True
    assert match.icloud_relay_country == "GB"


def test_detects_ipv6_icloud_private_relay_ranges(data_dir: str) -> None:
    checker = create_ip_list_checker(data_dir)
    match = checker.check("2a02:26f7:b000:4000::1f3")
    assert match.is_icloud_private_relay is True
    assert match.icloud_relay_country == "US"
    assert checker.check("2a02:26f7:b000:4001::1").is_icloud_private_relay is False


def test_matches_ipv4_mapped_ipv6_addresses_against_ipv4_lists(data_dir: str) -> None:
    checker = create_ip_list_checker(data_dir)
    assert checker.check("::ffff:198.51.100.10").is_abuse_listed_ip is True
    assert checker.check("::ffff:3.0.0.1").is_datacenter_ip is True
    assert checker.check("::ffff:172.224.226.1").is_icloud_private_relay is True


def test_matches_nothing_for_invalid_input(data_dir: str) -> None:
    match = create_ip_list_checker(data_dir).check("not-an-ip")
    assert match.is_datacenter_ip is False
    assert match.is_abuse_listed_ip is False
    assert match.is_icloud_private_relay is False


def test_returns_cached_checkers_per_data_directory(data_dir: str, tmp_path: Path) -> None:
    first = get_ip_list_checker(data_dir)
    second = get_ip_list_checker(data_dir)
    other_dir = create_fixture_data_dir(tmp_path / "other")
    third = get_ip_list_checker(other_dir)
    assert second is first
    assert third is not first


def test_creates_a_cached_checker_from_the_default_data_directory(data_dir: str) -> None:
    reset_ip_list_checker_cache()
    checker = get_ip_list_checker()
    assert checker.stats.datacenter_range_count > 0


def test_preloads_list_data_into_the_shared_cache(data_dir: str) -> None:
    reset_ip_list_checker_cache()
    stats = preload_ip_lists(data_dir)
    assert stats.datacenter_range_count > 0
    # Subsequent access reuses the primed checker.
    assert get_ip_list_checker(data_dir).stats is stats


def test_sorts_descending_and_duplicate_ranges(tmp_path: Path) -> None:
    sorted_dir = create_sparse_data_dir(
        tmp_path / "sparse",
        datacenter="10.0.0.0,10.0.0.255,Ten\n9.0.0.0,9.0.0.255,Nine\n9.0.0.0,9.0.0.255,Nine Duplicate\n",
        icloud="2001:db8:2::/64,US\n2001:db8:1::/64,CA\n2001:db8:1::/64,CA\n",
    )
    checker = create_ip_list_checker(sorted_dir)
    assert checker.check("9.0.0.1").is_datacenter_ip is True
    assert checker.check("2001:db8:1::1").is_icloud_private_relay is True


def test_fails_when_list_data_is_missing(tmp_path: Path) -> None:
    # Upstream warns once and matches nothing; the port fails loudly instead.
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(FileNotFoundError):
        create_ip_list_checker(str(empty_dir))
    with pytest.raises(ValueError, match="no IP list data"):
        create_ip_list_checker(create_sparse_data_dir(tmp_path / "blank"))


def test_exposes_the_bundled_default_data_directory() -> None:
    assert "data" in get_default_ip_data_dir()


def test_fails_when_the_bundled_data_directory_is_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    # Upstream falls back to a package-relative path here; the port raises instead.
    monkeypatch.setattr(Path, "is_file", lambda self: False)
    with pytest.raises(FileNotFoundError):
        get_default_ip_data_dir()


# --- parse_ip ----------------------------------------------------------------------------------------------------

V4 = IpKind.IPV4
V6 = IpKind.IPV6


def test_parses_ipv4_addresses() -> None:
    assert parse_ip("192.168.1.1") == ParsedIp(V4, (192 << 24 | 168 << 16 | 1 << 8 | 1), "192.168.1.1")
    assert (parsed := parse_ip("0.0.0.0")) is not None and parsed.value == 0
    assert (parsed := parse_ip("255.255.255.255")) is not None and parsed.value == 0xFFFFFFFF


@pytest.mark.parametrize("address", ["256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.x", "", "not-an-ip"])
def test_rejects_malformed_ipv4_addresses(address: str) -> None:
    assert parse_ip(address) is None


def test_parses_ipv6_addresses_with_compression() -> None:
    assert parse_ip("::1") == ParsedIp(V6, 1, "0:0:0:0:0:0:0:1")
    assert (parsed := parse_ip("2a02:26f7::")) is not None and parsed.value == 0x2A02_26F7 << 96
    assert (parsed := parse_ip("2001:db8:0:0:0:0:0:1")) is not None and parsed.canonical == "2001:db8:0:0:0:0:0:1"
    assert (parsed := parse_ip("FE80::1%eth0")) is not None and parsed.canonical == "fe80:0:0:0:0:0:0:1"


def test_rejects_malformed_ipv6_addresses() -> None:
    for address in [
        ":::1",
        "2001:db8",
        "1:2:3:4:5:6:7:8:9",
        "2001:db8::fffff",
        "1:2:3:4:5:6:7:8::",
        "2001::db8::1",
        "::ffff:999.1.1.1",
        "2001:db8::gggg",
    ]:
        assert parse_ip(address) is None, address
    # Additional adversarial cases
    assert parse_ip("::ffff:0.0.0.0") == ParsedIp(V4, 0, "0.0.0.0")
    assert parse_ip("  192.168.1.1  ") == ParsedIp(V4, (192 << 24 | 168 << 16 | 1 << 8 | 1), "192.168.1.1")
    assert parse_ip("::1%eth0") == ParsedIp(V6, 1, "0:0:0:0:0:0:0:1")
    assert parse_ip("2001:db8::1:2:3:4:5:6:7") is None  # too many groups


def test_normalizes_ipv4_mapped_ipv6_to_ipv4() -> None:
    assert parse_ip("::ffff:198.51.100.10") == ParsedIp(V4, (198 << 24 | 51 << 16 | 100 << 8 | 10), "198.51.100.10")
    assert (parsed := parse_ip("::ffff:c633:640a")) is not None and parsed.canonical == "198.51.100.10"


# --- detect_server_client with IP lists --------------------------------------------------------------------------


def test_flags_abuse_listed_ips(data_dir: str) -> None:
    result = asyncio.run(
        detect_server_client_async(C(client_ip="198.51.100.10", user_agent=CHROME_UA), O(data_dir=data_dir))
    )
    assert signal(result, "abuse-listed-ip").triggered is True
    assert result.is_legit_client is False


def test_flags_datacenter_ips_with_browser_user_agents(data_dir: str) -> None:
    context = C(client_ip="3.0.0.1", user_agent=CHROME_UA)
    result = asyncio.run(detect_server_client_async(context, O(data_dir=data_dir)))
    assert result.context.is_datacenter_ip is True
    assert signal(result, "datacenter-browser-mismatch").triggered is True


# --- detect_server_client sync -----------------------------------------------------------------------------------


def test_does_not_block_on_a_lone_timezone_mismatch() -> None:
    result = detect_server_client(
        C(
            ip_timezone="America/New_York",
            client_timezone="Europe/Berlin",
            user_agent=CHROME_UA,
            accept_language="en-US,en;q=0.9",
            ip_country="US",
        )
    )
    assert signal(result, "timezone-mismatch").triggered is True
    assert result.confidence == ConfidenceLevel.HIGH
    # Strong but sub-threshold on its own.
    assert result.suspicion_score == pytest.approx(0.45)
    assert result.is_legit_client is True


def test_blocks_a_timezone_mismatch_that_stacks_with_another_signal() -> None:
    result = detect_server_client(
        C(
            ip_timezone="America/New_York",
            client_timezone="Europe/Berlin",
            user_agent=CHROME_UA,
            is_datacenter_ip=True,
            accept_language="en-US,en;q=0.9",
            ip_country="US",
        )
    )
    assert result.suspicion_score >= 0.5
    assert result.is_legit_client is False


def test_keeps_clean_requests_legit_and_honors_custom_thresholds() -> None:
    clean = detect_server_client(C(user_agent=CHROME_UA))
    strict = detect_server_client(C(accept_language="en-GB,en;q=0.9", ip_country="US"), O(score_threshold=0.1))
    assert clean.suspicion_score == 0
    assert clean.confidence == ConfidenceLevel.LOW
    assert clean.is_legit_client is True
    assert clean.automation.is_automated is False
    assert clean.automation.kind == AutomationKind.UNKNOWN
    assert clean.automation.alternatives == ()
    assert strict.is_legit_client is False


@pytest.mark.parametrize(
    ("user_agent", "kind"),
    [
        ("curl/8.10.0", AutomationKind.CURL),
        ("python-requests/2.32", AutomationKind.PYTHON),
        ("Go-http-client/2.0", AutomationKind.GO),
        ("okhttp/4.12", AutomationKind.JAVA),
    ],
)
def test_blocks_and_attributes_scripting_ua(user_agent: str, kind: AutomationKind) -> None:
    result = detect_server_client(C(user_agent=user_agent))
    assert result.is_legit_client is False
    assert result.automation.kind == kind
    assert result.automation.confidence == AutomationConfidence.MEDIUM
    assert signal(result, "scripting-user-agent").triggered is True


def test_preserves_exact_attribution_below_a_lenient_enforcement_threshold() -> None:
    result = detect_server_client(C(user_agent="curl/8.10.0"), O(score_threshold=0.8))
    assert result.suspicion_score == 0.75
    assert result.is_legit_client is True
    assert result.automation.is_automated is True
    assert result.automation.kind == AutomationKind.CURL
    assert result.automation.confidence == AutomationConfidence.MEDIUM


def test_keeps_custom_tls_risk_separate_below_a_lenient_enforcement_threshold() -> None:
    result = detect_server_client(
        C(tls_fingerprint="custom-prefix-extra"),
        O(suspicious_tls_fingerprints=("custom-prefix",), score_threshold=0.8),
    )
    assert result.is_legit_client is True
    assert result.automation.is_automated is False
    assert result.automation.kind == AutomationKind.UNKNOWN
    assert result.automation.evidence == ()


def test_does_not_infer_a_scripting_family_from_tls_with_a_browser_ua() -> None:
    result = detect_server_client(C(user_agent=CHROME_UA, tls_fingerprint="e7d705a3286e19ea42f587b344ee6865"))
    assert result.automation.kind == AutomationKind.UNKNOWN


def test_uses_the_scripting_ua_as_identity_and_tls_only_as_corroboration(monkeypatch: pytest.MonkeyPatch) -> None:
    curl_tls = "b2114619bfb604579bbb31b673619900"
    conflict = detect_server_client(
        C(user_agent="python-requests/2.32", tls_fingerprint="e7d705a3286e19ea42f587b344ee6865")
    )
    assert conflict.automation.kind == AutomationKind.PYTHON
    assert conflict.automation.confidence == AutomationConfidence.MEDIUM
    assert conflict.automation.alternatives == ()
    assert conflict.automation.evidence == ("User-Agent claims python",)
    install_known(
        monkeypatch,
        TlsFingerprintEntry(
            id="test-curl",
            label="Test-only curl fixture",
            hash=curl_tls,
            families=(UserAgentFamily.CURL, UserAgentFamily.SCRIPTING),
            confidence=ConfidenceLevel.MEDIUM,
        ),
    )
    agreement = detect_server_client(C(user_agent="curl/8.10.0", tls_fingerprint=curl_tls))
    assert agreement.automation.kind == AutomationKind.CURL
    assert agreement.automation.alternatives == ()
    assert "TLS fingerprint is compatible with curl" in agreement.automation.evidence


def test_keeps_custom_suspicious_tls_as_risk_rather_than_identity() -> None:
    options = O(suspicious_tls_fingerprints=("custom-prefix",))
    result = detect_server_client(C(tls_fingerprint="custom-prefix-extra"), options)
    assert result.automation.kind == AutomationKind.UNKNOWN
    assert result.automation.evidence == ()

    browser = detect_server_client(C(user_agent=CHROME_UA, tls_fingerprint="custom-prefix-extra"), options)
    assert signal(browser, "known-suspicious-tls").triggered is True
    assert signal(browser, "tls-user-agent-mismatch").triggered is False
    assert browser.suspicion_score == pytest.approx(0.55)


def test_does_not_turn_a_client_hints_mismatch_into_framework_attribution() -> None:
    result = detect_server_client(C(user_agent=CHROME_UA, sec_ch_ua='"Chromium";v="149", "Google Chrome";v="149"'))
    assert result.is_legit_client is False
    assert result.automation.kind == AutomationKind.UNKNOWN
    assert result.automation.alternatives == ()
    assert result.context.sec_ch_ua is not None and "Chromium" in result.context.sec_ch_ua


def test_uses_unknown_when_no_family_fingerprint_is_available() -> None:
    result = detect_server_client(C(is_abuse_listed_ip=True))
    assert result.automation.kind == AutomationKind.UNKNOWN
    assert len(result.automation.evidence) == 0


def test_does_not_turn_ip_reputation_into_browser_framework_attribution() -> None:
    result = detect_server_client(C(user_agent=CHROME_UA, is_abuse_listed_ip=True))
    assert result.is_legit_client is False
    assert result.automation.is_automated is False
    assert result.automation.kind == AutomationKind.UNKNOWN
    assert result.automation.alternatives == ()


# --- request fingerprint helpers ---------------------------------------------------------------------------------


def test_recognizes_scripting_and_ordinary_browser_user_agents() -> None:
    assert is_scripting_user_agent("curl/8.10.0") is True
    assert is_scripting_user_agent(CHROME_UA) is False
    assert is_scripting_user_agent(None) is False
    assert is_scripting_user_agent("MyHTTPXBrowser/1.0") is False
    assert is_scripting_user_agent("okhttpish/4.0") is False
    assert is_scripting_user_agent("JavaScript/1.0") is False


def test_detects_conflicting_chromium_client_hints_only_when_comparable() -> None:
    assert is_client_hints_mismatch(None, '"Chromium";v="149"') is False
    assert is_client_hints_mismatch(CHROME_UA, None) is False
    assert is_client_hints_mismatch("Mozilla/5.0 Firefox/128.0", '"Chromium";v="149"') is False
    assert is_client_hints_mismatch(CHROME_UA, '"Not A Brand";v="99"') is False
    assert is_client_hints_mismatch(CHROME_UA, '"Chromium";v="121"') is False
    assert is_client_hints_mismatch(CHROME_UA, '"Chromium";v="149"') is True
    assert is_client_hints_mismatch(CHROME_UA, '"Chromium";v="121", "Google Chrome";v="149"') is True


def test_compares_http_and_browser_reported_user_agents() -> None:
    assert is_client_user_agent_mismatch(None, CHROME_UA) is False
    assert is_client_user_agent_mismatch("", CHROME_UA) is False
    assert is_client_user_agent_mismatch("   ", CHROME_UA) is False
    assert is_client_user_agent_mismatch(CHROME_UA, None) is False
    assert is_client_user_agent_mismatch(CHROME_UA, "   ") is False
    assert is_client_user_agent_mismatch(f" {CHROME_UA} ", CHROME_UA) is False
    assert is_client_user_agent_mismatch(CHROME_UA, "different-agent") is True


def test_flags_conservative_bot_and_automation_user_agent_tokens() -> None:
    assert is_bot_user_agent(None) is False
    assert is_bot_user_agent(CHROME_UA) is False
    assert is_bot_user_agent("Lightpanda/1.0") is True
    assert is_bot_user_agent("MyLightpanda/1.0") is False
    assert is_bot_user_agent("Mozilla/5.0 Googlebot/2.1") is True
    assert is_bot_user_agent("Mozilla/5.0 Selenium/4.0") is True
    assert is_bot_user_agent("Mozilla/5.0 HeadlessChrome/140.0.0.0") is True
    assert is_bot_user_agent("AdsBot-Google (+http://www.google.com/adsbot.html)") is True
    assert is_bot_user_agent("Google-InspectionTool/1.0") is True
    assert is_bot_user_agent("GoogleOther") is True
    assert is_bot_user_agent("Wget/1.21.4") is True
    assert is_bot_user_agent("Mozilla/5.0 NotGooglebot/1.0") is False
    assert is_bot_user_agent("Mozilla/5.0 MySelenium/4.0") is False

    googlebot = detect_server_client(C(user_agent="Mozilla/5.0 Googlebot/2.1"))
    assert googlebot.is_legit_client is False
    assert googlebot.automation.is_automated is True
    assert googlebot.automation.kind == AutomationKind.UNKNOWN
    assert googlebot.automation.confidence == AutomationConfidence.HIGH
    assert signal(googlebot, "bot-user-agent").triggered is True

    assert detect_server_client(C(user_agent="Mozilla/5.0 Selenium/4.0")).automation.kind == AutomationKind.SELENIUM

    lightpanda = detect_server_client(C(user_agent="Lightpanda/1.0"))
    assert lightpanda.is_legit_client is False
    assert lightpanda.automation.is_automated is True
    assert lightpanda.automation.kind == AutomationKind.LIGHTPANDA
    assert lightpanda.automation.confidence == AutomationConfidence.HIGH
    assert lightpanda.automation.evidence == ("User-Agent claims lightpanda",)
    assert signal(lightpanda, "bot-user-agent").triggered is True

    wget = detect_server_client(C(user_agent="Wget/1.21.4"))
    assert wget.is_legit_client is False
    assert (wget.automation.is_automated, wget.automation.kind) == (True, AutomationKind.UNKNOWN)
    assert wget.automation.confidence == AutomationConfidence.HIGH

    headless = detect_server_client(C(user_agent=HEADLESS_UA))
    assert headless.is_legit_client is False
    assert headless.automation.is_automated is True
    assert headless.automation.kind == AutomationKind.BROWSER_AUTOMATION
    assert headless.automation.confidence == AutomationConfidence.HIGH


def test_scores_only_conclusive_trusted_edge_crawler_spoofing_verdicts() -> None:
    for status in (None, CrawlerVerificationStatus.UNVERIFIED):
        result = detect_server_client(C(crawler_verification_status=status))
        assert signal(result, "crawler-identity-spoofed").triggered is False
        assert result.is_legit_client is True
        assert result.context.crawler_verification_status == status

    verified = detect_server_client(C(crawler_verification_status=CrawlerVerificationStatus.VERIFIED))
    assert verified.is_legit_client is True
    assert verified.suspicion_score == 0
    assert verified.automation.is_automated is True
    assert verified.automation.kind == AutomationKind.UNKNOWN
    assert verified.automation.confidence == AutomationConfidence.HIGH
    assert verified.automation.evidence == ("Trusted edge verified an automated crawler identity",)
    assert verified.context.crawler_verification_status == CrawlerVerificationStatus.VERIFIED

    verified_googlebot = detect_server_client(
        C(crawler_verification_status=CrawlerVerificationStatus.VERIFIED, user_agent="Mozilla/5.0 Googlebot/2.1")
    )
    assert verified_googlebot.automation.is_automated is True
    assert verified_googlebot.automation.kind == AutomationKind.UNKNOWN
    assert verified_googlebot.automation.confidence == AutomationConfidence.HIGH
    assert {"User-Agent claims crawler", "Trusted edge verified an automated crawler identity"} <= set(
        verified_googlebot.automation.evidence
    )

    verified_curl = detect_server_client(
        C(crawler_verification_status=CrawlerVerificationStatus.VERIFIED, user_agent="curl/8.0.1")
    )
    assert verified_curl.automation.kind == AutomationKind.CURL
    assert verified_curl.automation.confidence == AutomationConfidence.HIGH
    assert {"User-Agent claims curl", "Trusted edge verified an automated crawler identity"} <= set(
        verified_curl.automation.evidence
    )

    spoofed = detect_server_client(C(crawler_verification_status=CrawlerVerificationStatus.SPOOFED))
    assert spoofed.is_legit_client is False
    assert spoofed.confidence == ConfidenceLevel.HIGH
    assert spoofed.automation.is_automated is True
    assert spoofed.automation.kind == AutomationKind.UNKNOWN
    assert spoofed.automation.confidence == AutomationConfidence.HIGH
    assert spoofed.context.crawler_verification_status == CrawlerVerificationStatus.SPOOFED
    spoofed_signal = signal(spoofed, "crawler-identity-spoofed")
    assert (spoofed_signal.triggered, spoofed_signal.weight, spoofed_signal.confidence) == (
        True,
        0.95,
        ConfidenceLevel.HIGH,
    )

    spoofed_selenium = detect_server_client(
        C(crawler_verification_status=CrawlerVerificationStatus.SPOOFED, user_agent="Mozilla/5.0 Selenium/4.0")
    )
    assert spoofed_selenium.automation.kind == AutomationKind.SELENIUM
    assert spoofed_selenium.automation.confidence == AutomationConfidence.HIGH
    assert {"User-Agent claims selenium", "Trusted edge conclusively rejected the claimed crawler identity"} <= set(
        spoofed_selenium.automation.evidence
    )


def test_compares_accept_language_with_navigator_language_values() -> None:
    assert is_client_language_mismatch(None, "en-US", ("en-US",)) is False
    assert is_client_language_mismatch("en-US", None, None) is False
    assert is_client_language_mismatch("en-US", "en-US", ("en-US", "en")) is False
    assert is_client_language_mismatch("en-US", "sv-SE", ("en-US",)) is True
    assert is_client_language_mismatch("en-US", None, ("sv-SE",)) is True
    assert is_client_language_mismatch("en-US", None, ("en-US",)) is False
    assert is_client_language_mismatch("en-US;q=0, sv-SE;q=0.7", "sv-SE", ("sv-SE",)) is False
    assert is_client_language_mismatch("en-US;q=0.2, sv-SE;q=1", "sv-SE", ("sv-SE", "en-US")) is False
    assert is_client_language_mismatch("*;q=1, sv-SE;q=0.8", "sv-SE", ("sv-SE",)) is False
    assert is_client_language_mismatch("*;q=1, sv-SE;q=0.8", "en-US", ("en-US",)) is False
    assert is_client_language_mismatch("*;q=0.2, sv-SE;q=0.8", "en-US", ("en-US",)) is True
    assert is_client_language_mismatch("en-US;q=0.000", "en-US", ("en-US",)) is False
    assert is_client_language_mismatch(" ;q=0", "en-US", ("en-US",)) is False
    assert is_client_language_mismatch("en-US;q=bogus", "en-US", ("en-US",)) is False


@pytest.mark.parametrize(
    ("user_agent", "platform"),
    [
        ("Mozilla/5.0 (Linux; Android 14)", "Linux armv8l"),
        ("Mozilla/5.0 (X11; CrOS x86_64)", "CrOS x86_64"),
        (CHROME_UA, "Win32"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)", "iPhone"),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)", "MacIntel"),
        ("Mozilla/5.0 (X11; Linux x86_64)", "Linux x86_64"),
    ],
)
def test_accepts_compatible_client_platform(user_agent: str, platform: str) -> None:
    assert is_client_platform_mismatch(user_agent, platform, None) is False


def test_compares_js_and_client_hints_platform_claims_with_the_ua() -> None:
    assert is_client_platform_mismatch(None, "Win32", '"Windows"') is False
    assert is_client_platform_mismatch("custom-agent", "Win32", '"Windows"') is False
    assert is_client_platform_mismatch(CHROME_UA, None, None) is False
    assert is_client_platform_mismatch(CHROME_UA, "Linux", None) is True
    assert is_client_platform_mismatch(CHROME_UA, None, '"Linux"') is True
    assert is_client_platform_mismatch(CHROME_UA, "unknown", '"Windows"') is False
    assert is_client_platform_mismatch(CHROME_UA, "Win32", '"unknown"') is False
    assert is_client_platform_mismatch(CHROME_UA, "Darwin", '"Windows"') is False
    assert is_client_platform_mismatch(CHROME_UA, "", None) is False
    assert is_client_platform_mismatch(CHROME_UA, None, "") is False
    assert is_client_platform_mismatch(CHROME_UA, " Win32 ", ' "Windows" ') is False
    assert is_client_platform_mismatch("Mozilla/5.0 (Linux; Android 14)", "Android", None) is False
    assert is_client_platform_mismatch("Mozilla/5.0 (X11; CrOS x86_64)", "Chrome OS", None) is False
    assert is_client_platform_mismatch("Mozilla/5.0 (X11; CrOS x86_64)", "Linux x86_64", None) is False
    assert is_client_platform_mismatch("Mozilla/5.0 (X11; CrOS x86_64)", None, '"Linux"') is True
    assert is_client_platform_mismatch("Mozilla/5.0 (iPad; CPU OS 17_0)", "iOS", None) is False
    assert is_client_platform_mismatch("Mozilla/5.0 (iPad; CPU OS 17_0)", "MacIntel", None) is False
    assert is_client_platform_mismatch("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)", "macOS", None) is False


def test_compares_sec_ch_ua_mobile_with_the_user_agent() -> None:
    assert is_client_hints_mobile_mismatch(None, "?0") is False
    assert is_client_hints_mobile_mismatch(CHROME_UA, None) is False
    assert is_client_hints_mobile_mismatch(CHROME_UA, "invalid") is False
    assert is_client_hints_mobile_mismatch(CHROME_UA, "?0") is False
    assert is_client_hints_mobile_mismatch(CHROME_UA, " ?1 ") is True
    assert is_client_hints_mobile_mismatch("Mozilla/5.0 (Linux; Android 14) Chrome/121 Mobile", "?1") is False
    assert is_client_hints_mobile_mismatch("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile", "?0") is True
    assert is_client_hints_mobile_mismatch("Mozilla/5.0 (Linux; Android 14) Chrome/121 Safari/537.36", "?0") is False


def test_scores_and_preserves_cross_layer_request_claims() -> None:
    result = detect_server_client(
        C(
            user_agent=CHROME_UA,
            client_user_agent="different-agent",
            accept_language="en-US,en;q=0.9",
            client_language="sv-SE",
            client_languages=("sv-SE",),
            client_platform="Linux x86_64",
            sec_ch_ua_platform='"Linux"',
            sec_ch_ua_mobile="?1",
        )
    )
    assert result.is_legit_client is False
    for signal_id in (
        "client-user-agent-mismatch",
        "client-language-mismatch",
        "client-platform-mismatch",
        "client-hints-mobile-mismatch",
    ):
        assert signal(result, signal_id).triggered is True
    assert result.context.client_user_agent == "different-agent"
    assert result.context.client_language == "sv-SE"
    assert result.context.client_languages == ("sv-SE",)
    assert result.context.client_platform == "Linux x86_64"
    assert result.context.sec_ch_ua_platform == '"Linux"'
    assert result.context.sec_ch_ua_mobile == "?1"


def test_optionally_requires_all_fetch_metadata_headers_for_browser_uas() -> None:
    complete = C(
        user_agent=CHROME_UA,
        accept_language="en-US,en;q=0.9",
        tls_fingerprint_type=TlsFingerprintType.JA4,
        sec_fetch_site="none",
        sec_fetch_mode="navigate",
        sec_fetch_dest="document",
    )
    assert is_missing_browser_headers(complete, False) is False
    assert is_missing_browser_headers(C(user_agent="curl/8.0"), True) is False
    assert is_missing_browser_headers(C(user_agent=CHROME_UA), True) is True
    assert is_missing_browser_headers(complete, True) is False
    context = detect_server_client(complete).context
    assert (context.sec_fetch_site, context.sec_fetch_mode, context.sec_fetch_dest) == ("none", "navigate", "document")
    assert context.accept_language == "en-US,en;q=0.9"
    assert context.tls_fingerprint_type == TlsFingerprintType.JA4
    assert is_missing_browser_headers(attr.evolve(complete, sec_fetch_site=None), True) is True
    assert is_missing_browser_headers(attr.evolve(complete, sec_fetch_mode=None), True) is True
    assert is_missing_browser_headers(attr.evolve(complete, sec_fetch_dest=None), True) is True


# --- server scoring helpers --------------------------------------------------------------------------------------

MEDIUM_SIGNAL = ServerSignal("medium", "medium", True, 0.4, ConfidenceLevel.MEDIUM, 0.4)
HIGH_SIGNAL = ServerSignal("high", "high", True, 0.2, ConfidenceLevel.HIGH, 0.2)


def test_aggregates_empty_and_triggered_signal_sets() -> None:
    assert aggregate_server_suspicion_score(()) == 0
    untriggered = ServerSignal("medium", "medium", False, 0.4, ConfidenceLevel.MEDIUM, 0)
    assert aggregate_server_suspicion_score((untriggered,)) == 0
    assert aggregate_server_suspicion_score((MEDIUM_SIGNAL, HIGH_SIGNAL)) == pytest.approx(0.52)


def test_resolves_low_medium_and_high_confidence_verdicts() -> None:
    assert resolve_server_confidence((), 0) == ConfidenceLevel.LOW
    assert resolve_server_confidence((MEDIUM_SIGNAL,), 0.4) == ConfidenceLevel.MEDIUM
    assert resolve_server_confidence((), 0.72) == ConfidenceLevel.HIGH
    assert resolve_server_confidence((HIGH_SIGNAL,), 0.2) == ConfidenceLevel.HIGH


def test_builds_descriptions_and_confidences_for_custom_tls_matches() -> None:
    signals = build_server_signals(
        C(tls_fingerprint="custom-prefix-extra", user_agent=CHROME_UA),
        O(suspicious_tls_fingerprints=("custom-prefix",)),
    )
    known = signal(signals, "known-suspicious-tls")
    assert known.triggered is True
    assert known.confidence == ConfidenceLevel.HIGH
    assert known.description == "TLS fingerprint matches Custom suspicious TLS fingerprint"


def test_scores_caller_supplied_family_labelled_tls_entries() -> None:
    fingerprint = "e7d705a3286e19ea42f587b344ee6865"
    entry = TlsFingerprintEntry(
        id="trusted-curl-ja3",
        label="Trusted curl JA3",
        hash=fingerprint,
        families=(UserAgentFamily.CURL,),
        confidence=ConfidenceLevel.LOW,
    )
    result = detect_server_client(
        C(tls_fingerprint=fingerprint, user_agent=CHROME_UA), O(suspicious_tls_fingerprint_entries=(entry,))
    )
    for signal_id in ("known-suspicious-tls", "tls-user-agent-mismatch"):
        assert (signal(result, signal_id).triggered, signal(result, signal_id).confidence) == (
            True,
            ConfidenceLevel.LOW,
        )


def test_uses_a_general_scripting_tls_family_as_attribution_corroboration() -> None:
    fingerprint = "e7d705a3286e19ea42f587b344ee6865"
    entry = TlsFingerprintEntry(
        id="trusted-scripting-ja3",
        label="Trusted scripting JA3",
        hash=fingerprint,
        families=(UserAgentFamily.SCRIPTING,),
        confidence=ConfidenceLevel.HIGH,
    )
    result = detect_server_client(
        C(tls_fingerprint=fingerprint, user_agent="curl/8.0.1"), O(suspicious_tls_fingerprint_entries=(entry,))
    )
    assert "TLS fingerprint is compatible with curl" in result.automation.evidence


def test_corroborates_headless_chrome_attribution_with_a_structured_ja4_entry() -> None:
    entry = TlsFingerprintEntry(
        id="trusted-headless-ja4",
        label="Trusted headless JA4",
        fingerprint_type=TlsFingerprintType.JA4,
        prefix="t13d1516h2_",
        families=(UserAgentFamily.CHROME_HEADLESS,),
        confidence=ConfidenceLevel.HIGH,
    )
    result = detect_server_client(
        C(tls_fingerprint="t13d1516h2_headless", tls_fingerprint_type=TlsFingerprintType.JA4, user_agent=HEADLESS_UA),
        O(suspicious_tls_fingerprint_entries=(entry,)),
    )
    assert result.automation.kind == AutomationKind.BROWSER_AUTOMATION
    assert {"User-Agent claims browser-automation", "TLS fingerprint is compatible with chrome-headless"} <= set(
        result.automation.evidence
    )
    assert result.automation.alternatives == (
        AutomationKind.PATCHRIGHT,
        AutomationKind.PLAYWRIGHT,
        AutomationKind.PUPPETEER,
        AutomationKind.SELENIUM,
    )


# --- TLS helpers -------------------------------------------------------------------------------------------------

TOR_HASH = "e7d705a3286e19ea42f587b344ee6865"


def test_normalizes_and_classifies_user_agents() -> None:
    assert normalize_tls_fingerprint(f" {TOR_HASH.upper()} ") == TOR_HASH
    expected = {
        None: UserAgentFamily.UNKNOWN,
        "curl/8.0.1": UserAgentFamily.CURL,
        "python-requests/2.31.0": UserAgentFamily.PYTHON,
        "HeadlessChrome/121.0.0.0": UserAgentFamily.CHROME_HEADLESS,
        "Edg/121.0.0.0": UserAgentFamily.EDGE,
        CHROME_UA: UserAgentFamily.CHROME,
        "Firefox/128.0": UserAgentFamily.FIREFOX,
        "Version/17.0 Safari/605.1.15": UserAgentFamily.SAFARI,
        "Go-http-client/2.0": UserAgentFamily.GO,
        "okhttp/4.12.0": UserAgentFamily.JAVA,
        "Java-http-client/17.0.13": UserAgentFamily.JAVA,
        "Java/1.8.0_202": UserAgentFamily.JAVA,
        "Java-http-client/17evil": UserAgentFamily.UNKNOWN,
        "unknown-client": UserAgentFamily.UNKNOWN,
    }
    for user_agent, family in expected.items():
        assert get_user_agent_family(user_agent) == family, user_agent
    assert is_browser_like_user_agent(CHROME_UA) is True
    assert is_browser_like_user_agent("curl/8.0.1") is False


def test_finds_known_custom_and_absent_tls_fingerprint_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as patch:
        install_known(
            patch,
            TlsFingerprintEntry(
                id="test-known-hash",
                label="Test-only known hash",
                hash=TOR_HASH,
                families=(UserAgentFamily.SCRIPTING,),
                confidence=ConfidenceLevel.MEDIUM,
            ),
        )
        assert (entry := find_tls_fingerprint_entry(TOR_HASH)) is not None and entry.id == "test-known-hash"
        assert is_known_suspicious_tls_fingerprint(TOR_HASH) is True
        assert find_tls_fingerprint_entry(TOR_HASH, (), TlsFingerprintType.JA4) is None
        assert is_known_suspicious_tls_fingerprint(TOR_HASH, (), TlsFingerprintType.JA4) is False
    assert (entry := find_tls_fingerprint_entry("custom-hash-extra", ("custom-hash",))) is not None
    assert entry.id == "custom"
    assert find_tls_fingerprint_entry("anything", ("",)) is None
    assert find_tls_fingerprint_entry("anything", ("   ",)) is None
    assert find_tls_fingerprint_entry("missing") is None
    assert is_known_suspicious_tls_fingerprint(None) is False
    entry = find_tls_fingerprint_entry("custom-ja4-extra", ("custom-ja4",), TlsFingerprintType.JA4)
    assert entry is not None and entry.id == "custom"


def test_matches_known_tls_fingerprint_prefixes(monkeypatch: pytest.MonkeyPatch) -> None:
    install_known(
        monkeypatch,
        TlsFingerprintEntry(
            id="raw-ja3-prefix",
            label="Raw JA3 prefix",
            prefix="771,",
            families=(UserAgentFamily.SCRIPTING,),
            confidence=ConfidenceLevel.MEDIUM,
        ),
    )
    assert (entry := find_tls_fingerprint_entry("771,4865-4866")) is not None and entry.id == "raw-ja3-prefix"


def test_matches_caller_supplied_family_labelled_ja4_entries() -> None:
    entry = TlsFingerprintEntry(
        id="custom",
        label="Trusted curl JA4",
        fingerprint_type=TlsFingerprintType.JA4,
        prefix="t13d1516h2_",
        families=(UserAgentFamily.CURL,),
        confidence=ConfidenceLevel.HIGH,
    )
    assert find_tls_fingerprint_entry("t13d1516h2_example", (), TlsFingerprintType.JA4, (entry,)) is entry
    assert is_known_suspicious_tls_fingerprint("t13d1516h2_example", (), TlsFingerprintType.JA4, (entry,)) is True
    assert is_tls_user_agent_mismatch("t13d1516h2_example", CHROME_UA, (), TlsFingerprintType.JA4, (entry,)) is True


def test_ignores_blank_hashes_and_prefixes_in_structured_entries() -> None:
    blank_entries = (
        TlsFingerprintEntry(
            id="blank-hash",
            label="Blank hash",
            hash="   ",
            families=(UserAgentFamily.SCRIPTING,),
            confidence=ConfidenceLevel.LOW,
        ),
        TlsFingerprintEntry(
            id="blank-prefix",
            label="Blank prefix",
            prefix="   ",
            families=(UserAgentFamily.SCRIPTING,),
            confidence=ConfidenceLevel.LOW,
        ),
    )
    assert find_tls_fingerprint_entry("any-real-fingerprint", (), TlsFingerprintType.JA3, blank_entries) is None


def test_detects_and_ignores_tls_user_agent_mismatches_appropriately(monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as patch:
        install_known(
            patch,
            TlsFingerprintEntry(
                id="test-scripting",
                label="Test-only scripting fingerprint",
                hash=TOR_HASH,
                families=(UserAgentFamily.SCRIPTING,),
                confidence=ConfidenceLevel.MEDIUM,
            ),
        )
        assert is_tls_user_agent_mismatch(None, CHROME_UA) is False
        assert is_tls_user_agent_mismatch(TOR_HASH, None) is False
        assert is_tls_user_agent_mismatch("missing", CHROME_UA) is False
        assert is_tls_user_agent_mismatch(TOR_HASH, "unknown-client") is False
        assert is_tls_user_agent_mismatch(TOR_HASH, CHROME_UA) is True
        assert is_tls_user_agent_mismatch(TOR_HASH, CHROME_UA, (), TlsFingerprintType.JA4) is False
        assert is_tls_user_agent_mismatch(TOR_HASH, "curl/8.0.1") is False
    assert is_tls_user_agent_mismatch("custom-value", CHROME_UA, ("custom-value",)) is False


def test_detects_missing_tls_fingerprints_only_when_required_for_browser_uas() -> None:
    assert is_missing_tls_fingerprint(None, CHROME_UA, False) is False
    assert is_missing_tls_fingerprint("abc", CHROME_UA, True) is False
    assert is_missing_tls_fingerprint(None, "curl/8.0.1", True) is False
    assert is_missing_tls_fingerprint(None, CHROME_UA, True) is True


def test_validates_ja3_hash_format() -> None:
    assert is_valid_ja3_hash(TOR_HASH) is True
    assert is_valid_ja3_hash(f" {TOR_HASH.upper()} ") is True
    assert is_valid_ja3_hash("3b5074b1b5d032e5620f6fbd716347afd") is False  # 33 chars
    assert is_valid_ja3_hash("b2114619") is False  # too short
    assert is_valid_ja3_hash("771,4865-4866-4867") is False  # raw JA3 string
    assert is_valid_ja3_hash("g2114619bfb604579bbb31b673619900") is False  # non-hex


def test_ships_only_well_formed_hash_prefix_fingerprint_entries() -> None:
    for entry in KNOWN_SUSPICIOUS_TLS_FINGERPRINTS:
        has_valid_hash = entry.hash is not None and is_valid_ja3_hash(entry.hash)
        has_prefix = entry.prefix is not None and len(entry.prefix) > 0
        assert has_valid_hash or has_prefix, f"entry {entry.id} must have a 32-hex hash or a prefix"
    assert KNOWN_SUSPICIOUS_TLS_FINGERPRINTS == ()


# --- timezone helpers --------------------------------------------------------------------------------------------


def test_parses_utc_signed_and_invalid_timezone_offsets() -> None:
    assert get_timezone_offset_minutes("UTC") == 0
    assert get_timezone_offset_minutes("Asia/Kathmandu", datetime(2026, 1, 1, tzinfo=UTC)) == 345
    assert get_timezone_offset_minutes("Not/AZone") is None


# Upstream's "handles formatter output without numeric offsets" mocks Intl.DateTimeFormat's output; the port reads
# offsets from zoneinfo, which has no such output to parse.


def test_handles_timezone_mismatch_false_paths() -> None:
    assert is_timezone_mismatch(None, "UTC") is False
    assert is_timezone_mismatch("UTC", None) is False
    assert is_timezone_mismatch("UTC", "UTC") is False
    assert is_timezone_mismatch("Not/AZone", "UTC") is False
    assert is_timezone_mismatch("UTC", "Not/AZone") is False
    assert is_timezone_mismatch("UTC", "Europe/Berlin", 120) is False


def test_checks_datacenter_browser_mismatch_inputs() -> None:
    assert is_datacenter_browser_mismatch(False, CHROME_UA) is False
    assert is_datacenter_browser_mismatch(True, None) is False
    assert is_datacenter_browser_mismatch(True, "curl/8.0.1") is False
    assert is_datacenter_browser_mismatch(True, CHROME_UA) is True


# --- is_accept_language_geo_mismatch -----------------------------------------------------------------------------


def test_flags_a_region_mismatch() -> None:
    assert is_accept_language_geo_mismatch("en-GB,en;q=0.9", "US") is True


def test_passes_when_a_region_matches_the_geoip_country() -> None:
    headers = ["en-US,en;q=0.9", "fr-FR,en-US;q=0.8", "en_US,en;q=0.9"]
    assert [is_accept_language_geo_mismatch(header, "US") for header in headers] == [False, False, False]


def test_ignores_unacceptable_or_invalid_q_value_entries() -> None:
    headers = [
        "en-US;q=0,fr-FR;q=1",
        "en-US;q=bogus,fr-FR",
        "en-US;q=0.000,fr-FR;q=1.000",
        "en-US;q=0.1234,fr-FR",
        "en-US;q=0,*;q=0",
        "fr-FR,*;q=0",
        "en-US;Q=0,fr-FR",
        "fr-FR,en-US;q=0.001",
    ]
    assert [is_accept_language_geo_mismatch(header, "US") for header in headers] == [
        True,
        True,
        True,
        True,
        False,
        True,
        True,
        False,
    ]


def test_does_not_flag_region_less_language_tags() -> None:
    assert is_accept_language_geo_mismatch("en", "US") is False
    assert is_accept_language_geo_mismatch("en,fr;q=0.8", "DE") is False


def test_handles_script_subtags_like_zh_hant_tw() -> None:
    assert is_accept_language_geo_mismatch("zh-Hant-TW", "TW") is False
    assert is_accept_language_geo_mismatch("zh-Hant-TW", "US") is True


def test_ignores_extension_private_use_numeric_and_invalid_regions() -> None:
    headers = ["en-u-ca-gregory", "en-x-us", "es-419", "bogus-@@"]
    assert [is_accept_language_geo_mismatch(header, "US") for header in headers] == [False, False, False, False]


def test_treats_wildcard_as_a_pass() -> None:
    assert is_accept_language_geo_mismatch("*", "US") is False


# --- enrich_server_context ---------------------------------------------------------------------------------------


def test_enriches_context_from_client_ip_and_blocklists(data_dir: str) -> None:
    enriched = enrich_server_context(C(client_ip="3.0.0.1"), O(data_dir=data_dir))
    assert enriched.is_datacenter_ip is True
    assert enriched.datacenter_provider == "Amazon AWS"


# Upstream's "fills geo fields from doc999tor-fast-geoip" looks up 8.8.8.8 in its bundled database; the port has no
# bundled database, so tests/test_geoip.py covers enrichment against small generated ones.
