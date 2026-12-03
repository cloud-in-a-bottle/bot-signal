from bot_signal.extended.browser_release import DEFAULT_BROWSER_UPSTREAM_VERSION
from bot_signal.extended.client_checks import (
    AUTOMATION_ONLY_CHECKS,
    BEHAVIORAL_CHECKS,
    BEHAVIORAL_SAMPLE_COUNT_NAMES,
    CLIENT_CHECKS_BY_ID,
    CLIENT_CHECKS_UPSTREAM_VERSION,
    INSTANT_ASYNC_CHECKS,
    INSTANT_CHECKS,
    SYNTHETIC_EVENTS_CHECK,
    ClientCheckLayer,
)
from bot_signal.server.confidence import ConfidenceLevel


def test_matches_the_pinned_browser_bundle() -> None:
    assert CLIENT_CHECKS_UPSTREAM_VERSION == DEFAULT_BROWSER_UPSTREAM_VERSION


def test_has_upstreams_checks_by_layer() -> None:
    assert {spec.layer for spec in INSTANT_CHECKS} == {ClientCheckLayer.INSTANT}
    assert {spec.layer for spec in INSTANT_ASYNC_CHECKS} == {ClientCheckLayer.INSTANT_ASYNC}
    assert {spec.layer for spec in BEHAVIORAL_CHECKS} == {ClientCheckLayer.BEHAVIORAL}
    assert len(INSTANT_CHECKS) >= 30 and len(INSTANT_ASYNC_CHECKS) >= 5 and len(BEHAVIORAL_CHECKS) >= 10
    assert CLIENT_CHECKS_BY_ID["isWebDriver"].weight == 1.0
    assert CLIENT_CHECKS_BY_ID["isModern"].confidence == ConfidenceLevel.LOW
    assert BEHAVIORAL_SAMPLE_COUNT_NAMES == (
        "mouseMoves",
        "scrolls",
        "keyPresses",
        "clicks",
        "touches",
        "syntheticEvents",
    )


def test_automation_only_checks_are_definitive_markers() -> None:
    assert [spec.id for spec in AUTOMATION_ONLY_CHECKS if spec.layer == ClientCheckLayer.INSTANT] == [
        "isWebDriver",
        "isPlaywright",
        "isPuppeteer",
        "isChromeDriver",
        "isSelenium",
        "isPhantomJS",
        "isNightmare",
        "isDomAutomation",
        "isHeadless",
        "isSuspiciousWebDriverDescriptor",
        "isErrorStackAutomation",
    ]
    for spec in AUTOMATION_ONLY_CHECKS:
        assert spec.weight >= 0.85 and spec.confidence == ConfidenceLevel.HIGH, spec


def test_synthetic_events_is_a_behavioral_check() -> None:
    assert SYNTHETIC_EVENTS_CHECK.id == "synthetic-events"
    assert SYNTHETIC_EVENTS_CHECK.layer == ClientCheckLayer.BEHAVIORAL
