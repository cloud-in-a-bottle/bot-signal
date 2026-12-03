from collections.abc import Mapping

from bot_signal.extended.client_check_types import ClientCheckLayer, ClientCheckSpec
from bot_signal.extended.client_checks_generated import (
    BEHAVIORAL_CHECKS,
    BEHAVIORAL_SAMPLE_COUNT_NAMES,
    CLIENT_CHECKS_UPSTREAM_VERSION,
    INSTANT_ASYNC_CHECKS,
    INSTANT_CHECKS,
)

# The checks upstream's browser bundle runs (generated from it, in client_checks_generated), plus our classification
# of them. Not in upstream.

__all__ = [
    "AUTOMATION_ONLY_CHECKS",
    "BEHAVIORAL_CHECKS",
    "BEHAVIORAL_SAMPLE_COUNT_NAMES",
    "CLIENT_CHECKS",
    "CLIENT_CHECKS_BY_ID",
    "CLIENT_CHECKS_UPSTREAM_VERSION",
    "INSTANT_ASYNC_CHECKS",
    "INSTANT_CHECKS",
    "SYNTHETIC_EVENTS_CHECK",
    "ClientCheckLayer",
    "ClientCheckSpec",
]

CLIENT_CHECKS: tuple[ClientCheckSpec, ...] = (*INSTANT_CHECKS, *INSTANT_ASYNC_CHECKS, *BEHAVIORAL_CHECKS)
CLIENT_CHECKS_BY_ID: Mapping[str, ClientCheckSpec] = {spec.id: spec for spec in CLIENT_CHECKS}
if len(CLIENT_CHECKS_BY_ID) != len(CLIENT_CHECKS):
    raise ValueError("upstream's client check ids aren't unique across layers")

# Ours: the checks that only an automated browser triggers. They detect automation frameworks' own artifacts (webdriver
# flags, framework bindings and globals, HeadlessChrome identities, automation stack markers), unlike checks that
# privacy extensions, in-app browsers, UA switchers, VMs or open DevTools also trip (eg isNativeFunctionTampered,
# isAutomationArtifacts, isCdpDetected), even where upstream weighs those highly.
_AUTOMATION_ONLY_CHECK_IDS = (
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
    # Async only: navigator.webdriver in a worker.
    "isWebDriverInWorker",
)
AUTOMATION_ONLY_CHECKS: tuple[ClientCheckSpec, ...] = tuple(CLIENT_CHECKS_BY_ID[i] for i in _AUTOMATION_ONLY_CHECK_IDS)

# Pointer or keyboard events that weren't trusted (dispatched by script). Scripted input, but a page's own scripts and
# extensions (eg password managers) dispatch events too, so it's kept apart from AUTOMATION_ONLY_CHECKS.
SYNTHETIC_EVENTS_CHECK: ClientCheckSpec = CLIENT_CHECKS_BY_ID["synthetic-events"]
