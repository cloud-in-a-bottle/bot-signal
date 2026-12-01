import enum

import attr

# Ported from src/automation.ts.


class AutomationConfidence(enum.Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AutomationKind(enum.Enum):
    UNKNOWN = "UNKNOWN"
    BROWSER_AUTOMATION = "BROWSER_AUTOMATION"
    LIGHTPANDA = "LIGHTPANDA"
    PLAYWRIGHT = "PLAYWRIGHT"
    PATCHRIGHT = "PATCHRIGHT"
    PUPPETEER = "PUPPETEER"
    SELENIUM = "SELENIUM"
    PHANTOMJS = "PHANTOMJS"
    NIGHTMARE = "NIGHTMARE"
    CURL = "CURL"
    PYTHON = "PYTHON"
    GO = "GO"
    JAVA = "JAVA"


@attr.s(auto_attribs=True, frozen=True)
class AutomationAssessment:
    """Best-effort attribution. Stealth tools can only be identified probabilistically."""

    # Whether automation evidence was found; independent of enforcement threshold.
    is_automated: bool
    # Most likely supported family, or UNKNOWN for unattributed/unsupported identities.
    kind: AutomationKind
    confidence: AutomationConfidence
    # Human-readable facts used for attribution (not every scoring signal).
    evidence: tuple[str, ...]
    # Other plausible families when the available fingerprints overlap.
    alternatives: tuple[AutomationKind, ...]


def create_automation_assessment(
    is_automated: bool,
    kind: AutomationKind,
    confidence: AutomationConfidence,
    evidence: tuple[str, ...],
    alternatives: tuple[AutomationKind, ...] = (),
) -> AutomationAssessment:
    return AutomationAssessment(
        is_automated=is_automated, kind=kind, confidence=confidence, evidence=evidence, alternatives=alternatives
    )
