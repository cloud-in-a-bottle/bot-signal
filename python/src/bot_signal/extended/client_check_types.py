import enum

import attr

from bot_signal.server.confidence import ConfidenceLevel

# The browser side's check specs (see client_checks). Not in upstream's server code.


class ClientCheckLayer(enum.Enum):
    # detectInstantClient's synchronous checks.
    INSTANT = "INSTANT"
    # The checks only detectInstantClientAsync runs (WebGPU, workers, permissions, ...).
    INSTANT_ASYNC = "INSTANT_ASYNC"
    # createBehavioralClientDetector's checks.
    BEHAVIORAL = "BEHAVIORAL"


@attr.s(auto_attribs=True, frozen=True, kw_only=True)
class ClientCheckSpec:
    # Upstream's id, as the browser reports it: eg `isWebDriver`, `synthetic-events`.
    id: str
    layer: ClientCheckLayer
    weight: float
    confidence: ConfidenceLevel
    description: str
