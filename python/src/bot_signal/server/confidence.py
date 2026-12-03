import enum

# Upstream declares this in src/server/types.ts; it's here so tls.py and types.py can both import it.


class ConfidenceLevel(enum.Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
