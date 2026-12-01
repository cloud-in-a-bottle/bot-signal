from collections.abc import Mapping

from bot_signal.server.tls import TlsFingerprintType
from bot_signal.server.types import ServerClientContext

# Python-only: upstream's README shows this mapping inline (its Server section).


def server_client_context_from_headers(
    headers: Mapping[str, str],
    *,
    client_ip: str | None,
    client_timezone: str | None = None,
    tls_fingerprint: str | None = None,
    tls_fingerprint_type: TlsFingerprintType | None = None,
) -> ServerClientContext:
    """Builds a context from request headers (names matched case-insensitively; the first of duplicates wins).

    `client_ip` and `tls_fingerprint` must come from infrastructure you trust (eg the proxy that terminated the
    connection), not from a header the client could set. Beacon-reported fields (`client_user_agent`,
    `client_language`, ...) aren't headers: add them with `attr.evolve`.
    """
    lowered: dict[str, str] = {}
    for name, value in headers.items():
        lowered.setdefault(name.lower(), value)
    return ServerClientContext(
        client_ip=client_ip,
        client_timezone=client_timezone,
        tls_fingerprint=tls_fingerprint,
        tls_fingerprint_type=tls_fingerprint_type,
        user_agent=lowered.get("user-agent"),
        accept_language=lowered.get("accept-language"),
        sec_ch_ua=lowered.get("sec-ch-ua"),
        sec_ch_ua_platform=lowered.get("sec-ch-ua-platform"),
        sec_ch_ua_mobile=lowered.get("sec-ch-ua-mobile"),
        sec_fetch_site=lowered.get("sec-fetch-site"),
        sec_fetch_mode=lowered.get("sec-fetch-mode"),
        sec_fetch_dest=lowered.get("sec-fetch-dest"),
    )
