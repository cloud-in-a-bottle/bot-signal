from typing import Any

from litestar import Request

from bot_signal.server.headers import server_client_context_from_headers
from bot_signal.server.tls import TlsFingerprintType
from bot_signal.server.types import ServerClientContext

# Python-only. Needs the `litestar` extra.

FLY_CLIENT_IP_HEADER = "fly-client-ip"


def server_client_context_from_request(
    request: Request[Any, Any, Any],
    *,
    client_ip_header: str | None = FLY_CLIENT_IP_HEADER,
    client_timezone: str | None = None,
    tls_fingerprint: str | None = None,
    tls_fingerprint_type: TlsFingerprintType | None = None,
) -> ServerClientContext:
    """Builds a context from a Litestar request.

    The client IP comes from `client_ip_header`, which must be one the proxy in front of the app always overwrites
    (Fly.io's `Fly-Client-IP` is; `X-Forwarded-For`, `X-Real-IP` and `Forwarded` keep what the client sent). Raises
    if it's missing, rather than scoring the proxy's address. None means the socket peer, for an app not behind a
    proxy.
    """
    if client_ip_header is None:
        if request.client is None:
            raise ValueError("request has no client address")
        client_ip = request.client.host
    else:
        header_value = request.headers.get(client_ip_header)
        if header_value is None:
            raise ValueError(f"request has no {client_ip_header} header")
        client_ip = header_value
    return server_client_context_from_headers(
        request.headers,
        client_ip=client_ip,
        client_timezone=client_timezone,
        tls_fingerprint=tls_fingerprint,
        tls_fingerprint_type=tls_fingerprint_type,
    )
