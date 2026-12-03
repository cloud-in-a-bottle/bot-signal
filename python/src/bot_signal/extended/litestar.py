from typing import Any

from litestar import Request

from bot_signal.extended.detect import RequestExtras
from bot_signal.extended.headers import server_client_context_from_headers
from bot_signal.extended.request_signals import HttpVersion, http_version_from_via
from bot_signal.server.tls import TlsFingerprintType
from bot_signal.server.types import ServerClientContext

# Python-only. Needs the `litestar` extra.

FLY_CLIENT_IP_HEADER = "fly-client-ip"
FLY_PROXY_NAME = "fly.io"
FLY_FORWARDED_PROTO_HEADER = "x-forwarded-proto"
_ASGI_HTTP_VERSIONS = {
    "1.0": HttpVersion.HTTP_1_0,
    "1.1": HttpVersion.HTTP_1_1,
    "2": HttpVersion.HTTP_2,
    "3": HttpVersion.HTTP_3,
}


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


def request_extras_from_request(
    request: Request[Any, Any, Any],
    *,
    via_proxy: str | None = FLY_PROXY_NAME,
    forwarded_proto_header: str | None = FLY_FORWARDED_PROTO_HEADER,
) -> RequestExtras:
    """Builds our extra inputs (`bot_signal.extended.detect`) from a Litestar request.

    `via_proxy` names the proxy whose last `Via` entry records the client's HTTP version (Fly.io's: `2 fly.io`);
    `forwarded_proto_header` is the header it sets to the client's scheme. Raises if they're missing. None means no
    proxy: the request's own HTTP version and scheme.
    """
    http_version: HttpVersion | None
    if via_proxy is None:
        http_version = _ASGI_HTTP_VERSIONS[request.scope["http_version"]]
    else:
        via = request.headers.get("via")
        http_version = http_version_from_via(via, via_proxy)
        if http_version is None:
            raise ValueError(f"request's last Via entry isn't from {via_proxy}: {via!r}")
    if forwarded_proto_header is None:
        scheme = request.url.scheme
    else:
        forwarded_proto = request.headers.get(forwarded_proto_header)
        if forwarded_proto is None:
            raise ValueError(f"request has no {forwarded_proto_header} header")
        scheme = forwarded_proto
    return RequestExtras(http_version=http_version, is_secure=scheme.lower() in ("https", "wss"))
