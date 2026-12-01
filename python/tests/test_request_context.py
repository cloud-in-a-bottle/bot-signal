from typing import Any

from litestar import Litestar, Request, get
from litestar.testing import TestClient

from bot_signal.extended.headers import server_client_context_from_headers
from bot_signal.extended.litestar import request_extras_from_request, server_client_context_from_request
from bot_signal.server.scoring import detect_server_client
from bot_signal.server.types import ServerClientContext

HEADLESS_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 Safari/537.36"
)


def test_reads_headers_case_insensitively_and_keeps_the_first_duplicate() -> None:
    context = server_client_context_from_headers(
        {"User-Agent": "first", "user-agent": "second", "Sec-Fetch-Site": "none", "Accept-Language": "en-US"},
        client_ip="203.0.113.9",
        client_timezone="Europe/Berlin",
    )
    assert context == ServerClientContext(
        client_ip="203.0.113.9",
        client_timezone="Europe/Berlin",
        user_agent="first",
        accept_language="en-US",
        sec_fetch_site="none",
    )


def _app(**kwargs: Any) -> Litestar:
    @get("/")
    async def handler(request: Request[Any, Any, Any]) -> dict[str, object]:
        context = server_client_context_from_request(request, **kwargs)
        result = detect_server_client(context)
        return {
            "client_ip": context.client_ip,
            "user_agent": context.user_agent,
            "sec_ch_ua": context.sec_ch_ua,
            "triggered": sorted(signal.id for signal in result.signals if signal.triggered),
        }

    return Litestar([handler], debug=True)


def test_takes_the_client_ip_from_fly_client_ip_not_x_forwarded_for() -> None:
    with TestClient(_app()) as client:
        response = client.get(
            "/",
            headers={
                "user-agent": HEADLESS_UA,
                "sec-ch-ua": '"Chromium";v="156", "Not-A.Brand";v="24", "HeadlessChrome";v="156"',
                "x-forwarded-for": "1.2.3.4, 203.0.113.9, 66.241.124.1",
                "fly-client-ip": "203.0.113.9",
            },
        )
    assert response.json() == {
        "client_ip": "203.0.113.9",
        "user_agent": HEADLESS_UA,
        "sec_ch_ua": '"Chromium";v="156", "Not-A.Brand";v="24", "HeadlessChrome";v="156"',
        "triggered": ["bot-user-agent"],
    }


def test_fails_when_the_trusted_client_ip_header_is_missing() -> None:
    with TestClient(_app()) as client:
        response = client.get("/", headers={"user-agent": "curl/8.10.0"})
    assert response.status_code == 500
    assert "ValueError: request has no fly-client-ip header" in response.text


def test_uses_the_socket_peer_when_told_there_is_no_proxy() -> None:
    with TestClient(_app(client_ip_header=None)) as client:
        assert client.get("/").json()["client_ip"] == "testclient"


def _extras_app(**kwargs: Any) -> Litestar:
    @get("/")
    async def handler(request: Request[Any, Any, Any]) -> dict[str, object]:
        extras = request_extras_from_request(request, **kwargs)
        return {
            "http_version": extras.http_version.name if extras.http_version else None,
            "is_secure": extras.is_secure,
        }

    return Litestar([handler], debug=True)


def test_reads_the_http_version_and_scheme_flys_proxy_reports() -> None:
    with TestClient(_extras_app()) as client:
        response = client.get("/", headers={"via": "2 fly.io", "x-forwarded-proto": "https"})
        assert response.json() == {"http_version": "HTTP_2", "is_secure": True}
        response = client.get("/", headers={"via": "1.1 fly.io", "x-forwarded-proto": "http"})
        assert response.json() == {"http_version": "HTTP_1_1", "is_secure": False}
        response = client.get("/", headers={"via": "1.1 elsewhere", "x-forwarded-proto": "https"})
        assert response.status_code == 500
        assert "isn't from fly.io" in response.text


def test_uses_the_requests_own_version_and_scheme_without_a_proxy() -> None:
    with TestClient(_extras_app(via_proxy=None, forwarded_proto_header=None)) as client:
        assert client.get("/").json() == {"http_version": "HTTP_1_1", "is_secure": False}
