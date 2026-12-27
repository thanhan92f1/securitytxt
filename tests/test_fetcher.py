from __future__ import annotations

import httpx
import pytest

from securitytxt import fetcher
from securitytxt.check import CheckResult, check_url
from securitytxt.fetcher import candidate_urls, check_content_type, fetch
from tests.helpers import LEGACY, WELL_KNOWN, MockServer, Route, valid_body


def codes(result: CheckResult) -> list[str]:
    return [f.code for f in result.findings]


@pytest.mark.parametrize(
    ("target", "urls"),
    [
        ("example.com", [WELL_KNOWN, LEGACY]),
        (" example.com/ ", [WELL_KNOWN, LEGACY]),
        ("example.com:8443", [
            "https://example.com:8443/.well-known/security.txt",
            "https://example.com:8443/security.txt",
        ]),
        ("example.com/custom/security.txt", ["https://example.com/custom/security.txt"]),
        ("https://example.com/.well-known/security.txt", [WELL_KNOWN]),
        ("http://example.com/security.txt", ["http://example.com/security.txt"]),
    ],
)
def test_candidate_urls(target: str, urls: list[str]) -> None:
    assert candidate_urls(target) == urls


def test_well_known_location(server: MockServer, client: httpx.Client) -> None:
    server.routes[WELL_KNOWN] = Route(body=valid_body())
    result = check_url("example.com", client=client)
    assert result.findings == []
    assert result.valid
    assert result.url == WELL_KNOWN
    assert server.requests == [WELL_KNOWN]
    assert result.fetch is not None
    assert result.fetch.attempt is not None
    assert result.fetch.attempt.status == 200


def test_legacy_location_fallback(server: MockServer, client: httpx.Client) -> None:
    server.routes[LEGACY] = Route(body=valid_body())
    result = check_url("example.com", client=client)
    assert codes(result) == ["legacy-location"]
    assert result.valid
    assert "HTTP 404" in result.findings[0].message
    assert server.requests == [WELL_KNOWN, LEGACY]


def test_legacy_url_given_directly_is_informational(
    server: MockServer, client: httpx.Client
) -> None:
    server.routes[LEGACY] = Route(body=valid_body())
    result = check_url(LEGACY, client=client)
    assert codes(result) == ["legacy-location"]
    assert result.findings[0].level.value == "info"


def test_non_standard_path(server: MockServer, client: httpx.Client) -> None:
    url = "https://example.com/files/security.txt"
    server.routes[url] = Route(body=valid_body())
    assert codes(check_url(url, client=client)) == ["non-standard-location"]


def test_not_found(client: httpx.Client) -> None:
    result = check_url("example.com", client=client)
    assert codes(result) == ["not-found"]
    assert not result.valid
    assert not result.unreachable
    assert result.document is None


def test_network_failure(server: MockServer, client: httpx.Client) -> None:
    error = httpx.ConnectError("connection refused")
    server.routes[WELL_KNOWN] = Route(error=error)
    server.routes[LEGACY] = Route(error=error)
    result = check_url("example.com", client=client)
    assert codes(result) == ["fetch-failed"]
    assert result.unreachable
    assert "ConnectError" in result.findings[0].message


def test_server_error_then_network_failure_is_not_unreachable(
    server: MockServer, client: httpx.Client
) -> None:
    server.routes[WELL_KNOWN] = Route(status=500)
    server.routes[LEGACY] = Route(error=httpx.ReadTimeout("timed out"))
    result = check_url("example.com", client=client)
    assert codes(result) == ["not-found"]
    assert not result.unreachable


def test_same_host_redirect(server: MockServer, client: httpx.Client) -> None:
    server.routes[LEGACY] = Route(status=301, headers={"location": "/.well-known/security.txt"})
    server.routes[WELL_KNOWN] = Route(body=valid_body())
    result = check_url(LEGACY, client=client)
    assert codes(result) == ["legacy-location"]
    assert result.url == WELL_KNOWN
    assert result.fetch is not None
    attempt = result.fetch.attempt
    assert attempt is not None
    assert [(h.status, h.location) for h in attempt.redirects] == [(301, WELL_KNOWN)]


def test_cross_host_and_insecure_redirects(server: MockServer, client: httpx.Client) -> None:
    other = "http://example.net/security.txt"
    server.routes[WELL_KNOWN] = Route(status=302, headers={"location": other})
    server.routes[other] = Route(body=valid_body())
    result = check_url("example.com", client=client)
    assert codes(result) == ["redirect-to-insecure", "cross-host-redirect"]
    assert not result.valid


def test_redirect_with_canonical_listing_the_requested_url(
    server: MockServer, client: httpx.Client
) -> None:
    target = "https://www.example.net/security.txt"
    server.routes[WELL_KNOWN] = Route(status=308, headers={"location": target})
    server.routes[target] = Route(body=valid_body(extra=f"Canonical: {WELL_KNOWN}\n"))
    result = check_url("example.com", client=client)
    assert codes(result) == ["cross-host-redirect"]
    assert result.valid


def test_canonical_mismatch_when_fetched(server: MockServer, client: httpx.Client) -> None:
    body = valid_body(extra="Canonical: https://example.org/.well-known/security.txt\n")
    server.routes[WELL_KNOWN] = Route(body=body)
    assert codes(check_url("example.com", client=client)) == ["canonical-mismatch"]


def test_too_many_redirects(server: MockServer, client: httpx.Client) -> None:
    for n in range(10):
        server.routes[f"https://example.com/r{n}"] = Route(
            status=302, headers={"location": f"/r{n + 1}"}
        )
    result = check_url("https://example.com/r0", client=client)
    assert codes(result) == ["too-many-redirects", "not-found"]
    assert not result.valid
    assert not result.unreachable


@pytest.mark.parametrize(
    ("content_type", "expected"),
    [
        ("text/plain; charset=utf-8", []),
        ('Text/Plain; Charset="UTF-8"', []),
        ("text/plain;charset=utf-8;format=flowed", []),
        (None, ["missing-content-type"]),
        ("", ["missing-content-type"]),
        ("text/plain", ["missing-charset"]),
        ("text/plain; charset=iso-8859-1", ["wrong-charset"]),
        ("text/html; charset=utf-8", ["wrong-content-type"]),
        ("application/octet-stream", ["wrong-content-type", "missing-charset"]),
    ],
)
def test_check_content_type(content_type: str | None, expected: list[str]) -> None:
    assert [f.code for f in check_content_type(content_type)] == expected


def test_content_type_checked_on_response(server: MockServer, client: httpx.Client) -> None:
    server.routes[WELL_KNOWN] = Route(headers={"content-type": "text/plain"}, body=valid_body())
    assert codes(check_url("example.com", client=client)) == ["missing-charset"]


def test_html_soft_404(server: MockServer, client: httpx.Client) -> None:
    server.routes[WELL_KNOWN] = Route(
        headers={"content-type": "text/html; charset=utf-8"},
        body=b"<!DOCTYPE html><html><body>Not here</body></html>\n",
    )
    found = codes(check_url("example.com", client=client))
    assert "wrong-content-type" in found
    assert "html-body" in found
    assert "missing-contact" in found


def test_plain_http_url(server: MockServer, client: httpx.Client) -> None:
    url = "http://example.com/.well-known/security.txt"
    server.routes[url] = Route(body=valid_body())
    assert codes(check_url(url, client=client)) == ["insecure-transport"]


def test_body_size_limit(
    server: MockServer, client: httpx.Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetcher, "MAX_BYTES", 64)
    server.routes[WELL_KNOWN] = Route(body=valid_body() + b"# padding\n" * 50)
    result = check_url("example.com", client=client)
    assert "too-large" in codes(result)


def test_invalid_url_is_a_fetch_failure(client: httpx.Client) -> None:
    result = fetch("https://example.com:abc/security.txt", client=client)
    assert not result.ok
    assert result.network_failure
    assert [f.code for f in result.findings] == ["fetch-failed"]


def test_fetch_creates_and_closes_its_own_client(
    server: MockServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.routes[WELL_KNOWN] = Route(body=valid_body())
    created: list[httpx.Client] = []

    def factory(timeout: float = fetcher.DEFAULT_TIMEOUT) -> httpx.Client:
        http = server.client()
        created.append(http)
        return http

    monkeypatch.setattr(fetcher, "make_client", factory)
    result = fetch("example.com")
    assert result.ok
    assert created[0].is_closed


def test_make_client_sets_user_agent() -> None:
    http = fetcher.make_client(3.0)
    try:
        assert http.headers["user-agent"].startswith("securitytxt/")
        assert http.timeout.connect == 3.0
    finally:
        http.close()
