"""Shared test data and a mock HTTP server built on httpx.MockTransport."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx

#: Fixed "current time" for validator tests.
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
NOW_EXPIRES = "2026-12-01T00:00:00Z"

WELL_KNOWN = "https://example.com/.well-known/security.txt"
LEGACY = "https://example.com/security.txt"
TEXT_PLAIN = {"content-type": "text/plain; charset=utf-8"}


def future(days: int = 100) -> str:
    """An Expires value relative to the real clock (for CLI tests)."""
    value = datetime.now(timezone.utc) + timedelta(days=days)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def valid_body(expires: str | None = None, extra: str = "") -> bytes:
    return (
        "# Example security contact file\n"
        "Contact: mailto:security@example.com\n"
        "Contact: https://example.com/report\n"
        f"Expires: {expires or future()}\n"
        f"{extra}"
    ).encode()


@dataclass
class Route:
    status: int = 200
    headers: dict[str, str] = field(default_factory=lambda: dict(TEXT_PLAIN))
    body: bytes = b""
    error: Exception | None = None


Routes = dict[str, Route]


@dataclass
class MockServer:
    routes: Routes = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append(url)
        route = self.routes.get(url)
        if route is None:
            return httpx.Response(404, headers={"content-type": "text/html"}, content=b"nope")
        if route.error is not None:
            raise route.error
        return httpx.Response(route.status, headers=route.headers, content=route.body)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler), follow_redirects=False)
