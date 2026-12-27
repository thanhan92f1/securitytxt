from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest

from tests.helpers import MockServer


@pytest.fixture
def server() -> MockServer:
    return MockServer()


@pytest.fixture
def client(server: MockServer) -> Iterator[httpx.Client]:
    http = server.client()
    yield http
    http.close()

