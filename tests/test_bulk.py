from __future__ import annotations

import csv
import io
import json

import httpx
import pytest

from securitytxt.bulk import CSV_COLUMNS, read_targets, run_bulk, to_csv, to_json
from securitytxt.check import CheckResult, check_bytes
from tests.helpers import MockServer, Route, valid_body


def test_read_targets() -> None:
    lines = ["# list", "example.com", "", "  example.net  # second", "EXAMPLE.com", "x.test"]
    assert read_targets(lines) == ["example.com", "example.net", "x.test"]


def test_run_bulk_keeps_order(server: MockServer, client: httpx.Client) -> None:
    server.routes["https://a.example/.well-known/security.txt"] = Route(body=valid_body())
    server.routes["https://c.example/security.txt"] = Route(body=valid_body())
    results = run_bulk(["a.example", "b.example", "c.example"], workers=3, client=client)
    assert [r.source for r in results] == ["a.example", "b.example", "c.example"]
    assert [r.valid for r in results] == [True, False, True]


def test_run_bulk_with_custom_check() -> None:
    def fake(target: str, _client: httpx.Client) -> CheckResult:
        return check_bytes(valid_body(), source=target)

    results = run_bulk(["one.test", "two.test"], check=fake)
    assert [r.source for r in results] == ["one.test", "two.test"]
    assert all(r.valid for r in results)


def test_run_bulk_rejects_zero_workers() -> None:
    with pytest.raises(ValueError, match="workers"):
        run_bulk(["example.com"], workers=0)


def test_csv_and_json_output(server: MockServer, client: httpx.Client) -> None:
    server.routes["https://a.example/.well-known/security.txt"] = Route(body=valid_body())
    results = run_bulk(["a.example", "b.example"], client=client)

    rows = list(csv.DictReader(io.StringIO(to_csv(results))))
    assert tuple(rows[0]) == CSV_COLUMNS
    assert rows[0]["valid"] == "True"
    assert rows[0]["status"] == "200"
    assert rows[0]["contacts"] == "mailto:security@example.com https://example.com/report"
    assert rows[1]["valid"] == "False"
    assert rows[1]["codes"] == "not-found"
    assert rows[1]["status"] == "404"

    data = json.loads(to_json(results))
    assert data[0]["valid"] is True
    assert data[0]["errors"] == 0
    assert data[1]["findings"][0]["code"] == "not-found"
