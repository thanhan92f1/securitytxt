"""Check many domains concurrently and export the results."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor

import httpx

from securitytxt import fetcher
from securitytxt.check import CheckResult, check_url

CSV_COLUMNS = (
    "target",
    "url",
    "status",
    "valid",
    "signed",
    "expires",
    "errors",
    "warnings",
    "contacts",
    "codes",
)


def read_targets(lines: Iterable[str]) -> list[str]:
    """One domain or URL per line; blank lines and ``#`` comments are ignored.

    Duplicates are dropped, keeping the first occurrence.
    """
    seen: set[str] = set()
    targets: list[str] = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if line and line.lower() not in seen:
            seen.add(line.lower())
            targets.append(line)
    return targets


def run_bulk(
    targets: list[str],
    *,
    workers: int = 8,
    client: httpx.Client | None = None,
    timeout: float = fetcher.DEFAULT_TIMEOUT,
    check: Callable[[str, httpx.Client], CheckResult] | None = None,
) -> list[CheckResult]:
    """Check every target with a thread pool; results keep the input order."""
    if workers < 1:
        raise ValueError("workers must be at least 1")
    own_client = client is None
    http = client if client is not None else fetcher.make_client(timeout)
    run = check or (lambda target, c: check_url(target, client=c))
    try:
        with ThreadPoolExecutor(max_workers=min(workers, max(len(targets), 1))) as pool:
            return list(pool.map(lambda t: run(t, http), targets))
    finally:
        if own_client:
            http.close()


def to_csv(results: list[CheckResult]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for r in results:
        writer.writerow(_row(r))
    return buffer.getvalue()


def to_json(results: list[CheckResult]) -> str:
    rows = [dict(zip(CSV_COLUMNS, _row(r), strict=True)) for r in results]
    for row, result in zip(rows, results, strict=True):
        row["findings"] = [f.to_dict() for f in result.findings]
    return json.dumps(rows, indent=2, ensure_ascii=False) + "\n"


def _row(r: CheckResult) -> list[object]:
    attempt = r.fetch.attempt if r.fetch else None
    expires = r.expires
    codes = sorted({f.code for f in r.errors + r.warnings})
    return [
        r.source,
        r.url or "",
        attempt.status if attempt and attempt.status is not None else "",
        r.valid,
        bool(r.document and r.document.signed),
        expires.isoformat() if expires else "",
        len(r.errors),
        len(r.warnings),
        " ".join(r.document.get("Contact")) if r.document else "",
        " ".join(codes),
    ]
