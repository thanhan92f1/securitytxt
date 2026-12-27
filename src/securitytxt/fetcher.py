"""Retrieve security.txt over HTTPS and check how it is served."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from securitytxt._version import __version__
from securitytxt.model import Finding, Level

WELL_KNOWN_PATH = "/.well-known/security.txt"
LEGACY_PATH = "/security.txt"

#: Redirects followed per URL before giving up.
MAX_REDIRECTS = 5

#: Bodies larger than this are truncated and reported.
MAX_BYTES = 256 * 1024

DEFAULT_TIMEOUT = 10.0


@dataclass
class Hop:
    """One redirect: ``url`` answered ``status`` and pointed to ``location``."""

    url: str
    status: int
    location: str

    def to_dict(self) -> dict[str, object]:
        return {"url": self.url, "status": self.status, "location": self.location}


@dataclass
class Attempt:
    """The outcome of requesting one URL (after following its redirects)."""

    requested_url: str
    final_url: str
    status: int | None = None
    content_type: str | None = None
    body: bytes | None = None
    redirects: list[Hop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status == 200

    def to_dict(self) -> dict[str, object]:
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "status": self.status,
            "content_type": self.content_type,
            "redirects": [h.to_dict() for h in self.redirects],
            "error": self.error,
        }


@dataclass
class FetchResult:
    """Everything learnt while looking for a security.txt file.

    ``attempt`` is the response that was used (the first 200), or the last one
    tried when none succeeded. ``findings`` covers transport-level checks:
    location, status, content type and redirects.
    """

    target: str
    attempts: list[Attempt]
    findings: list[Finding]

    @property
    def attempt(self) -> Attempt | None:
        for attempt in self.attempts:
            if attempt.ok:
                return attempt
        return self.attempts[-1] if self.attempts else None

    @property
    def ok(self) -> bool:
        return any(a.ok for a in self.attempts)

    @property
    def network_failure(self) -> bool:
        """True when no URL produced any HTTP response at all."""
        return bool(self.attempts) and all(a.error is not None for a in self.attempts)


def make_client(timeout: float = DEFAULT_TIMEOUT) -> httpx.Client:
    """The HTTP client used by the command line tool."""
    return httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": f"securitytxt/{__version__} (+RFC 9116 checker)"},
    )


def candidate_urls(target: str) -> list[str]:
    """URLs to try for a target: a full URL as given, or both locations for a domain."""
    target = target.strip()
    if "://" in target:
        return [target]
    host = target.rstrip("/")
    if "/" in host:
        return [f"https://{host}"]
    return [f"https://{host}{WELL_KNOWN_PATH}", f"https://{host}{LEGACY_PATH}"]


def fetch(target: str, *, client: httpx.Client | None = None) -> FetchResult:
    """Look for security.txt at ``target`` (a domain or a URL).

    For a domain, ``/.well-known/security.txt`` is tried first and the legacy
    ``/security.txt`` only if that fails. Redirects are followed manually (at
    most :data:`MAX_REDIRECTS`) so that each hop can be checked.
    """
    own_client = client is None
    http = client if client is not None else make_client()
    try:
        urls = candidate_urls(target)
        attempts: list[Attempt] = []
        for url in urls:
            attempt = _fetch_one(http, url)
            attempts.append(attempt)
            if attempt.ok:
                break
    finally:
        if own_client:
            http.close()

    result = FetchResult(target=target, attempts=attempts, findings=[])
    chosen = result.attempt
    if chosen is None:  # pragma: no cover - candidate_urls never returns []
        return result
    result.findings.extend(chosen.findings)

    if not result.ok:
        summary = "; ".join(
            f"{a.requested_url}: {a.error or f'HTTP {a.status}'}" for a in attempts
        )
        code = "fetch-failed" if result.network_failure else "not-found"
        result.findings.append(Finding(Level.ERROR, code, f"no security.txt retrieved ({summary})"))
        return result

    if len(urls) > 1 and chosen is not attempts[0]:
        first = attempts[0]
        result.findings.append(
            Finding(
                Level.WARNING,
                "legacy-location",
                f"served only at the legacy location {chosen.requested_url}; "
                f"{first.requested_url} returned "
                f"{first.error or f'HTTP {first.status}'}",
            )
        )
    path = urlsplit(chosen.requested_url).path
    if len(urls) == 1 and path == LEGACY_PATH:
        result.findings.append(
            Finding(
                Level.INFO,
                "legacy-location",
                f"{LEGACY_PATH} is the legacy location; prefer {WELL_KNOWN_PATH}",
            )
        )
    elif len(urls) == 1 and path != WELL_KNOWN_PATH:
        result.findings.append(
            Finding(
                Level.WARNING,
                "non-standard-location",
                f"security.txt is expected at {WELL_KNOWN_PATH}, not {path or '/'}",
            )
        )
    result.findings.extend(check_content_type(chosen.content_type))
    if chosen.body is not None and _looks_like_html(chosen.body):
        result.findings.append(
            Finding(Level.ERROR, "html-body", "the response body looks like an HTML page")
        )
    return result


def _fetch_one(client: httpx.Client, url: str) -> Attempt:
    attempt = Attempt(requested_url=url, final_url=url)
    current = url
    origin_host = _host(url)
    if _scheme(url) != "https":
        attempt.findings.append(
            Finding(
                Level.ERROR,
                "insecure-transport",
                f"security.txt must be served over HTTPS: {url}",
            )
        )
    for _ in range(MAX_REDIRECTS + 1):
        try:
            with client.stream("GET", current, follow_redirects=False) as response:
                if response.is_redirect:
                    location = urljoin(current, response.headers["location"])
                    attempt.redirects.append(Hop(current, response.status_code, location))
                    _check_redirect(attempt, current, location, origin_host)
                    current = location
                    continue
                attempt.final_url = current
                attempt.status = response.status_code
                attempt.content_type = response.headers.get("content-type")
                if response.status_code == 200:
                    attempt.body = _read_limited(response, attempt)
                return attempt
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            attempt.final_url = current
            attempt.error = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            return attempt
    attempt.final_url = current
    attempt.status = attempt.redirects[-1].status
    attempt.findings.append(
        Finding(
            Level.ERROR,
            "too-many-redirects",
            f"more than {MAX_REDIRECTS} redirects from {url}",
        )
    )
    return attempt


def _check_redirect(attempt: Attempt, current: str, location: str, origin_host: str) -> None:
    if _scheme(location) != "https":
        attempt.findings.append(
            Finding(
                Level.ERROR,
                "redirect-to-insecure",
                f"{current} redirects to a non-HTTPS URL: {location}",
            )
        )
    if _host(location) != origin_host:
        attempt.findings.append(
            Finding(
                Level.WARNING,
                "cross-host-redirect",
                f"{current} redirects to another host: {location}",
            )
        )


def _read_limited(response: httpx.Response, attempt: Attempt) -> bytes:
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_BYTES:
            attempt.findings.append(
                Finding(
                    Level.ERROR,
                    "too-large",
                    f"response is larger than {MAX_BYTES} bytes; only the start was checked",
                )
            )
            break
    return b"".join(chunks)[:MAX_BYTES]


def _scheme(url: str) -> str:
    scheme, sep, _ = url.partition(":")
    return scheme.lower() if sep else ""


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _looks_like_html(body: bytes) -> bool:
    head = body.lstrip()[:64].lower()
    return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))


def check_content_type(value: str | None) -> list[Finding]:
    """RFC 9116 section 3: ``Content-Type: text/plain; charset=utf-8``."""
    if not value:
        return [Finding(Level.ERROR, "missing-content-type", "response has no Content-Type")]
    mime, _, params = value.partition(";")
    findings: list[Finding] = []
    if mime.strip().lower() != "text/plain":
        findings.append(
            Finding(
                Level.ERROR,
                "wrong-content-type",
                f"Content-Type is '{mime.strip()}', expected 'text/plain'",
            )
        )
    charset: str | None = None
    for param in params.split(";"):
        key, _, val = param.partition("=")
        if key.strip().lower() == "charset":
            charset = val.strip().strip('"').lower()
    if charset is None:
        findings.append(
            Finding(
                Level.ERROR,
                "missing-charset",
                "Content-Type has no charset parameter; expected 'charset=utf-8'",
            )
        )
    elif charset != "utf-8":
        findings.append(
            Finding(
                Level.ERROR,
                "wrong-charset",
                f"Content-Type charset is '{charset}', expected 'utf-8'",
            )
        )
    return findings
