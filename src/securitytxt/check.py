"""High-level checks that combine fetching, parsing and validation."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import httpx

from securitytxt import fetcher, gpg
from securitytxt.model import Finding, Level, SecurityTxt
from securitytxt.parser import parse
from securitytxt.validator import parse_rfc3339, validate


@dataclass
class CheckResult:
    """The outcome of checking one file, URL or domain."""

    source: str
    kind: str  # "file", "stdin" or "url"
    document: SecurityTxt | None = None
    findings: list[Finding] = field(default_factory=list)
    fetch: fetcher.FetchResult | None = None
    url: str | None = None
    unreachable: bool = False

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.level is Level.ERROR]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level is Level.WARNING]

    @property
    def valid(self) -> bool:
        return self.document is not None and not self.errors

    @property
    def expires(self) -> datetime | None:
        if self.document is None:
            return None
        value = self.document.first("Expires")
        if value is None:
            return None
        try:
            return parse_rfc3339(value)
        except ValueError:
            return None

    def to_dict(self) -> dict[str, object]:
        expires = self.expires
        attempt = self.fetch.attempt if self.fetch else None
        return {
            "source": self.source,
            "kind": self.kind,
            "url": self.url,
            "valid": self.valid,
            "signed": bool(self.document and self.document.signed),
            "expires": expires.isoformat() if expires else None,
            "fields": self.document.as_dict() if self.document else {},
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
            "http": (
                {
                    "status": attempt.status,
                    "content_type": attempt.content_type,
                    "attempts": [a.to_dict() for a in self.fetch.attempts],
                }
                if self.fetch and attempt
                else None
            ),
        }


def check_bytes(
    data: bytes,
    *,
    source: str = "<bytes>",
    kind: str = "file",
    now: datetime | None = None,
    source_url: str | None = None,
    requested_url: str | None = None,
    verify_signature: bool = False,
    gnupghome: str | None = None,
) -> CheckResult:
    """Parse and validate the raw bytes of a security.txt file."""
    doc = parse(data)
    findings = validate(doc, now=now, source_url=source_url, requested_url=requested_url)
    if verify_signature:
        findings.extend(_verify(doc, gnupghome))
    return CheckResult(source=source, kind=kind, document=doc, findings=findings, url=source_url)


def check_file(
    path: str | Path,
    *,
    now: datetime | None = None,
    verify_signature: bool = False,
    gnupghome: str | None = None,
) -> CheckResult:
    """Check a local file. Read errors make the result ``unreachable``."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return CheckResult(
            source=str(path),
            kind="file",
            findings=[Finding(Level.ERROR, "read-failed", f"cannot read {path}: {exc.strerror}")],
            unreachable=True,
        )
    return check_bytes(
        data,
        source=str(path),
        kind="file",
        now=now,
        verify_signature=verify_signature,
        gnupghome=gnupghome,
    )


def check_url(
    target: str,
    *,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    verify_signature: bool = False,
    gnupghome: str | None = None,
) -> CheckResult:
    """Fetch security.txt for a domain or URL and validate both file and transport."""
    result = fetcher.fetch(target, client=client)
    attempt = result.attempt
    if not result.ok or attempt is None or attempt.body is None:
        return CheckResult(
            source=target,
            kind="url",
            findings=list(result.findings),
            fetch=result,
            url=attempt.final_url if attempt else None,
            unreachable=result.network_failure,
        )
    checked = check_bytes(
        attempt.body,
        source=target,
        kind="url",
        now=now or datetime.now(timezone.utc),
        source_url=attempt.final_url,
        requested_url=attempt.requested_url,
        verify_signature=verify_signature,
        gnupghome=gnupghome,
    )
    checked.findings = [*result.findings, *checked.findings]
    checked.fetch = result
    return checked


def check_target(
    target: str,
    *,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    verify_signature: bool = False,
    gnupghome: str | None = None,
) -> CheckResult:
    """Check ``-`` (stdin), an existing local file, or else a domain/URL."""
    if target == "-":
        return check_bytes(
            sys.stdin.buffer.read(),
            source="<stdin>",
            kind="stdin",
            now=now,
            verify_signature=verify_signature,
            gnupghome=gnupghome,
        )
    if "://" not in target and Path(target).is_file():
        return check_file(target, now=now, verify_signature=verify_signature, gnupghome=gnupghome)
    return check_url(
        target,
        client=client,
        now=now,
        verify_signature=verify_signature,
        gnupghome=gnupghome,
    )


def _verify(doc: SecurityTxt, gnupghome: str | None) -> list[Finding]:
    if not doc.signed:
        return []
    try:
        status = gpg.verify_cleartext(doc.raw, gnupghome=gnupghome)
    except gpg.GpgUnavailableError as exc:
        return [Finding(Level.WARNING, "signature-not-verified", str(exc))]
    if status.valid:
        who = status.username or "unknown signer"
        return [
            Finding(
                Level.INFO,
                "signature-valid",
                f"good signature from {who} ({status.fingerprint})",
            )
        ]
    return [
        Finding(
            Level.ERROR,
            "signature-invalid",
            f"signature verification failed: {status.status or 'no valid signature'}",
        )
    ]
