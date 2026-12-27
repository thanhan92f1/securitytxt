"""Check a parsed security.txt against the rules of RFC 9116."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from securitytxt.model import KNOWN_FIELDS, Field, Finding, Level, SecurityTxt

#: Fields that must not appear more than once.
SINGLE_OCCURRENCE = ("expires", "preferred-languages")

#: Fields whose value must be a URI.
URI_FIELDS = frozenset(
    {"acknowledgments", "canonical", "contact", "csaf", "encryption", "hiring", "policy"}
)

#: Expires further ahead than this triggers a warning (RFC 9116 section 2.5.5
#: recommends less than a year).
MAX_EXPIRES_AHEAD = timedelta(days=365)

#: Expires closer than this is reported as an informational finding.
EXPIRES_SOON = timedelta(days=30)

_RFC3339_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_NO_ZONE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)
# A pragmatic subset of the RFC 5646 language-tag grammar.
_LANG_TAG_RE = re.compile(r"^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*$")


def parse_rfc3339(value: str) -> datetime:
    """Parse an RFC 3339 ``date-time`` (timezone required) into an aware datetime.

    A leap second (``:60``) is accepted and treated as ``:59``.
    Raises :class:`ValueError` with an explanatory message otherwise.
    """
    match = _RFC3339_RE.match(value)
    if match is None:
        if _DATE_ONLY_RE.match(value):
            raise ValueError("a date alone is not enough; use e.g. 2027-01-31T23:59:59Z")
        if _NO_ZONE_RE.match(value):
            raise ValueError("the timestamp has no timezone; append 'Z' or an offset like +02:00")
        raise ValueError("not an RFC 3339 date-time such as 2027-01-31T23:59:59Z")
    year, month, day, hour, minute, second = (int(match.group(n)) for n in range(1, 7))
    if second == 60:
        second = 59
    fraction = match.group(7)
    micro = int((fraction[1:] + "000000")[:6]) if fraction else 0
    zone = match.group(8)
    if zone in ("Z", "z"):
        tz = timezone.utc
    else:
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        if hours > 23 or minutes > 59:
            raise ValueError(f"invalid timezone offset {zone}")
        offset = timedelta(hours=hours, minutes=minutes)
        tz = timezone(-offset if zone[0] == "-" else offset)
    return datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)


def normalize_url(url: str) -> str:
    """Normalise a URL for comparison: lower-case scheme and host, no default port."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port is not None and not (
        (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    ):
        host = f"{host}:{port}"
    return urlunsplit((scheme, host, parts.path or "/", parts.query, ""))


def check_uri(value: str) -> list[tuple[Level, str, str]]:
    """Generic URI checks. Returns ``(level, code, message)`` tuples."""
    problems: list[tuple[Level, str, str]] = []
    if any(ch.isspace() for ch in value):
        problems.append((Level.ERROR, "invalid-uri", f"URI contains whitespace: {value!r}"))
        return problems
    match = _SCHEME_RE.match(value)
    if match is None:
        problems.append((Level.ERROR, "invalid-uri", f"not a URI (no scheme): {value!r}"))
        return problems
    scheme = match.group(1).lower()
    if scheme == "http":
        problems.append(
            (Level.ERROR, "insecure-uri", f"web URIs must use https, not http: {value}")
        )
    elif scheme == "https":
        try:
            host = urlsplit(value).hostname
        except ValueError:
            host = None
        if not host:
            problems.append((Level.ERROR, "invalid-uri", f"https URI has no host: {value}"))
    return problems


def validate(
    doc: SecurityTxt,
    *,
    now: datetime | None = None,
    source_url: str | None = None,
    requested_url: str | None = None,
) -> list[Finding]:
    """Return every finding for ``doc``: parse problems first, then RFC 9116 rules.

    ``source_url`` is the URL the file was finally retrieved from and
    ``requested_url`` the URL that was asked for (they differ after a
    redirect). When given, the Canonical field must list one of them.
    """
    now = now or datetime.now(timezone.utc)
    findings = list(doc.findings)
    counts = Counter(f.key for f in doc.fields)

    for f in doc.fields:
        registered = KNOWN_FIELDS.get(f.key)
        if registered is None:
            findings.append(
                Finding(Level.WARNING, "unknown-field", f"unknown field '{f.name}'", f.line)
            )
        elif f.name != registered:
            findings.append(
                Finding(
                    Level.INFO,
                    "field-name-case",
                    f"field '{f.name}' is usually written '{registered}'",
                    f.line,
                )
            )

    for key in SINGLE_OCCURRENCE:
        if counts[key] > 1:
            for dup in [f for f in doc.fields if f.key == key][1:]:
                findings.append(
                    Finding(
                        Level.ERROR,
                        "duplicate-field",
                        f"'{KNOWN_FIELDS[key]}' must not appear more than once",
                        dup.line,
                    )
                )

    if not counts["contact"]:
        findings.append(
            Finding(Level.ERROR, "missing-contact", "required field 'Contact' is missing")
        )
    if not counts["expires"]:
        findings.append(
            Finding(Level.ERROR, "missing-expires", "required field 'Expires' is missing")
        )

    seen_expires = False
    seen_languages = False
    for f in doc.fields:
        if f.key == "expires" and not seen_expires:
            seen_expires = True
            findings.extend(_check_expires(f, now))
        elif f.key == "preferred-languages" and not seen_languages:
            seen_languages = True
            findings.extend(_check_languages(f))
        elif f.key in URI_FIELDS:
            findings.extend(_check_uri_field(f))

    findings.extend(_check_canonical(doc, source_url, requested_url))
    return findings


def _check_expires(f: Field, now: datetime) -> list[Finding]:
    try:
        expires = parse_rfc3339(f.value)
    except ValueError as exc:
        return [Finding(Level.ERROR, "invalid-expires", f"invalid Expires value: {exc}", f.line)]
    if expires <= now:
        return [
            Finding(
                Level.ERROR,
                "expired",
                f"the file expired on {expires.isoformat()}",
                f.line,
            )
        ]
    ahead = expires - now
    if ahead > MAX_EXPIRES_AHEAD:
        return [
            Finding(
                Level.WARNING,
                "expires-too-far",
                f"Expires is {ahead.days} days ahead; RFC 9116 recommends less than a year",
                f.line,
            )
        ]
    if ahead < EXPIRES_SOON:
        return [
            Finding(
                Level.INFO,
                "expires-soon",
                f"the file expires in {ahead.days} day(s)",
                f.line,
            )
        ]
    return []


def _check_languages(f: Field) -> list[Finding]:
    findings: list[Finding] = []
    for tag in f.value.split(","):
        tag = tag.strip()
        if not tag:
            findings.append(
                Finding(
                    Level.ERROR,
                    "invalid-language",
                    "empty entry in Preferred-Languages",
                    f.line,
                )
            )
        elif not _LANG_TAG_RE.match(tag):
            findings.append(
                Finding(
                    Level.ERROR,
                    "invalid-language",
                    f"'{tag}' is not a valid language tag (RFC 5646)",
                    f.line,
                )
            )
    return findings


def _check_uri_field(f: Field) -> list[Finding]:
    findings: list[Finding] = []
    value = f.value
    name = KNOWN_FIELDS[f.key]

    if f.key == "encryption" and value.startswith("-----BEGIN"):
        return [
            Finding(
                Level.ERROR,
                "inline-key",
                "Encryption must point to a key (URI), not contain the key itself",
                f.line,
            )
        ]
    if f.key == "contact" and "@" in value and _SCHEME_RE.match(value) is None:
        return [
            Finding(
                Level.ERROR,
                "invalid-uri",
                f"email contacts must be written as a URI: mailto:{value}",
                f.line,
            )
        ]

    problems = check_uri(value)
    for level, code, message in problems:
        findings.append(Finding(level, code, f"{name}: {message}", f.line))
    if problems:
        return findings

    scheme = value.split(":", 1)[0].lower()
    if f.key == "contact" and scheme == "mailto" and "@" not in value:
        findings.append(
            Finding(Level.ERROR, "invalid-uri", f"mailto URI has no address: {value}", f.line)
        )
    if f.key in ("canonical", "csaf", "policy", "acknowledgments", "hiring") and scheme != "https":
        level = Level.ERROR if f.key in ("canonical", "csaf") else Level.WARNING
        findings.append(
            Finding(
                level,
                "unexpected-scheme",
                f"{name} is expected to be an https URI, got '{scheme}:'",
                f.line,
            )
        )
    if f.key == "csaf" and scheme == "https":
        path = urlsplit(value).path
        if not path.endswith("/provider-metadata.json"):
            findings.append(
                Finding(
                    Level.WARNING,
                    "csaf-not-provider-metadata",
                    "CSAF should point to a provider-metadata.json file",
                    f.line,
                )
            )
    return findings


def _check_canonical(
    doc: SecurityTxt, source_url: str | None, requested_url: str | None
) -> list[Finding]:
    canonical = [f for f in doc.fields if f.key == "canonical"]
    if not canonical:
        if doc.signed:
            return [
                Finding(
                    Level.WARNING,
                    "signed-without-canonical",
                    "signed files should include a Canonical field so the signature "
                    "cannot be replayed from another location",
                )
            ]
        return []
    candidates = {normalize_url(u) for u in (source_url, requested_url) if u}
    if not candidates:
        return []
    listed: set[str] = set()
    for f in canonical:
        try:
            listed.add(normalize_url(f.value))
        except ValueError:
            continue
    if listed & candidates:
        return []
    where = source_url or requested_url
    return [
        Finding(
            Level.ERROR,
            "canonical-mismatch",
            f"the file was retrieved from {where}, which is not listed in Canonical",
            canonical[0].line,
        )
    ]
