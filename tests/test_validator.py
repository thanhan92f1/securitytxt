from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from securitytxt.model import Finding, Level
from securitytxt.parser import SIGNATURE_BEGIN, SIGNATURE_END, SIGNED_BEGIN, parse
from securitytxt.validator import check_uri, normalize_url, parse_rfc3339, validate
from tests.helpers import NOW, NOW_EXPIRES

BASE = f"Contact: mailto:security@example.com\nExpires: {NOW_EXPIRES}\n"


def run(
    text: str, *, source_url: str | None = None, requested_url: str | None = None
) -> list[Finding]:
    return validate(parse(text), now=NOW, source_url=source_url, requested_url=requested_url)


def codes(findings: list[Finding], level: Level | None = None) -> list[str]:
    return [f.code for f in findings if level is None or f.level is level]


def test_minimal_file_is_valid() -> None:
    assert run(BASE) == []


def test_full_file_is_valid() -> None:
    text = BASE + (
        "Encryption: https://example.com/pgp-key.txt\n"
        "Encryption: openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f\n"
        "Encryption: dns:5d2d37ab76d47d36._openpgpkey.example.com?type=OPENPGPKEY\n"
        "Acknowledgments: https://example.com/hall-of-fame.html\n"
        "Preferred-Languages: en, fr-CA, zh-Hant\n"
        "Canonical: https://example.com/.well-known/security.txt\n"
        "Policy: https://example.com/disclosure-policy.html\n"
        "Hiring: https://example.com/jobs.html\n"
        "CSAF: https://example.com/.well-known/csaf/provider-metadata.json\n"
        "Contact: tel:+1-201-555-0123\n"
    )
    assert run(text) == []


def test_required_fields() -> None:
    assert codes(run("Policy: https://example.com/p\n")) == ["missing-contact", "missing-expires"]


def test_parse_findings_are_kept() -> None:
    assert codes(run(BASE + " bad\n")) == ["leading-whitespace"]


def test_duplicate_single_occurrence_fields() -> None:
    text = BASE + (
        "Expires: 2026-11-01T00:00:00Z\n"
        "Preferred-Languages: en\n"
        "Preferred-Languages: fr\n"
    )
    found = [(f.code, f.line) for f in run(text)]
    assert found == [("duplicate-field", 3), ("duplicate-field", 5)]


def test_multiple_contacts_and_canonicals_are_fine() -> None:
    text = BASE + "Contact: https://example.com/a\nCanonical: https://example.com/x\n" * 2
    assert run(text) == []


def test_unknown_field_and_case() -> None:
    findings = run(BASE + "X-Custom: yes\nPOLICY: https://example.com/p\n")
    assert codes(findings, Level.WARNING) == ["unknown-field"]
    assert codes(findings, Level.INFO) == ["field-name-case"]
    assert "'Policy'" in findings[1].message


@pytest.mark.parametrize(
    ("expires", "code", "level"),
    [
        ("2026-05-31T00:00:00Z", "expired", Level.ERROR),
        ("2026-06-01T12:00:00Z", "expired", Level.ERROR),
        ("2027-06-02T13:00:00Z", "expires-too-far", Level.WARNING),
        ("2026-06-10T00:00:00Z", "expires-soon", Level.INFO),
        ("2026-12-01", "invalid-expires", Level.ERROR),
        ("2026-12-01T00:00:00", "invalid-expires", Level.ERROR),
        ("2026-12-01 00:00:00", "invalid-expires", Level.ERROR),
        ("next tuesday", "invalid-expires", Level.ERROR),
        ("2026-02-30T00:00:00Z", "invalid-expires", Level.ERROR),
        ("2026-12-01T00:00:00+24:00", "invalid-expires", Level.ERROR),
        ("Tue, 01 Dec 2026 00:00:00 GMT", "invalid-expires", Level.ERROR),
    ],
)
def test_expires_problems(expires: str, code: str, level: Level) -> None:
    findings = run(f"Contact: mailto:a@example.com\nExpires: {expires}\n")
    assert [(f.code, f.level) for f in findings] == [(code, level)]
    assert findings[0].line == 2


def test_expires_hints() -> None:
    date_only = run("Contact: mailto:a@example.com\nExpires: 2026-12-01\n")[0]
    assert "date alone" in date_only.message
    no_zone = run("Contact: mailto:a@example.com\nExpires: 2026-12-01T10:00\n")[0]
    assert "timezone" in no_zone.message


def test_only_first_expires_is_evaluated() -> None:
    findings = run(BASE + "Expires: garbage\n")
    assert codes(findings) == ["duplicate-field"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-01T00:00:00Z", datetime(2026, 12, 1, tzinfo=timezone.utc)),
        ("2026-12-01t00:00:00z", datetime(2026, 12, 1, tzinfo=timezone.utc)),
        ("2026-12-01T02:00:00+02:00", datetime(2026, 12, 1, tzinfo=timezone.utc)),
        ("2026-11-30T19:30:00-04:30", datetime(2026, 12, 1, tzinfo=timezone.utc)),
        (
            "2026-12-01T00:00:00.25Z",
            datetime(2026, 12, 1, 0, 0, 0, 250000, tzinfo=timezone.utc),
        ),
        ("2016-12-31T23:59:60Z", datetime(2016, 12, 31, 23, 59, 59, tzinfo=timezone.utc)),
    ],
)
def test_parse_rfc3339(value: str, expected: datetime) -> None:
    parsed = parse_rfc3339(value)
    assert parsed == expected
    assert parsed.utcoffset() is not None


def test_parse_rfc3339_rejects_bad_offset_minutes() -> None:
    with pytest.raises(ValueError, match="offset"):
        parse_rfc3339("2026-12-01T00:00:00+05:75")


@pytest.mark.parametrize(
    ("line", "code"),
    [
        ("Contact: http://example.com/report", "insecure-uri"),
        ("Contact: security@example.com", "invalid-uri"),
        ("Contact: mailto:", "invalid-uri"),
        ("Contact: https://example.com/a b", "invalid-uri"),
        ("Contact: example.com/report", "invalid-uri"),
        ("Contact: https:///nohost", "invalid-uri"),
        ("Policy: http://example.com/policy", "insecure-uri"),
        ("Hiring: ftp://example.com/jobs", "unexpected-scheme"),
        ("Canonical: ftp://example.com/security.txt", "unexpected-scheme"),
        ("Encryption: -----BEGIN PGP PUBLIC KEY BLOCK-----", "inline-key"),
        ("Encryption: http://example.com/key.asc", "insecure-uri"),
        ("CSAF: https://example.com/csaf/index.html", "csaf-not-provider-metadata"),
        ("CSAF: mailto:csaf@example.com", "unexpected-scheme"),
        ("Preferred-Languages: en,,fr", "invalid-language"),
        ("Preferred-Languages: en_US", "invalid-language"),
        ("Preferred-Languages: english language", "invalid-language"),
    ],
)
def test_field_value_problems(line: str, code: str) -> None:
    findings = run(BASE + line + "\n")
    assert codes(findings) == [code]
    assert findings[0].line == 3


def test_scheme_levels() -> None:
    assert run(BASE + "Hiring: ftp://example.com/jobs\n")[0].level is Level.WARNING
    assert run(BASE + "Canonical: ftp://example.com/x\n")[0].level is Level.ERROR


def test_check_uri_direct() -> None:
    assert check_uri("https://example.com/") == []
    assert check_uri("mailto:a@example.com") == []
    assert [c for _, c, _ in check_uri("https://[::1/")] == ["invalid-uri"]


@pytest.mark.parametrize(
    ("url", "normal"),
    [
        (
            "HTTPS://Example.COM/.well-known/security.txt",
            "https://example.com/.well-known/security.txt",
        ),
        ("https://example.com:443/x", "https://example.com/x"),
        ("https://example.com:8443/x", "https://example.com:8443/x"),
        ("http://example.com:80", "http://example.com/"),
        ("https://[2001:DB8::1]/x#frag", "https://[2001:db8::1]/x"),
        ("https://example.com/x?a=1", "https://example.com/x?a=1"),
    ],
)
def test_normalize_url(url: str, normal: str) -> None:
    assert normalize_url(url) == normal


CANON = BASE + "Canonical: https://example.com/.well-known/security.txt\n"


def test_canonical_matches_source() -> None:
    assert run(CANON, source_url="https://EXAMPLE.com:443/.well-known/security.txt") == []


def test_canonical_mismatch() -> None:
    findings = run(CANON, source_url="https://example.net/.well-known/security.txt")
    assert codes(findings) == ["canonical-mismatch"]
    assert findings[0].line == 3
    assert "example.net" in findings[0].message


def test_canonical_matches_requested_url_after_redirect() -> None:
    findings = run(
        CANON,
        source_url="https://cdn.example.net/security.txt",
        requested_url="https://example.com/.well-known/security.txt",
    )
    assert findings == []


def test_canonical_not_checked_without_source() -> None:
    assert run(BASE + "Canonical: https://example.org/security.txt\n") == []


def test_invalid_canonical_does_not_crash_matching() -> None:
    findings = run(
        BASE + "Canonical: https://example.com:99999/x\n",
        source_url="https://example.com/.well-known/security.txt",
    )
    assert "canonical-mismatch" in codes(findings)


def test_signed_without_canonical_warns() -> None:
    text = (
        f"{SIGNED_BEGIN}\nHash: SHA256\n\n{BASE}{SIGNATURE_BEGIN}\n\nAAAA\n{SIGNATURE_END}\n"
    )
    findings = run(text)
    assert codes(findings) == ["signed-without-canonical"]
    assert findings[0].level is Level.WARNING


def test_default_now_is_the_real_clock() -> None:
    soon = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert validate(parse(f"Contact: mailto:a@example.com\nExpires: {soon}\n")) == []
