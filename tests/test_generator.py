from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest

from securitytxt.generator import (
    ConfigError,
    GenerateOptions,
    format_expires,
    generate,
    load_toml,
    normalize_contact,
    options_from_mapping,
    parse_expires,
)
from securitytxt.parser import parse
from securitytxt.validator import validate
from tests.helpers import NOW


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("security@example.com", "mailto:security@example.com"),
        (" mailto:security@example.com ", "mailto:security@example.com"),
        ("https://example.com/report", "https://example.com/report"),
        ("+1 (201) 555-0123", "tel:+1201555-0123"),
        ("not a contact", "not a contact"),
    ],
)
def test_normalize_contact(value: str, expected: str) -> None:
    assert normalize_contact(value) == expected


def test_minimal_generation_uses_default_expiry() -> None:
    text = generate(GenerateOptions(contact=["security@example.com"]), now=NOW)
    assert text == (
        "Contact: mailto:security@example.com\n"
        "Expires: 2026-11-28T12:00:00Z\n"
    )
    assert validate(parse(text), now=NOW) == []


def test_full_generation_is_valid_and_ordered() -> None:
    options = GenerateOptions(
        contact=["security@example.com", "https://example.com/report"],
        expires=datetime(2026, 9, 1, 8, 30, tzinfo=timezone(timedelta(hours=2))),
        encryption=["https://example.com/pgp-key.txt"],
        acknowledgments=["https://example.com/thanks"],
        preferred_languages=["en, fr", "de"],
        canonical=["https://example.com/.well-known/security.txt"],
        policy=["https://example.com/policy"],
        hiring=["https://example.com/jobs"],
        csaf=["https://example.com/.well-known/csaf/provider-metadata.json"],
        comment=["Security contact for example.com", "Two\nlines"],
    )
    text = generate(options, now=NOW)
    assert text.splitlines() == [
        "# Security contact for example.com",
        "# Two",
        "# lines",
        "",
        "Contact: mailto:security@example.com",
        "Contact: https://example.com/report",
        "Expires: 2026-09-01T06:30:00Z",
        "Encryption: https://example.com/pgp-key.txt",
        "Acknowledgments: https://example.com/thanks",
        "Preferred-Languages: en, fr, de",
        "Canonical: https://example.com/.well-known/security.txt",
        "Policy: https://example.com/policy",
        "Hiring: https://example.com/jobs",
        "CSAF: https://example.com/.well-known/csaf/provider-metadata.json",
    ]
    assert validate(parse(text), now=NOW) == []


def test_crlf_and_empty_comment() -> None:
    text = generate(GenerateOptions(contact=["a@example.com"], comment=[""]), now=NOW, crlf=True)
    assert text.startswith("#\r\n\r\nContact:")
    assert text.endswith("Z\r\n")
    assert "\n" not in text.replace("\r\n", "")


def test_contact_is_required() -> None:
    with pytest.raises(ConfigError, match="contact"):
        generate(GenerateOptions(contact=["  "]))


def test_expiry_days_must_be_positive() -> None:
    with pytest.raises(ConfigError, match="positive"):
        generate(GenerateOptions(contact=["a@example.com"], expires_in_days=0))


def test_naive_expires_is_treated_as_utc() -> None:
    assert format_expires(datetime(2027, 1, 2, 3, 4, 5)) == "2027-01-02T03:04:05Z"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2027-01-31", datetime(2027, 1, 31, tzinfo=timezone.utc)),
        ("2027-01-31T10:00:00+01:00", datetime(2027, 1, 31, 9, tzinfo=timezone.utc)),
    ],
)
def test_parse_expires(value: str, expected: datetime) -> None:
    assert parse_expires(value) == expected


@pytest.mark.parametrize("value", ["2027-02-30", "tomorrow", "2027-01-31T10:00"])
def test_parse_expires_errors(value: str) -> None:
    with pytest.raises(ConfigError):
        parse_expires(value)


def test_load_toml() -> None:
    options = load_toml(
        """
contact = ["security@example.com", "https://example.com/report"]
expires = 2027-03-01T00:00:00Z
encryption = "https://example.com/pgp-key.txt"
preferred_languages = ["en", "nl"]
comment = "Generated from TOML"
"""
    )
    assert options.contact == ["security@example.com", "https://example.com/report"]
    assert options.expires == datetime(2027, 3, 1, tzinfo=timezone.utc)
    assert options.encryption == ["https://example.com/pgp-key.txt"]
    assert options.comment == ["Generated from TOML"]
    text = generate(options, now=NOW)
    assert "Preferred-Languages: en, nl\n" in text


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (date(2027, 3, 1), datetime(2027, 3, 1, tzinfo=timezone.utc)),
        (datetime(2027, 3, 1, 5), datetime(2027, 3, 1, 5, tzinfo=timezone.utc)),
        ("2027-03-01", datetime(2027, 3, 1, tzinfo=timezone.utc)),
    ],
)
def test_expires_value_types(value: object, expected: datetime) -> None:
    options = options_from_mapping({"contact": "a@example.com", "expires": value})
    assert options.expires == expected


def test_expires_in_days_from_mapping() -> None:
    options = options_from_mapping({"contact": "a@example.com", "expires_in_days": 30})
    assert "Expires: 2026-07-01T12:00:00Z" in generate(options, now=NOW)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"contacts": "a@example.com"}, "unknown key"),
        ({"contact": 5}, "list of strings"),
        ({"contact": ["a@example.com", 5]}, "list of strings"),
        ({"contact": "a@example.com", "expires": 5}, "expires must be"),
        ({"contact": "a@example.com", "expires_in_days": "30"}, "integer"),
        ({"contact": "a@example.com", "expires_in_days": True}, "integer"),
    ],
)
def test_mapping_errors(data: dict[str, object], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        options_from_mapping(data)


def test_invalid_toml() -> None:
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_toml("contact = [")
