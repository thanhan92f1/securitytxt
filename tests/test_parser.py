from __future__ import annotations

import pytest

from securitytxt.model import Level, SecurityTxt
from securitytxt.parser import (
    SIGNATURE_BEGIN,
    SIGNATURE_END,
    SIGNED_BEGIN,
    check_line_endings,
    parse,
    split_lines,
)

SIGNATURE = f"""{SIGNATURE_BEGIN}

iHUEARYKAB0WIQRexampleexampleexampleexampleAAoJEexample
=abcd
{SIGNATURE_END}
"""


def codes(doc: SecurityTxt) -> list[str]:
    return [f.code for f in doc.findings]


def test_parses_fields_comments_and_line_numbers() -> None:
    doc = parse(
        b"# Our policy\n"
        b"Contact: mailto:security@example.com\n"
        b"\n"
        b"contact: https://example.com/report\n"
        b"Expires: 2026-12-01T00:00:00Z\n"
    )
    assert doc.findings == []
    assert [(f.name, f.line) for f in doc.fields] == [
        ("Contact", 2),
        ("contact", 4),
        ("Expires", 5),
    ]
    assert doc.comments == [(1, "Our policy")]
    assert doc.get("CONTACT") == ["mailto:security@example.com", "https://example.com/report"]
    assert doc.first("expires") == "2026-12-01T00:00:00Z"
    assert doc.first("Policy") is None
    assert doc.as_dict()["Contact"] == doc.get("contact")
    assert not doc.signed


def test_value_may_contain_colons_and_is_trimmed() -> None:
    doc = parse("Contact:   https://example.com:8443/report \t\n")
    assert doc.fields[0].value == "https://example.com:8443/report"


def test_crlf_is_accepted() -> None:
    doc = parse(b"Contact: mailto:a@example.com\r\nExpires: 2026-12-01T00:00:00Z\r\n")
    assert doc.findings == []
    assert len(doc.fields) == 2


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a\r\nb\n", ["mixed-line-endings"]),
        ("a\rb\n", ["bare-cr"]),
        ("a\nb", ["missing-final-newline"]),
        ("a\nb\n", []),
        ("", []),
    ],
)
def test_line_endings(text: str, expected: list[str]) -> None:
    assert [f.code for f in check_line_endings(text)] == expected


def test_split_lines_handles_every_line_ending() -> None:
    assert split_lines("a\r\nb\nc\rd\n") == ["a", "b", "c", "d"]
    assert split_lines("a\n\n") == ["a", ""]
    assert split_lines("") == []


def test_bom_is_reported_and_stripped() -> None:
    doc = parse(b"\xef\xbb\xbfContact: mailto:a@example.com\n")
    assert codes(doc) == ["utf8-bom"]
    assert doc.fields[0].name == "Contact"
    doc = parse("\ufeffContact: mailto:a@example.com\n")
    assert codes(doc) == ["utf8-bom"]
    assert doc.fields[0].name == "Contact"


def test_invalid_utf8_is_an_error_with_line_number() -> None:
    doc = parse(b"Contact: mailto:a@example.com\nPolicy: https://example.com/\xff\n")
    finding = doc.findings[0]
    assert finding.code == "invalid-utf8"
    assert finding.level is Level.ERROR
    assert finding.line == 2
    assert doc.fields[1].value.endswith("\ufffd")


@pytest.mark.parametrize("data", [b"", b"\n\n  \n"])
def test_empty_file(data: bytes) -> None:
    assert "empty-file" in codes(parse(data))


def test_invalid_lines() -> None:
    doc = parse(
        "Contact: mailto:a@example.com\n"
        " Policy: https://example.com/policy\n"
        "this is not a field\n"
        "Hiring:\n"
        ": no name\n"
        "Bad Name: x\n"
    )
    found = [(f.code, f.line) for f in doc.findings]
    assert found == [
        ("leading-whitespace", 2),
        ("invalid-line", 3),
        ("empty-value", 4),
        ("invalid-line", 5),
        ("invalid-line", 6),
    ]
    assert [f.name for f in doc.fields] == ["Contact"]


def test_long_invalid_line_is_clipped_in_message() -> None:
    doc = parse("x" * 200 + "\n")
    assert "..." in doc.findings[0].message
    assert len(doc.findings[0].message) < 120


def test_signed_file_is_unwrapped() -> None:
    text = (
        f"{SIGNED_BEGIN}\n"
        "Hash: SHA256, SHA512\n"
        "\n"
        "# comment\n"
        "Contact: mailto:security@example.com\n"
        "- Expires: 2026-12-01T00:00:00Z\n"
        "Canonical: https://example.com/.well-known/security.txt\n"
        f"{SIGNATURE}"
    )
    doc = parse(text)
    assert doc.findings == []
    assert doc.signed
    assert doc.hash_algorithms == ["SHA256", "SHA512"]
    assert doc.first("Expires") == "2026-12-01T00:00:00Z"
    assert doc.fields[1].line == 6
    assert doc.signature is not None
    assert doc.signature.startswith(SIGNATURE_BEGIN)
    assert doc.signature.endswith(SIGNATURE_END)
    assert doc.raw == text


def test_signed_file_with_leading_blank_lines_and_crlf() -> None:
    text = f"\r\n{SIGNED_BEGIN}\r\nHash: SHA256\r\n\r\nContact: mailto:a@example.com\r\n" + (
        SIGNATURE.replace("\n", "\r\n")
    )
    doc = parse(text)
    assert doc.signed
    assert doc.findings == []
    assert doc.get("Contact") == ["mailto:a@example.com"]


def test_signed_file_problems() -> None:
    text = (
        f"{SIGNED_BEGIN}\n"
        "Hash: SHA256\n"
        "Comment: not allowed here\n"
        "\n"
        "Contact: mailto:a@example.com\n"
        "-Expires: 2026-12-01T00:00:00Z\n"
        f"{SIGNATURE}"
        "Policy: https://example.com/unsigned\n"
    )
    doc = parse(text)
    assert [(f.code, f.line) for f in doc.findings] == [
        ("invalid-armor-header", 3),
        ("not-dash-escaped", 6),
        ("content-after-signature", 12),
    ]
    # Unsigned trailing content is never parsed as a field.
    assert doc.get("Policy") == []


def test_signed_file_without_signature() -> None:
    doc = parse(f"{SIGNED_BEGIN}\nHash: SHA256\n\nContact: mailto:a@example.com\n")
    assert codes(doc) == ["missing-signature"]
    assert doc.get("Contact") == ["mailto:a@example.com"]
    assert doc.signature is None


def test_signed_file_with_truncated_signature() -> None:
    doc = parse(
        f"{SIGNED_BEGIN}\nHash: SHA256\n\nContact: mailto:a@example.com\n{SIGNATURE_BEGIN}\nabc\n"
    )
    assert codes(doc) == ["truncated-signature"]
    assert doc.signature is not None


def test_signed_message_without_body() -> None:
    doc = parse(f"{SIGNED_BEGIN}\nHash: SHA256\n")
    assert codes(doc) == ["truncated-signed-message"]
    assert doc.fields == []


def test_armor_in_unsigned_file() -> None:
    doc = parse(f"Contact: mailto:a@example.com\n{SIGNATURE}")
    assert "misplaced-pgp-armor" in codes(doc)
    assert not doc.signed
