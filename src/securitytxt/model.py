"""Data types shared by the parser, the validator and the reports."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


#: Registered field names (RFC 9116 section 2.5 and the IANA registry), keyed
#: by their lower-case form.
KNOWN_FIELDS: dict[str, str] = {
    "acknowledgments": "Acknowledgments",
    "canonical": "Canonical",
    "contact": "Contact",
    "csaf": "CSAF",
    "encryption": "Encryption",
    "expires": "Expires",
    "hiring": "Hiring",
    "policy": "Policy",
    "preferred-languages": "Preferred-Languages",
}


class Level(str, enum.Enum):
    """Severity of a finding."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    """One problem (or remark) about a security.txt file or the way it is served.

    ``code`` is a stable, machine-readable identifier such as ``missing-contact``;
    ``line`` is the 1-based line number in the original file when it applies.
    """

    level: Level
    code: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "level": self.level.value,
            "code": self.code,
            "message": self.message,
            "line": self.line,
        }


@dataclass(frozen=True)
class Field:
    """A ``Name: value`` line. ``name`` keeps the spelling used in the file."""

    name: str
    value: str
    line: int

    @property
    def key(self) -> str:
        """Lower-case field name; RFC 9116 field names are case-insensitive."""
        return self.name.lower()


@dataclass
class SecurityTxt:
    """A parsed security.txt file.

    For an OpenPGP cleartext-signed file, ``fields`` and ``comments`` come from
    the signed body (with dash-escaping removed) and ``signature`` holds the
    armored signature block. ``raw`` is the decoded text of the whole file,
    which is what a signature check needs.
    """

    raw: str
    fields: list[Field] = field(default_factory=list)
    comments: list[tuple[int, str]] = field(default_factory=list)
    signed: bool = False
    hash_algorithms: list[str] = field(default_factory=list)
    signature: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def get(self, name: str) -> list[str]:
        """All values of a field, in file order (case-insensitive name)."""
        key = name.lower()
        return [f.value for f in self.fields if f.key == key]

    def first(self, name: str) -> str | None:
        """The first value of a field, or ``None``."""
        values = self.get(name)
        return values[0] if values else None

    def as_dict(self) -> dict[str, list[str]]:
        """Field values grouped by the registered (or first seen) field name."""
        out: dict[str, list[str]] = {}
        for f in self.fields:
            out.setdefault(KNOWN_FIELDS.get(f.key, f.name), []).append(f.value)
        return out
