"""Build a security.txt file from options or a TOML file."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

from securitytxt.validator import parse_rfc3339

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised only on Python 3.10
    import tomli as tomllib

#: Default lifetime of a generated file when no Expires is given.
DEFAULT_EXPIRES_DAYS = 180

_LIST_KEYS = (
    "contact",
    "encryption",
    "acknowledgments",
    "preferred_languages",
    "canonical",
    "policy",
    "hiring",
    "csaf",
    "comment",
)
_PHONE_RE = re.compile(r"^\+[0-9][0-9 ().-]{3,}$")


class ConfigError(ValueError):
    """The options or the TOML file are not usable."""


@dataclass
class GenerateOptions:
    """Values for a generated file. List fields may hold several entries."""

    contact: list[str] = field(default_factory=list)
    expires: datetime | None = None
    expires_in_days: int = DEFAULT_EXPIRES_DAYS
    encryption: list[str] = field(default_factory=list)
    acknowledgments: list[str] = field(default_factory=list)
    preferred_languages: list[str] = field(default_factory=list)
    canonical: list[str] = field(default_factory=list)
    policy: list[str] = field(default_factory=list)
    hiring: list[str] = field(default_factory=list)
    csaf: list[str] = field(default_factory=list)
    comment: list[str] = field(default_factory=list)


def normalize_contact(value: str) -> str:
    """Turn a bare email address into ``mailto:`` and a ``+`` number into ``tel:``."""
    value = value.strip()
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
        return value
    if "@" in value:
        return f"mailto:{value}"
    if _PHONE_RE.match(value):
        return "tel:" + re.sub(r"[ ().]", "", value)
    return value


def parse_expires(value: str) -> datetime:
    """Accept an RFC 3339 timestamp or a plain ``YYYY-MM-DD`` date (midnight UTC)."""
    value = value.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        try:
            return datetime.combine(date.fromisoformat(value), time(0, 0), tzinfo=timezone.utc)
        except ValueError as exc:
            raise ConfigError(f"invalid expires date {value!r}: {exc}") from exc
    try:
        return parse_rfc3339(value)
    except ValueError as exc:
        raise ConfigError(f"invalid expires value {value!r}: {exc}") from exc


def format_expires(value: datetime) -> str:
    """Format as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate(options: GenerateOptions, *, now: datetime | None = None, crlf: bool = False) -> str:
    """Render the file. Raises :class:`ConfigError` if no Contact is given."""
    contacts = [normalize_contact(c) for c in options.contact if c.strip()]
    if not contacts:
        raise ConfigError("at least one contact is required")
    if options.expires is not None:
        expires = options.expires
    else:
        if options.expires_in_days <= 0:
            raise ConfigError("expires_in_days must be a positive number of days")
        now = now or datetime.now(timezone.utc)
        expires = now.replace(microsecond=0) + timedelta(days=options.expires_in_days)

    lines: list[str] = []
    for comment in options.comment:
        for part in comment.splitlines() or [""]:
            lines.append(f"# {part}".rstrip())
    if lines:
        lines.append("")
    lines += [f"Contact: {c}" for c in contacts]
    lines.append(f"Expires: {format_expires(expires)}")
    lines += [f"Encryption: {v}" for v in options.encryption]
    lines += [f"Acknowledgments: {v}" for v in options.acknowledgments]
    if options.preferred_languages:
        tags = [t.strip() for item in options.preferred_languages for t in item.split(",")]
        lines.append("Preferred-Languages: " + ", ".join(t for t in tags if t))
    lines += [f"Canonical: {v}" for v in options.canonical]
    lines += [f"Policy: {v}" for v in options.policy]
    lines += [f"Hiring: {v}" for v in options.hiring]
    lines += [f"CSAF: {v}" for v in options.csaf]
    eol = "\r\n" if crlf else "\n"
    return eol.join(lines) + eol


def load_toml(text: str) -> GenerateOptions:
    """Read options from TOML. Keys mirror the field names in snake_case."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from exc
    return options_from_mapping(data)


def options_from_mapping(data: dict[str, Any]) -> GenerateOptions:
    """Build options from a mapping such as a parsed TOML document."""
    allowed = {*_LIST_KEYS, "expires", "expires_in_days"}
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"unknown key(s): {', '.join(unknown)}")
    options = GenerateOptions()
    for key in _LIST_KEYS:
        if key in data:
            setattr(options, key, _as_list(key, data[key]))
    if "expires" in data:
        options.expires = _as_datetime(data["expires"])
    if "expires_in_days" in data:
        days = data["expires_in_days"]
        if not isinstance(days, int) or isinstance(days, bool):
            raise ConfigError("expires_in_days must be an integer")
        options.expires_in_days = days
    return options


def _as_list(key: str, value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return [str(v) for v in value]
    raise ConfigError(f"{key} must be a string or a list of strings")


def _as_datetime(value: object) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime.combine(value, time(0, 0), tzinfo=timezone.utc)
    if isinstance(value, str):
        return parse_expires(value)
    raise ConfigError("expires must be a date, a date-time or a string")
