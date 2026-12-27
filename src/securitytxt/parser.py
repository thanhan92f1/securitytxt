"""Turn the bytes of a security.txt file into a :class:`SecurityTxt`.

The parser is lenient: it never raises on bad input. Anything that does not
follow the RFC 9116 grammar (or the OpenPGP cleartext framework of RFC 4880
section 7 for signed files) is recorded as a :class:`Finding` and parsing
carries on, so a single report can list every problem at once.
"""

from __future__ import annotations

import re

from securitytxt.model import Field, Finding, Level, SecurityTxt

SIGNED_BEGIN = "-----BEGIN PGP SIGNED MESSAGE-----"
SIGNATURE_BEGIN = "-----BEGIN PGP SIGNATURE-----"
SIGNATURE_END = "-----END PGP SIGNATURE-----"
_ARMOR_LINES = (SIGNED_BEGIN, SIGNATURE_BEGIN, SIGNATURE_END)

# field-name = 1*( %x21-39 / %x3B-7E )  -- any visible character except ":"
_FIELD_RE = re.compile(r"^([\x21-\x39\x3b-\x7e]+):[ \t]*(.*?)[ \t]*$")
_LINE_SPLIT_RE = re.compile(r"\r\n|\n|\r")

_UTF8_BOM = b"\xef\xbb\xbf"


def decode(data: bytes) -> tuple[str, list[Finding]]:
    """Decode the file as UTF-8, reporting a BOM or invalid byte sequences."""
    findings: list[Finding] = []
    if data.startswith(_UTF8_BOM):
        findings.append(
            Finding(Level.WARNING, "utf8-bom", "file starts with a UTF-8 byte order mark", 1)
        )
        data = data[len(_UTF8_BOM) :]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        line = data[: exc.start].count(b"\n") + 1
        findings.append(
            Finding(
                Level.ERROR,
                "invalid-utf8",
                f"file is not valid UTF-8 (byte offset {exc.start})",
                line,
            )
        )
        text = data.decode("utf-8", errors="replace")
    return text, findings


def check_line_endings(text: str) -> list[Finding]:
    """RFC 9116 allows LF or CRLF line endings; a bare CR is not a line ending."""
    findings: list[Finding] = []
    crlf = text.count("\r\n")
    bare_cr = text.count("\r") - crlf
    bare_lf = text.count("\n") - crlf
    if bare_cr:
        findings.append(
            Finding(
                Level.ERROR,
                "bare-cr",
                f"{bare_cr} line(s) end with a bare CR; use LF or CRLF",
            )
        )
    if crlf and bare_lf:
        findings.append(
            Finding(
                Level.WARNING,
                "mixed-line-endings",
                f"file mixes CRLF ({crlf}) and LF ({bare_lf}) line endings",
            )
        )
    if text and not text.endswith(("\n", "\r")):
        findings.append(
            Finding(
                Level.WARNING,
                "missing-final-newline",
                "the last line is not terminated by a line ending",
            )
        )
    return findings


def split_lines(text: str) -> list[str]:
    """Split on CRLF, LF or CR without keeping a phantom empty last line."""
    if not text:
        return []
    lines = _LINE_SPLIT_RE.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def parse(data: bytes | str) -> SecurityTxt:
    """Parse a security.txt file (signed or not). Never raises on bad content."""
    findings: list[Finding] = []
    if isinstance(data, bytes):
        text, findings = decode(data)
    else:
        text = data
        if text.startswith("\ufeff"):
            findings.append(
                Finding(Level.WARNING, "utf8-bom", "file starts with a byte order mark", 1)
            )
            text = text[1:]
    doc = SecurityTxt(raw=text)
    findings.extend(check_line_endings(text))
    lines = split_lines(text)

    first = next((i for i, line in enumerate(lines) if line.strip()), None)
    if first is None:
        findings.append(Finding(Level.ERROR, "empty-file", "the file is empty"))
        doc.findings = findings
        return doc

    if lines[first].rstrip() == SIGNED_BEGIN:
        doc.signed = True
        body = _unwrap_signed(lines, first, doc, findings)
    else:
        body = [(i + 1, line) for i, line in enumerate(lines)]
        for lineno, line in body:
            if line.rstrip() in _ARMOR_LINES:
                findings.append(
                    Finding(
                        Level.ERROR,
                        "misplaced-pgp-armor",
                        "OpenPGP armor line found, but the file does not start with "
                        f"'{SIGNED_BEGIN}'",
                        lineno,
                    )
                )
                break

    _parse_body(body, doc, findings)
    doc.findings = findings
    return doc


def _unwrap_signed(
    lines: list[str], start: int, doc: SecurityTxt, findings: list[Finding]
) -> list[tuple[int, str]]:
    """Extract the signed body of an OpenPGP cleartext signed message."""
    i = start + 1
    # Armor headers ("Hash: SHA256") run until the first empty line.
    while i < len(lines) and lines[i].strip():
        header = lines[i]
        name, sep, value = header.partition(":")
        if sep and name == "Hash":
            doc.hash_algorithms.extend(h.strip() for h in value.split(",") if h.strip())
        else:
            findings.append(
                Finding(
                    Level.ERROR,
                    "invalid-armor-header",
                    f"unexpected armor header in signed message: {header!r}",
                    i + 1,
                )
            )
        i += 1
    if i >= len(lines):
        findings.append(
            Finding(
                Level.ERROR,
                "truncated-signed-message",
                "signed message ends before its body",
                len(lines),
            )
        )
        return []
    i += 1  # the empty line separating headers from the body

    body: list[tuple[int, str]] = []
    signature_start: int | None = None
    while i < len(lines):
        line = lines[i]
        if line.rstrip() == SIGNATURE_BEGIN:
            signature_start = i
            break
        if line.startswith("- "):
            body.append((i + 1, line[2:]))
        else:
            if line.startswith("-"):
                findings.append(
                    Finding(
                        Level.ERROR,
                        "not-dash-escaped",
                        "line in a signed body starts with '-' but is not dash-escaped",
                        i + 1,
                    )
                )
            body.append((i + 1, line))
        i += 1

    if signature_start is None:
        findings.append(
            Finding(
                Level.ERROR,
                "missing-signature",
                f"signed message has no '{SIGNATURE_BEGIN}' block",
                len(lines),
            )
        )
        return body

    signature_end = next(
        (j for j in range(signature_start, len(lines)) if lines[j].rstrip() == SIGNATURE_END),
        None,
    )
    if signature_end is None:
        findings.append(
            Finding(
                Level.ERROR,
                "truncated-signature",
                f"signature block has no '{SIGNATURE_END}' line",
                len(lines),
            )
        )
        doc.signature = "\n".join(lines[signature_start:])
        return body

    doc.signature = "\n".join(lines[signature_start : signature_end + 1])
    for j in range(signature_end + 1, len(lines)):
        if lines[j].strip():
            findings.append(
                Finding(
                    Level.ERROR,
                    "content-after-signature",
                    "content after the end of the signature is not covered by it",
                    j + 1,
                )
            )
            break
    return body


def _parse_body(body: list[tuple[int, str]], doc: SecurityTxt, findings: list[Finding]) -> None:
    for lineno, line in body:
        if not line.strip():
            continue
        if line.startswith("#"):
            doc.comments.append((lineno, line[1:].strip()))
            continue
        if line[0] in " \t":
            findings.append(
                Finding(
                    Level.ERROR,
                    "leading-whitespace",
                    "line starts with whitespace (folded lines are not allowed)",
                    lineno,
                )
            )
            continue
        match = _FIELD_RE.match(line)
        if match is None:
            findings.append(
                Finding(
                    Level.ERROR,
                    "invalid-line",
                    f"line is neither a comment nor a 'Field: value' pair: {_clip(line)!r}",
                    lineno,
                )
            )
            continue
        name, value = match.group(1), match.group(2)
        if not value:
            findings.append(
                Finding(Level.ERROR, "empty-value", f"field '{name}' has no value", lineno)
            )
            continue
        doc.fields.append(Field(name, value, lineno))


def _clip(text: str, limit: int = 60) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."
