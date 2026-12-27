"""Human-readable and JSON renderings of check results."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from securitytxt.check import CheckResult
from securitytxt.model import Level

_ORDER = {Level.ERROR: 0, Level.WARNING: 1, Level.INFO: 2}


def render_text(result: CheckResult, *, now: datetime | None = None, verbose: bool = False) -> str:
    """A short report. Informational findings are shown only with ``verbose``."""
    now = now or datetime.now(timezone.utc)
    lines = [f"security.txt check: {result.source}"]
    if result.url and result.url != result.source:
        lines.append(f"  retrieved from: {result.url}")
    attempt = result.fetch.attempt if result.fetch else None
    if attempt is not None and attempt.status is not None:
        lines.append(f"  HTTP {attempt.status}, Content-Type: {attempt.content_type or '-'}")
        for hop in attempt.redirects:
            lines.append(f"  redirect {hop.status}: {hop.url} -> {hop.location}")
    doc = result.document
    if doc is not None:
        lines.append(f"  signed: {'yes' if doc.signed else 'no'}")
        for contact in doc.get("Contact"):
            lines.append(f"  contact: {contact}")
        expires = result.expires
        if expires is not None:
            days = (expires - now).days
            when = f"in {days} day(s)" if days >= 0 else f"{-days} day(s) ago"
            lines.append(f"  expires: {expires.isoformat()} ({when})")

    shown = [f for f in result.findings if verbose or f.level is not Level.INFO]
    shown.sort(key=lambda f: (_ORDER[f.level], f.line or 0))
    if shown:
        lines.append("")
    for finding in shown:
        where = f"line {finding.line}: " if finding.line else ""
        lines.append(
            f"  {finding.level.value.upper():<7} {finding.code}: {where}{finding.message}"
        )

    errors, warnings = len(result.errors), len(result.warnings)
    verdict = "VALID" if result.valid else "INVALID"
    lines.append("")
    lines.append(f"Result: {verdict} ({errors} error(s), {warnings} warning(s))")
    return "\n".join(lines) + "\n"


def render_json(results: list[CheckResult]) -> str:
    """JSON for one result (an object) or several (an array)."""
    payload: object = results[0].to_dict() if len(results) == 1 else [r.to_dict() for r in results]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
