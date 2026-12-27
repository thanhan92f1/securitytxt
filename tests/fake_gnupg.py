"""A stand-in for the python-gnupg module, installed into sys.modules by tests."""

from __future__ import annotations

import types
from dataclasses import dataclass


@dataclass
class Verified:
    valid: bool
    status: str | None
    fingerprint: str | None
    username: str | None


def make_module(
    *, valid: bool = True, fail_init: Exception | None = None
) -> tuple[types.ModuleType, list[dict[str, object]]]:
    calls: list[dict[str, object]] = []

    class GPG:
        def __init__(self, gnupghome: str | None = None) -> None:
            if fail_init is not None:
                raise fail_init
            calls.append({"gnupghome": gnupghome})

        def verify(self, data: str) -> Verified:
            calls.append({"data": data})
            if valid:
                return Verified(
                    True,
                    "signature valid",
                    "0123456789ABCDEF0123456789ABCDEF01234567",
                    "Security Team <security@example.com>",
                )
            return Verified(False, "signature bad", None, None)

    module = types.ModuleType("gnupg")
    module.__dict__["GPG"] = GPG
    return module, calls
