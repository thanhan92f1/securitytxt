"""Optional OpenPGP signature verification through ``python-gnupg``.

Install the extra with ``pip install "securitytxt[gpg]"``; a ``gpg`` binary
must also be on ``PATH``. The public key of the signer has to be in the
keyring already: nothing is downloaded automatically.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass


class GpgUnavailableError(RuntimeError):
    """python-gnupg or the gpg binary is not available."""


@dataclass(frozen=True)
class SignatureStatus:
    """Result of verifying a cleartext signature."""

    valid: bool
    status: str | None
    fingerprint: str | None
    username: str | None


def verify_cleartext(text: str, *, gnupghome: str | None = None) -> SignatureStatus:
    """Verify an OpenPGP cleartext-signed document with the local keyring."""
    try:
        gnupg = importlib.import_module("gnupg")
    except ImportError as exc:
        raise GpgUnavailableError(
            "python-gnupg is not installed (pip install 'securitytxt[gpg]')"
        ) from exc
    try:
        gpg = gnupg.GPG(gnupghome=gnupghome) if gnupghome else gnupg.GPG()
    except (OSError, ValueError, RuntimeError) as exc:
        raise GpgUnavailableError(f"the gpg binary cannot be used: {exc}") from exc
    verified = gpg.verify(text)
    return SignatureStatus(
        valid=bool(verified.valid),
        status=str(verified.status) if verified.status else None,
        fingerprint=str(verified.fingerprint) if verified.fingerprint else None,
        username=str(verified.username) if verified.username else None,
    )
