"""End-to-end signature checks with a real gpg binary (skipped when unavailable)."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from securitytxt import check_bytes
from tests.helpers import future

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("gpg") is None,
    reason="needs a gpg binary on a POSIX system",
)


@pytest.fixture
def keyring(tmp_path: Path) -> tuple[str, Any, str]:
    gnupg: Any = pytest.importorskip("gnupg")
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    gpg = gnupg.GPG(gnupghome=str(home))
    params = gpg.gen_key_input(
        key_type="EDDSA",
        key_curve="ed25519",
        key_usage="sign",
        name_real="Security Team",
        name_email="security@example.com",
        expire_date="1d",
        no_protection=True,
    )
    key = gpg.gen_key(params)
    assert key.fingerprint, key.stderr
    return str(home), gpg, str(key.fingerprint)


def signed_file(gpg: Any, fingerprint: str) -> bytes:
    body = (
        "Contact: mailto:security@example.com\n"
        f"Expires: {future()}\n"
        "Canonical: https://example.com/.well-known/security.txt\n"
    )
    signed = gpg.sign(body, keyid=fingerprint, clearsign=True)
    assert signed.data, signed.stderr
    return bytes(signed.data)


def test_real_signature_is_verified(keyring: tuple[str, Any, str]) -> None:
    home, gpg, fingerprint = keyring
    data = signed_file(gpg, fingerprint)
    result = check_bytes(data, verify_signature=True, gnupghome=home)
    assert result.document is not None
    assert result.document.signed
    codes = [f.code for f in result.findings]
    assert "signature-valid" in codes
    assert fingerprint in " ".join(f.message for f in result.findings)
    assert result.valid


def test_tampered_signature_fails(keyring: tuple[str, Any, str]) -> None:
    home, gpg, fingerprint = keyring
    data = signed_file(gpg, fingerprint).replace(b"security@example.com", b"attacker@example.net")
    result = check_bytes(data, verify_signature=True, gnupghome=home)
    assert "signature-invalid" in [f.code for f in result.findings]
    assert not result.valid
