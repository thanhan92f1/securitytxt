from __future__ import annotations

import io
import sys
import types
from pathlib import Path

import pytest

from securitytxt import check_bytes, check_file, check_target, gpg
from securitytxt.gpg import GpgUnavailableError, verify_cleartext
from securitytxt.parser import SIGNATURE_BEGIN, SIGNATURE_END, SIGNED_BEGIN
from tests import fake_gnupg
from tests.helpers import NOW, NOW_EXPIRES, valid_body

SIGNED = (
    f"{SIGNED_BEGIN}\nHash: SHA256\n\n"
    "Contact: mailto:security@example.com\n"
    f"Expires: {NOW_EXPIRES}\n"
    "Canonical: https://example.com/.well-known/security.txt\n"
    f"{SIGNATURE_BEGIN}\n\nAAAA\n=BBBB\n{SIGNATURE_END}\n"
).encode()


def test_check_bytes_result_properties() -> None:
    result = check_bytes(valid_body(NOW_EXPIRES, "X-Foo: bar\n"), source="t", now=NOW)
    assert result.valid
    assert [f.code for f in result.warnings] == ["unknown-field"]
    assert result.errors == []
    assert result.expires is not None
    assert result.expires.year == 2026
    data = result.to_dict()
    assert data["valid"] is True
    assert data["signed"] is False
    assert data["warnings"] == 1
    assert data["http"] is None
    assert data["fields"] == {
        "Contact": ["mailto:security@example.com", "https://example.com/report"],
        "Expires": [NOW_EXPIRES],
        "X-Foo": ["bar"],
    }


def test_expires_property_handles_missing_and_invalid() -> None:
    assert check_bytes(b"Contact: mailto:a@example.com\n").expires is None
    bad = check_bytes(b"Contact: mailto:a@example.com\nExpires: soon\n")
    assert bad.expires is None
    assert not bad.valid


def test_check_file(tmp_path: Path) -> None:
    path = tmp_path / "security.txt"
    path.write_bytes(valid_body())
    result = check_file(path)
    assert result.valid
    assert result.kind == "file"
    assert result.source == str(path)


def test_check_missing_file_is_unreachable(tmp_path: Path) -> None:
    result = check_file(tmp_path / "missing.txt")
    assert result.unreachable
    assert [f.code for f in result.findings] == ["read-failed"]
    assert not result.valid
    assert result.expires is None
    assert result.to_dict()["fields"] == {}


def test_check_target_dispatches_to_file(tmp_path: Path) -> None:
    path = tmp_path / "security.txt"
    path.write_bytes(valid_body())
    assert check_target(str(path)).kind == "file"


def test_check_target_reads_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(valid_body())))
    result = check_target("-")
    assert result.kind == "stdin"
    assert result.valid


def test_signed_file_without_verification() -> None:
    result = check_bytes(SIGNED, now=NOW)
    assert result.valid
    assert result.findings == []
    assert result.to_dict()["signed"] is True


def test_signature_verification_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    module, calls = fake_gnupg.make_module(valid=True)
    monkeypatch.setitem(sys.modules, "gnupg", module)
    result = check_bytes(SIGNED, now=NOW, verify_signature=True, gnupghome="/tmp/keys")
    assert result.valid
    assert [f.code for f in result.findings] == ["signature-valid"]
    assert "Security Team" in result.findings[0].message
    assert calls[0] == {"gnupghome": "/tmp/keys"}
    assert calls[1] == {"data": SIGNED.decode()}


def test_signature_verification_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    module, _ = fake_gnupg.make_module(valid=False)
    monkeypatch.setitem(sys.modules, "gnupg", module)
    result = check_bytes(SIGNED, now=NOW, verify_signature=True)
    assert not result.valid
    assert [f.code for f in result.findings] == ["signature-invalid"]
    assert "signature bad" in result.findings[0].message


def test_signature_verification_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> types.ModuleType:
        raise ModuleNotFoundError(f"No module named {name!r}")

    monkeypatch.setattr(gpg, "importlib", types.SimpleNamespace(import_module=missing))
    result = check_bytes(SIGNED, now=NOW, verify_signature=True)
    assert result.valid
    assert [f.code for f in result.findings] == ["signature-not-verified"]


def test_verification_skipped_for_unsigned_files(monkeypatch: pytest.MonkeyPatch) -> None:
    module, calls = fake_gnupg.make_module()
    monkeypatch.setitem(sys.modules, "gnupg", module)
    result = check_bytes(valid_body(NOW_EXPIRES), now=NOW, verify_signature=True)
    assert result.findings == []
    assert calls == []


def test_verify_cleartext_without_gpg_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    module, _ = fake_gnupg.make_module(fail_init=OSError("gpg not found"))
    monkeypatch.setitem(sys.modules, "gnupg", module)
    with pytest.raises(GpgUnavailableError, match="gpg not found"):
        verify_cleartext("x")


def test_verify_cleartext_uses_default_home(monkeypatch: pytest.MonkeyPatch) -> None:
    module, calls = fake_gnupg.make_module()
    monkeypatch.setitem(sys.modules, "gnupg", module)
    status = verify_cleartext("signed text")
    assert status.valid
    assert status.fingerprint is not None
    assert calls[0] == {"gnupghome": None}
