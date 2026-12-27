from __future__ import annotations

import io
import json
import runpy
import sys
from pathlib import Path

import httpx
import pytest

from securitytxt import fetcher
from securitytxt.cli import main
from securitytxt.parser import parse
from securitytxt.validator import validate
from tests.helpers import WELL_KNOWN, MockServer, Route, future, valid_body


@pytest.fixture
def mocked(monkeypatch: pytest.MonkeyPatch, server: MockServer) -> MockServer:
    """Make the CLI talk to the mock server instead of the network."""

    def factory(timeout: float = fetcher.DEFAULT_TIMEOUT) -> httpx.Client:
        return server.client()

    monkeypatch.setattr(fetcher, "make_client", factory)
    return server


def write(tmp_path: Path, data: bytes, name: str = "security.txt") -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_check_valid_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", write(tmp_path, valid_body())]) == 0
    out = capsys.readouterr().out
    assert "Result: VALID (0 error(s), 0 warning(s))" in out
    assert "contact: mailto:security@example.com" in out
    assert "signed: no" in out


def test_check_invalid_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, b"Contact: http://example.com/\nExpires: 2020-01-01T00:00:00Z\n")
    assert main(["check", path]) == 1
    out = capsys.readouterr().out
    assert "ERROR   insecure-uri: line 1:" in out
    assert "ERROR   expired: line 2:" in out
    assert "day(s) ago" in out
    assert "Result: INVALID (2 error(s), 0 warning(s))" in out


def test_strict_and_verbose(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, valid_body(extra="contact: https://example.com/x\nX-Thing: 1\n"))
    assert main(["check", path]) == 0
    assert "field-name-case" not in capsys.readouterr().out
    assert main(["check", "--strict", "--verbose", path]) == 1
    out = capsys.readouterr().out
    assert "WARNING unknown-field" in out
    assert "INFO    field-name-case" in out


def test_check_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--format", "json", write(tmp_path, valid_body())]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["valid"] is True
    assert data["kind"] == "file"
    assert data["fields"]["Contact"][0] == "mailto:security@example.com"


def test_check_unreachable_exit_code(mocked: MockServer) -> None:
    # Not an existing file, so it is treated as a domain; nothing answers.
    error = httpx.ConnectError("name resolution failed")
    mocked.routes["https://nothing.test/.well-known/security.txt"] = Route(error=error)
    mocked.routes["https://nothing.test/security.txt"] = Route(error=error)
    assert main(["check", "nothing.test"]) == 2


def test_check_domain(mocked: MockServer, capsys: pytest.CaptureFixture[str]) -> None:
    mocked.routes["https://example.com/security.txt"] = Route(
        status=301, headers={"location": WELL_KNOWN}
    )
    mocked.routes[WELL_KNOWN] = Route(body=valid_body())
    assert main(["check", "https://example.com/security.txt"]) == 0
    out = capsys.readouterr().out
    assert "HTTP 200, Content-Type: text/plain; charset=utf-8" in out
    assert f"redirect 301: https://example.com/security.txt -> {WELL_KNOWN}" in out
    assert f"retrieved from: {WELL_KNOWN}" in out


def test_check_domain_not_found(mocked: MockServer, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--format", "json", "example.com"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["valid"] is False
    assert data["http"]["status"] == 404
    assert len(data["http"]["attempts"]) == 2


def test_check_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(valid_body())))
    assert main(["check", "-"]) == 0
    assert "<stdin>" in capsys.readouterr().out


def test_generate_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "generate",
            "--contact",
            "security@example.com",
            "--policy",
            "https://example.com/policy",
            "--preferred-languages",
            "en",
            "--expires-in",
            "90",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert captured.out.startswith("Contact: mailto:security@example.com\nExpires: ")
    assert validate(parse(captured.out)) == []


def test_generate_from_config_to_file(tmp_path: Path) -> None:
    config = tmp_path / "security.toml"
    config.write_text(
        'contact = "security@example.com"\n'
        f'expires = "{future(200)}"\n'
        'canonical = "https://example.com/.well-known/security.txt"\n',
        encoding="utf-8",
    )
    output = tmp_path / "out" / "security.txt"
    output.parent.mkdir()
    code = main(
        [
            "generate",
            "-c",
            str(config),
            "--contact",
            "https://example.com/report",
            "--crlf",
            "-o",
            str(output),
        ]
    )
    assert code == 0
    data = output.read_bytes()
    assert b"\r\nContact: https://example.com/report\r\n" in data
    assert b"Canonical: https://example.com/.well-known/security.txt\r\n" in data


def test_generate_expires_in_overrides_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "security.toml"
    config.write_text('contact = "a@example.com"\nexpires = 2020-01-01\n', encoding="utf-8")
    assert main(["generate", "-c", str(config), "--expires-in", "10"]) == 0
    assert "Expires: 2020" not in capsys.readouterr().out


def test_generate_reports_problems(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["generate", "--contact", "a@example.com", "--expires", "2020-01-01"])
    captured = capsys.readouterr()
    assert code == 1
    assert "securitytxt: error: the file expired" in captured.err
    assert "Expires: 2020-01-01T00:00:00Z" in captured.out


def test_generate_warns_but_succeeds(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["generate", "--contact", "a@example.com", "--expires-in", "500"])
    assert code == 0
    assert "securitytxt: warning:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["generate"],
        ["generate", "--contact", "a@example.com", "--expires", "soon"],
        ["generate", "--config", "does-not-exist.toml"],
    ],
)
def test_generate_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv) == 2
    assert "securitytxt: error:" in capsys.readouterr().err


def test_bulk_csv(tmp_path: Path, mocked: MockServer, capsys: pytest.CaptureFixture[str]) -> None:
    mocked.routes[WELL_KNOWN] = Route(body=valid_body())
    path = write(tmp_path, b"# domains\nexample.com\nexample.net\n", "domains.txt")
    assert main(["bulk", path, "--workers", "2"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("target,url,status,valid")
    assert lines[1].startswith(f"example.com,{WELL_KNOWN},200,True")
    assert lines[2].startswith("example.net,")


def test_bulk_json_to_file(tmp_path: Path, mocked: MockServer) -> None:
    mocked.routes[WELL_KNOWN] = Route(body=valid_body())
    path = write(tmp_path, b"example.com\n", "domains.txt")
    out = tmp_path / "report.json"
    assert main(["bulk", path, "-f", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data[0]["valid"] is True


def test_bulk_stdin(mocked: MockServer, monkeypatch: pytest.MonkeyPatch) -> None:
    mocked.routes[WELL_KNOWN] = Route(body=valid_body())
    monkeypatch.setattr(sys, "stdin", io.StringIO("example.com\n"))
    assert main(["bulk", "-"]) == 0


@pytest.mark.parametrize(
    ("content", "extra", "message"),
    [
        (b"# nothing\n", [], "no targets"),
        (b"example.com\n", ["--workers", "0"], "--workers"),
    ],
)
def test_bulk_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    content: bytes,
    extra: list[str],
    message: str,
) -> None:
    path = write(tmp_path, content, "domains.txt")
    assert main(["bulk", path, *extra]) == 2
    assert message in capsys.readouterr().err


def test_bulk_missing_input(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["bulk", str(tmp_path / "missing.txt")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith("securitytxt 0.1.0")


def test_python_dash_m(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["securitytxt", "check", write(tmp_path, valid_body())])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("securitytxt", run_name="__main__")
    assert exc.value.code == 0
