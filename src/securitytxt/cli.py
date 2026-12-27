"""Command line interface: ``securitytxt check|generate|bulk``."""

from __future__ import annotations

import argparse
import contextlib
import io
import sys
from collections.abc import Sequence
from pathlib import Path

from securitytxt import bulk, fetcher, generator, report
from securitytxt._version import __version__
from securitytxt.check import CheckResult, check_target
from securitytxt.parser import parse
from securitytxt.validator import validate

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securitytxt",
        description="Parse, validate, fetch and generate RFC 9116 security.txt files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="check a domain, URL or local file",
        description=(
            "Check a security.txt file. TARGET is '-' for stdin, a path to an existing "
            "file, a URL, or a domain (then /.well-known/security.txt and /security.txt "
            "are tried over HTTPS)."
        ),
    )
    check.add_argument("target")
    check.add_argument("-f", "--format", choices=("text", "json"), default="text")
    check.add_argument("--strict", action="store_true", help="treat warnings as failures")
    check.add_argument("-v", "--verbose", action="store_true", help="show informational notes")
    check.add_argument("--timeout", type=float, default=fetcher.DEFAULT_TIMEOUT, metavar="SEC")
    check.add_argument(
        "--verify-signature",
        action="store_true",
        help="verify an OpenPGP signature with the local keyring (needs the 'gpg' extra)",
    )
    check.add_argument(
        "--gnupghome", metavar="DIR", help="GnuPG home directory for --verify-signature"
    )

    gen = sub.add_parser(
        "generate",
        help="write a security.txt file",
        description="Generate a security.txt file from options and/or a TOML file.",
    )
    gen.add_argument("-c", "--config", metavar="TOML", help="read options from a TOML file")
    gen.add_argument(
        "--contact", action="append", default=[], help="email, phone or URI (repeatable)"
    )
    gen.add_argument("--expires", help="RFC 3339 timestamp or YYYY-MM-DD")
    gen.add_argument(
        "--expires-in",
        type=int,
        metavar="DAYS",
        help=(
            "lifetime in days when --expires is not given "
            f"(default {generator.DEFAULT_EXPIRES_DAYS})"
        ),
    )
    for name, helptext in (
        ("encryption", "URI of an OpenPGP key"),
        ("acknowledgments", "URI of an acknowledgments page"),
        ("canonical", "URI where this file will be published"),
        ("policy", "URI of the disclosure policy"),
        ("hiring", "URI of security job openings"),
        ("csaf", "URI of a CSAF provider-metadata.json"),
        ("comment", "comment line at the top of the file"),
    ):
        gen.add_argument(f"--{name}", action="append", default=[], help=f"{helptext} (repeatable)")
    gen.add_argument(
        "--preferred-languages",
        action="append",
        default=[],
        metavar="TAGS",
        help="language tags, e.g. 'en, fr'",
    )
    gen.add_argument("--crlf", action="store_true", help="use CRLF line endings")
    gen.add_argument("-o", "--output", metavar="FILE", help="write to FILE instead of stdout")

    bulk_p = sub.add_parser(
        "bulk",
        help="check many domains concurrently",
        description="Check a list of domains or URLs (one per line, '#' comments allowed).",
    )
    bulk_p.add_argument("input", help="file with one domain per line, or '-' for stdin")
    bulk_p.add_argument("-f", "--format", choices=("csv", "json"), default="csv")
    bulk_p.add_argument("-w", "--workers", type=int, default=8)
    bulk_p.add_argument("--timeout", type=float, default=fetcher.DEFAULT_TIMEOUT, metavar="SEC")
    bulk_p.add_argument("-o", "--output", metavar="FILE", help="write to FILE instead of stdout")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_stdout()
    args = build_parser().parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "generate":
        return _cmd_generate(args)
    return _cmd_bulk(args)


def _cmd_check(args: argparse.Namespace) -> int:
    client = fetcher.make_client(args.timeout)
    try:
        result = check_target(
            args.target,
            client=client,
            verify_signature=args.verify_signature,
            gnupghome=args.gnupghome,
        )
    finally:
        client.close()
    if args.format == "json":
        sys.stdout.write(report.render_json([result]))
    else:
        sys.stdout.write(report.render_text(result, verbose=args.verbose))
    return _exit_code(result, strict=args.strict)


def _exit_code(result: CheckResult, *, strict: bool) -> int:
    if result.unreachable:
        return EXIT_ERROR
    if not result.valid or (strict and result.warnings):
        return EXIT_INVALID
    return EXIT_OK


def _cmd_generate(args: argparse.Namespace) -> int:
    try:
        options = (
            generator.load_toml(Path(args.config).read_text(encoding="utf-8"))
            if args.config
            else generator.GenerateOptions()
        )
        options.contact += args.contact
        for key in ("encryption", "acknowledgments", "canonical", "policy", "hiring", "csaf"):
            getattr(options, key).extend(getattr(args, key))
        options.comment += args.comment
        options.preferred_languages += args.preferred_languages
        if args.expires:
            options.expires = generator.parse_expires(args.expires)
        if args.expires_in is not None:
            options.expires_in_days = args.expires_in
            if not args.expires:
                options.expires = None
        text = generator.generate(options, crlf=args.crlf)
    except (generator.ConfigError, OSError) as exc:
        print(f"securitytxt: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    findings = validate(parse(text))
    problems = [f for f in findings if f.level.value != "info"]
    for finding in problems:
        print(f"securitytxt: {finding.level.value}: {finding.message}", file=sys.stderr)
    if args.output:
        Path(args.output).write_bytes(text.encode("utf-8"))
    else:
        sys.stdout.write(text)
    return EXIT_INVALID if any(f.level.value == "error" for f in problems) else EXIT_OK


def _cmd_bulk(args: argparse.Namespace) -> int:
    try:
        text = (
            sys.stdin.read()
            if args.input == "-"
            else Path(args.input).read_text(encoding="utf-8")
        )
    except OSError as exc:
        print(f"securitytxt: error: cannot read {args.input}: {exc.strerror}", file=sys.stderr)
        return EXIT_ERROR
    targets = bulk.read_targets(text.splitlines())
    if not targets:
        print("securitytxt: error: no targets given", file=sys.stderr)
        return EXIT_ERROR
    if args.workers < 1:
        print("securitytxt: error: --workers must be at least 1", file=sys.stderr)
        return EXIT_ERROR
    client = fetcher.make_client(args.timeout)
    try:
        results = bulk.run_bulk(targets, workers=args.workers, client=client)
    finally:
        client.close()
    out = bulk.to_json(results) if args.format == "json" else bulk.to_csv(results)
    if args.output:
        Path(args.output).write_bytes(out.encode("utf-8"))
    else:
        sys.stdout.write(out)
    return EXIT_OK if all(r.valid for r in results) else EXIT_INVALID


def _utf8_stdout() -> None:
    """Avoid UnicodeEncodeError on consoles with a legacy code page (Windows)."""
    stream = sys.stdout
    if stream is sys.__stdout__ and isinstance(stream, io.TextIOWrapper):
        with contextlib.suppress(ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
