"""RFC 9116 security.txt parser, validator, fetcher and generator."""

from securitytxt._version import __version__
from securitytxt.check import CheckResult, check_bytes, check_file, check_target, check_url
from securitytxt.fetcher import FetchResult, fetch
from securitytxt.generator import GenerateOptions, generate
from securitytxt.model import Field, Finding, Level, SecurityTxt
from securitytxt.parser import parse
from securitytxt.validator import parse_rfc3339, validate

__all__ = [
    "CheckResult",
    "FetchResult",
    "Field",
    "Finding",
    "GenerateOptions",
    "Level",
    "SecurityTxt",
    "__version__",
    "check_bytes",
    "check_file",
    "check_target",
    "check_url",
    "fetch",
    "generate",
    "parse",
    "parse_rfc3339",
    "validate",
]
