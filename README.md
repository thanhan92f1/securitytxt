# securitytxt

[![CI](https://github.com/thanhan92f1/securitytxt/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/securitytxt/actions/workflows/ci.yml)

A command line tool and Python library to **parse, validate, fetch and
generate [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) `security.txt`
files**.

`security.txt` tells security researchers how to report a vulnerability. It
is short, but easy to get subtly wrong: an `Expires` date without a timezone,
an `http://` contact, a file served as `text/html` by a catch-all route, a
`Canonical` field that does not match where the file is actually hosted, or a
signature wrapped around a body that is not dash-escaped. `securitytxt`
checks all of that, explains each problem with a stable code, and returns an
exit status suitable for CI and monitoring.

## Features

* **Parser** that never gives up on bad input: every problem becomes a
  finding with a line number. LF and CRLF line endings, comments, a UTF-8
  BOM and OpenPGP cleartext-signed files (RFC 4880 section 7: armor headers,
  dash-escaping, content outside the signature) are handled.
* **Validator** for the RFC 9116 rules:
  * `Contact` and `Expires` are required;
  * `Expires` must be an RFC 3339 date-time with a timezone, not in the past;
    a warning is raised when it is more than a year ahead;
  * `Expires` and `Preferred-Languages` must not appear twice;
  * URI fields (`Contact`, `Encryption`, `Policy`, `Acknowledgments`,
    `Hiring`, `Canonical`, `CSAF`) must be URIs, and web URIs must use
    `https`; `Encryption` must point to a key rather than contain it;
  * `Preferred-Languages` must be a comma-separated list of language tags;
  * `CSAF` should point to a `provider-metadata.json`;
  * `Canonical` must list the URL the file was retrieved from;
  * signed files should carry a `Canonical` field;
  * unknown fields are reported as warnings, unusual capitalisation as a note.
* **Fetcher** that checks how the file is served: `/.well-known/security.txt`
  first and the legacy `/security.txt` as a fallback, HTTPS only, HTTP status,
  `Content-Type: text/plain; charset=utf-8`, HTML "soft 404" pages, redirects
  to other hosts or to plain HTTP, redirect loops and oversized bodies.
* **Optional signature verification** with `python-gnupg` and the local
  `gpg` keyring.
* **Generator** that writes a valid file from command line flags or a TOML
  file, with a default `Expires` 180 days ahead.
* **Bulk mode** that checks a list of domains concurrently and writes CSV or
  JSON.

## Installation

Requires Python 3.10 or newer. Wheels and source archives are attached to each
[GitHub release](https://github.com/thanhan92f1/securitytxt/releases) (with a
`SHA256SUMS` file); the package is not published on PyPI.

```sh
pip install https://github.com/thanhan92f1/securitytxt/releases/download/v0.1.0/securitytxt-0.1.0-py3-none-any.whl

# or from a clone, with signature verification support:
pip install ".[gpg]"
```

The only runtime dependency is [httpx](https://www.python-httpx.org/)
(plus `tomli` on Python 3.10). Signature verification additionally needs the
`gpg` extra (`python-gnupg`) and a `gpg` binary.

## Usage

### Check a domain, URL or file

```console
$ securitytxt check example.com
security.txt check: example.com
  retrieved from: https://example.com/.well-known/security.txt
  HTTP 200, Content-Type: text/plain
  signed: no
  contact: mailto:security@example.com
  expires: 2026-12-15T00:00:00+00:00 (12 day(s) ago)

  ERROR   missing-charset: Content-Type has no charset parameter; expected 'charset=utf-8'
  ERROR   expired: line 2: the file expired on 2026-12-15T00:00:00+00:00

Result: INVALID (2 error(s), 0 warning(s))
```

`TARGET` can be:

| Target | What is checked |
| --- | --- |
| `example.com` | `https://example.com/.well-known/security.txt`, then `https://example.com/security.txt` |
| `https://example.com/.well-known/security.txt` | exactly that URL |
| `./security.txt` | a local file (content rules only, no HTTP checks) |
| `-` | standard input |

An existing local path always wins over a domain of the same name.

Options:

* `--format json` prints a machine-readable report (fields, findings, HTTP
  status, redirects).
* `--strict` makes warnings fail the check.
* `--verbose` also prints informational notes (`expires-soon`,
  `field-name-case`, ...).
* `--verify-signature [--gnupghome DIR]` verifies an OpenPGP signature. The
  signer's public key must already be in the keyring; nothing is downloaded.
* `--timeout SEC` sets the HTTP timeout (default 10 s).

Exit status: `0` valid (warnings allowed unless `--strict`), `1` invalid or
not found, `2` the target could not be read or reached at all (DNS, TLS,
connection errors) or a usage error.

```sh
# Fail a deployment pipeline when the published file is broken:
securitytxt check --strict https://example.com/.well-known/security.txt

# Validate the file in the repository before it is deployed:
securitytxt check public/.well-known/security.txt
```

### Generate a file

```console
$ securitytxt generate \
    --contact security@example.com \
    --contact https://example.com/security/report \
    --encryption https://example.com/.well-known/pgp-key.txt \
    --preferred-languages "en, fr" \
    --canonical https://example.com/.well-known/security.txt \
    --policy https://example.com/security/policy
Contact: mailto:security@example.com
Contact: https://example.com/security/report
Expires: 2027-06-25T09:14:03Z
Encryption: https://example.com/.well-known/pgp-key.txt
Preferred-Languages: en, fr
Canonical: https://example.com/.well-known/security.txt
Policy: https://example.com/security/policy
```

Bare email addresses become `mailto:` URIs and numbers starting with `+`
become `tel:` URIs. `--expires` takes an RFC 3339 timestamp or a
`YYYY-MM-DD` date (midnight UTC); without it, `--expires-in DAYS` (default
180) is used. Other options: `--acknowledgments`, `--hiring`, `--csaf`,
`--comment`, `--crlf`, `-o FILE`.

The same options can come from a TOML file (see
[`examples/security.toml`](examples/security.toml)); flags given on the
command line are added to, or override, the file:

```sh
securitytxt generate -c examples/security.toml -o public/.well-known/security.txt
```

The generated text is validated before it is written: errors exit with
status 1, warnings are printed on stderr. To sign the result:

```sh
gpg --clearsign --local-user security@example.com public/.well-known/security.txt
mv public/.well-known/security.txt.asc public/.well-known/security.txt
```

### Check many domains

```console
$ cat domains.txt
# one domain or URL per line
example.com
example.net
example.org

$ securitytxt bulk domains.txt --workers 16 > report.csv
$ securitytxt bulk domains.txt --format json -o report.json
```

CSV columns: `target, url, status, valid, signed, expires, errors, warnings,
contacts, codes`. JSON output adds the full list of findings for each target.
The exit status is `0` only if every target is valid.

### Library

```python
from securitytxt import check_url, parse, validate

with open("security.txt", "rb") as fh:
    doc = parse(fh.read())
print(doc.get("Contact"), doc.first("Expires"), doc.signed)
for finding in validate(doc):
    print(finding.level.value, finding.code, finding.line, finding.message)

result = check_url("example.com")
print(result.valid, result.url, [f.code for f in result.errors])
```

## Finding codes

| Code | Level | Meaning |
| --- | --- | --- |
| `missing-contact`, `missing-expires` | error | a required field is absent |
| `duplicate-field` | error | `Expires` or `Preferred-Languages` appears more than once |
| `invalid-expires` | error | not an RFC 3339 date-time with timezone |
| `expired` | error | `Expires` is in the past |
| `expires-too-far` | warning | `Expires` is more than 365 days ahead |
| `expires-soon` | info | `Expires` is less than 30 days ahead |
| `invalid-uri`, `insecure-uri` | error | malformed URI, or `http://` instead of `https://` |
| `unexpected-scheme` | error/warning | `Canonical`/`CSAF` (error) or `Policy`/`Acknowledgments`/`Hiring` (warning) not `https` |
| `inline-key` | error | `Encryption` contains a key instead of a URI |
| `invalid-language` | error | bad entry in `Preferred-Languages` |
| `csaf-not-provider-metadata` | warning | `CSAF` does not point to `provider-metadata.json` |
| `canonical-mismatch` | error | the URL the file came from is not listed in `Canonical` |
| `signed-without-canonical` | warning | a signed file has no `Canonical` field |
| `unknown-field` | warning | field not in the IANA registry |
| `field-name-case` | info | e.g. `contact` instead of `Contact` |
| `invalid-line`, `leading-whitespace`, `empty-value` | error | line does not follow the grammar |
| `bare-cr` / `mixed-line-endings` / `missing-final-newline` | error / warning / warning | line endings |
| `invalid-utf8` / `utf8-bom` | error / warning | encoding |
| `empty-file` | error | nothing but whitespace |
| `invalid-armor-header`, `not-dash-escaped`, `missing-signature`, `truncated-signature`, `truncated-signed-message`, `content-after-signature`, `misplaced-pgp-armor` | error | broken OpenPGP cleartext framing |
| `signature-valid` / `signature-invalid` / `signature-not-verified` | info / error / warning | result of `--verify-signature` |
| `not-found` / `fetch-failed` | error | no 200 response / no response at all |
| `legacy-location` | warning/info | only `/security.txt` works / a legacy URL was given |
| `non-standard-location` | warning | URL path is neither of the two standard locations |
| `insecure-transport`, `redirect-to-insecure` | error | file requested or redirected over plain HTTP |
| `cross-host-redirect` | warning | redirect to a different host |
| `too-many-redirects` | error | more than 5 redirects |
| `missing-content-type`, `wrong-content-type`, `missing-charset`, `wrong-charset` | error | not `text/plain; charset=utf-8` |
| `html-body` | error | the body is an HTML page |
| `too-large` | error | body larger than 256 KiB |
| `read-failed` | error | a local file could not be read |

## Limitations

* Language tags are checked against a simplified form of the RFC 5646
  grammar (subtags of 1 to 8 letters or digits); they are not checked against
  the IANA language subtag registry.
* URIs are checked for a scheme, whitespace and (for `https`) a host. The
  tool does not follow `Contact`, `Encryption`, `Policy` or `CSAF` links to
  see whether they work.
* Signature verification only reports whether the signature is good for a key
  already in the keyring. It does not fetch the `Encryption` key, check that
  the signer matches it, or evaluate key trust.
* The fetcher sends plain `GET` requests with a fixed User-Agent and no
  cookies or JavaScript. Sites behind bot protection may answer differently
  to a browser.
* Redirects are followed (up to 5) and reported, not refused. RFC 9116 allows
  redirects; cross-host ones are flagged so a human can judge them.
* Only the first `Expires` and `Preferred-Languages` values are evaluated
  when the field is duplicated (the duplicate itself is an error).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
