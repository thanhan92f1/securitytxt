# Contributing

Thanks for your interest in securitytxt.

## Ground rules

* Every check needs a stable finding code, a severity, a line in the README
  table and tests for both the passing and the failing case.
* Base new rules on the text of RFC 9116 (or the specification of a
  registered field) and quote the section in the pull request.
* Tests never touch the network. Use the `MockServer` helper in
  `tests/helpers.py`, which plugs an `httpx.MockTransport` into the client.
* Use documentation names and addresses in examples and tests:
  `example.com`, `example.net`, `example.org`, `.test`, and the IP ranges
  from RFC 5737 and RFC 3849.

## Development

```sh
python -m pip install -e ".[dev,gpg]"
python -m pytest --cov
ruff check .
mypy
```

CI runs the tests on Python 3.10 to 3.13 on Linux and Windows, plus ruff,
mypy in strict mode, a wheel build and a gitleaks scan. The end-to-end
signature tests in `tests/test_gpg_real.py` run only when a `gpg` binary and
`python-gnupg` are available.

## Pull requests

Keep pull requests focused, describe the motivation, and add an entry to
`CHANGELOG.md` under "Unreleased".
