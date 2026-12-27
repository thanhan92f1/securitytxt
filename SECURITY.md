# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/securitytxt/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue.

securitytxt downloads and parses files from servers it does not control, so
every response is treated as untrusted. Crashes, hangs, unbounded memory use
or misleading "valid" verdicts caused by a crafted response or file are
security issues. Bodies are capped at 256 KiB and redirects at 5.

Signature verification delegates to the local `gpg` installation through
`python-gnupg`; problems in GnuPG itself should be reported to the GnuPG
project.
