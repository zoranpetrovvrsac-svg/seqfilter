# Security policy

seqfilter-gate sits in the path of an organisation's security logs, so security reports are
handled before any other work.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**. Include the version, what
an attacker can do, and the steps or input that show it.

| Step | Time |
| --- | --- |
| Acknowledgement | within 2 working days |
| First assessment (severity, affected versions) | within 5 working days |
| Fix for critical and high severity | as fast as possible, normally within 30 days |

You will be credited in the release notes unless you prefer not to be. Please give us a
reasonable time to release a fix before publishing details.

## Supported versions

Security fixes go into the newest release.

## What is in scope

- `seqfilter-gate`: parsing of received messages, routing, TLS, outputs, archive, the
  generated C code.
- `seqfilter-console`: authentication, sessions, roles and four-eyes approval, the audit log,
  self-repair.
- `seqfilter` command line and library, and the release process (packages, checksums,
  provenance).

Out of scope: problems that need an attacker who already controls the server or its
configuration file as root, and denial of service by volume beyond the configured limits.

## Verifying a release

Every release has `SHA256SUMS`, a software bill of materials (`seqfilter-<version>.cdx.json`,
CycloneDX) and signed build provenance, which proves the files were built by this repository's
release workflow from the tagged source:

```
sha256sum -c SHA256SUMS
gh attestation verify seqfilter-<version>-py3-none-any.whl --repo zoranpetrovvrsac-svg/seqfilter
```

## How the code is tested for security

- Message parsers are fuzzed with AddressSanitizer and UndefinedBehaviorSanitizer on every
  change (2 minutes) and nightly (20 minutes): `tools/fuzz_gate.py`.
- The generated filters are checked against a reference implementation with randomized tests.
- Rule text cannot inject code into the generated program: strings are escaped and comments
  neutralised (tested).

See [docs/security.md](docs/security.md) for how to deploy the gateway securely.
