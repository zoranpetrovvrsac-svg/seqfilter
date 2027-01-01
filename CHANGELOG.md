# Changelog

## 0.24.1 — Shorter paper citation

Nothing changes for an existing configuration, and the gateway itself is unchanged. Nobody needs to
update for this.

- Changed: the README, the NOTICE file and the `seqfilter --help` text cite the 1979 paper by its title,
  journal and DOI only.
- Changed: the try-it page links to the API/KYC Gate page in its menu.

## 0.24.0 — Signed repositories, a bank benchmark report, and a single-sign-on hook

Nothing changes for an existing configuration. This release adds tooling and an extension point;
the gateway itself is unchanged.

- New: `packaging/repo.py` signs the `.deb`/`.rpm` packages and builds signed apt and dnf
  repositories (apt `InRelease`/`Release.gpg`, dnf `repomd.xml.asc`), plus the client files to add
  the repository. The signing key is supplied at build time and never committed. See
  `docs/install.md` → "From a signed repository".
- New: `benchmarks/bank_report.py` generates a throughput / CPU / memory / SIEM-savings report for
  an evaluation, as PDF and Markdown.
- New: a protocol-neutral company single-sign-on hook in the console (`ext.sso_provider`, the
  `/api/sso/start` and `/sso/acs` routes). OpenID Connect stays built in; an extension (seqfilter
  Enterprise) can now add SAML 2.0 without any SAML code in the open console.

## 0.23.2 — Mask payment card numbers in free text

Tested on Linux only; GitHub had no Mac to run the tests on before this release.
Nothing changes for an existing configuration; set `[transform] mask_card_numbers = true` to turn it on.

- New: `[transform] mask_card_numbers = true` masks anything that looks like a payment card number —
  13 to 19 digits, with single space or hyphen separators allowed between digits, that passes the Luhn
  check — wherever it appears in a message, in any format including plain text, not only in a named
  field. With a mask key the number becomes a stable pseudonym (`p:…`), otherwise `[masked]`; the digits
  alone decide the pseudonym, so `4111 1111 1111 1111` and `4111111111111111` mask alike. The archive
  keeps the original ([guide](docs/gate.md)). Implemented in the C gateway and the Python reference, with
  a byte-for-byte parity test.
- Tests: the `cloudtrail` rule pack gained recorded-shape detection cases (trail tampering, root usage,
  failed recon, and the read-only/keep precedence edges), and the suite now runs on an ARM64 runner in CI
  to exercise the scalar fallback of the SIMD search.

## 0.23.1 — Fixed: LIKE and ILIKE next to a % sign

Tested on Linux only; GitHub had no Mac to run the tests on before this release.
Nothing changes in the configuration. Update, then rebuild the gateway.

- Fixed: `LIKE` and `ILIKE` missed a text that is directly followed by a `%` sign in the log, for example
  `ILIKE '%admin%'` on `admin%20page`. Affected are all `ILIKE` rules, and `LIKE` rules with `_` or with a `%`
  in the middle, in every version so far. A `keep_always` rule could therefore miss such a message. Rebuild
  the gateway after the update.

## 0.23.0 — Cloud logs: AWS CloudTrail, Entra ID, Microsoft 365

Tested on Linux only; GitHub had no Mac to run the tests on before this release.
Nothing changes for an existing configuration.

- New: rule packs for AWS CloudTrail (`cloudtrail`), Microsoft Entra ID (`entra`) and Microsoft 365
  (`microsoft365`), and a guide with ready Vector and Filebeat files for fetching these logs
  ([guide](docs/cloud.md)). Tested against stand-ins, not yet against a live AWS or Microsoft account.
- New: an extension can add its own page to the web console (`seqfilter/ext.py`). seqfilter Enterprise
  uses it for its Detections page.
- Fixed: on a phone, the console's menu ran past the edge of the screen.

## 0.22.0 — Two gateways: one archive search, safe restarts

Tested on Linux only; GitHub had no Mac to run the tests on before this release.
Nothing changes for a configuration without `archive.copy_from`, except the fixed archive search.

- New: two gateways can copy each other's archive (`archive.copy_from`, `seqfilter-gate archive-copy`),
  so one search covers both and a lost server's logs are still there
  ([guide](docs/high-availability.md)).
- New: `seqfilter-ha-check` lets seqfilter Enterprise (the version after 0.3.1) move the
  shared address before it restarts a gateway.
- Fixed: after a power failure, an archive search failed at the damaged place or silently left out the
  rest of that hour. Now it reads on and names the file.

## 0.21.0 — Roll-ups: repeated messages as one

Tested on Linux; the roll-up tests also passed on a Mac. GitHub had no Mac to run the full tests on
before this release.
Nothing changes for a configuration without `[[rollups]]`.

- New: `[[rollups]]` sends repeated messages, such as a port scan, as the first one and a summary
  with their number, for kv, cef and json input and for the plain text of Cisco ASA and Linux.
  The archive keeps every message.
  Before switching it on, check the SIEM rules that count events ([guide](docs/gate.md)).

## 0.20.0 — Two gateways behind one address

Tested on Linux. GitHub had no Mac to run the macOS tests on before this release.
Nothing changes for a configuration without `[ha]`.
The two gateways do not share their archives or, without Enterprise, their rules.

- New: `[ha] address` for two gateways behind one address: the one on standby does not report its
  devices as silent, and the SIEM gets an alert when a gateway takes over (`ha-active`). Doctor and
  the console show which one is on standby.
- New: a [guide](docs/high-availability.md), a health check and an example configuration for
  keepalived (`/usr/share/seqfilter/`), with the losses measured when a gateway fails.
- Docs: [moving to a new SIEM](docs/migration.md), step by step; its configs are run by the tests.

## 0.19.0 — Alerts for silent and flooding devices

Tested on Linux. GitHub had no Mac to run the macOS tests on before this release.
Nothing changes for a configuration without `[[sources]]`, except the separate rate limit for
`keep_always` messages and the flood alerts.

- New: `[[sources]]` lists the devices that must send logs. The SIEM gets an alert when one goes
  silent, also if it was already silent when the gateway started, and a message when it is back.
- New: alerts when a sender is over its limit for 10 seconds and when that is over. A source can
  have a `max_rate` of its own.
- Changed: `keep_always` messages have a rate limit of their own. A flood of other messages from
  the same sender no longer pushes them out of the SIEM.
- Doctor: I07 (wrong `[[sources]]`), G15 (silent source), G16 (flood right now). The console's
  Overview lists the sources.

## 0.18.3 — Sign-in, audit log and parser fixes

Upgrade every installation that uses the console, above all with two-factor sign-in.
Tested on Linux. GitHub had no Mac to run the macOS tests on before this release.

- Fixed (security, console): the right password cleared the count of failed sign-ins before the
  two-factor code was given. Someone who knew a password could try codes without ever being
  slowed down. The count is now cleared only by a complete sign-in, wrong codes are also counted
  per user whatever the address, and attempts sent at the same moment are all counted.
- Fixed (console): deleting the newest entries of the audit log was not noticed. The log now has
  a (signed) end mark, and the check reports missing entries, also after a restart or after new
  entries. An older copy of the whole database put back is only caught by `audit_forward`.
- Fixed (console): two decisions on one change at the same moment could be recorded wrongly,
  for example as rejected although the rules were applied. Decisions now wait for each other.
- Fixed (console): when many connections arrived at the same moment, some were cut.
- New: `console.trusted_proxies`, for a console behind a reverse proxy: sign-in limits and the
  audit log use the visitor's address. `X-Forwarded-For` is ignored without it, as before.
- Fixed (CEF): `CEF:` inside a host name or tag before the real header was taken as the header,
  which made `cef.version` wrong. The header is now the first `CEF:` with a version after it.
- Fixed (key=value, CEF): a message that begins with a number that is no syslog priority, such as
  `<9999>action=drop`, lost its first field; masking and removal missed that field too.
  Priorities over 191 gave a wrong `syslog.facility`; they now give none.
- Fixed (C embedding, `--emit-c`): `sf_match()` read past a buffer that did not end with
  `\n`, or returned a wrong `*stop`. It now refuses such a buffer without reading it: returns
  6 (no match, bit 2 = refused) with `*stop = end`. The gateway and the command line always
  add the `\n` and were not affected.
- Fixed (C embedding, quoted CSV without `--lines`): a quote that was never closed was read
  past the end of the buffer. `sf_skip_row_q()` now takes the end of the buffer as its second
  argument. On the command line such a last row was printed with two extra characters.
- Fixed: in numeric conditions, `inf`, `infinity` and hexadecimal text such as `0x1000` counted
  as numbers, so a device sending `bytes=inf` matched `bytes > 1000`. They are now non-numeric,
  like any other text. Numbers with 19 or more leading zeros were read as 0, and whole numbers
  over 41 digits too small. Exponents no longer depend on the process's locale.
- Hardened: the JSON scanner no longer forms a pointer past the end of a line after a
  backslash or an unclosed key. Every such read was already inside the message.
- New tests run the generated `sf_match()` on its own under AddressSanitizer and UBSan, on
  arbitrary buffers of exact size.

## 0.18.2 — Console security fix

- Fixed (security): console requests handled at the same moment could get each other's
  database results. A request could be treated as another signed-in user, with that user's
  role, or as signed out. Reads now have their own connection and are done one at a time.
  Affects the console in 0.8.0 to 0.18.1; the gateway and the filter are not affected.
  Upgrade every installation that uses the console.

## 0.18.1 — Parser memory fix

- Fixed: a JSON message with many long escaped keys or values (more than fit in the 16 kB
  scratch area) could write past a fixed list of 6 extra buffers in the generated gateway.
  Extra scratch is now a chained list with no fixed limit. The key=value/CEF parser had a
  bound there but leaked the buffers past it; it uses the same list now. Found by the
  nightly fuzz run. Upgrade if gateways receive JSON from sources you don't control.
- New regression tests built with AddressSanitizer and UBSan (`tests/test_parser_memory.py`).

## 0.18.0 — ILIKE and extensions

- `ILIKE`: `LIKE` ignoring ASCII letter case (`user ILIKE 'admin%'`).
- Extensions: a separately installed package can add to the gateway through the
  `seqfilter.gate` entry points (C hooks for messages kept out of the SIEM, stats and
  options; config sections; self-checks; trial options and report sections). See
  `seqfilter/ext.py`. Without one, nothing changes.

## 0.17.0 — OCSF and ECS

- `[normalize]`: messages for the SIEM are rewritten as OCSF 1.3 or ECS 8 JSON, so one
  detection works across sources. Mappings for FortiGate, Palo Alto and Windows (NXLog and
  Winlogbeat), chosen by event type: network traffic, threats, logons, account and group
  changes, process starts, and a base event for the rest. Your own mapping file uses the
  same layout.
- Runs after removing and masking fields; the archive keeps the originals. Generated C,
  checked against a Python reference on the packs' samples and 1,500 random lines per
  mapping, including broken input.
- `seqfilter-gate normalize gate.toml sample.log` shows the rewritten lines and the size
  change before it is switched on. `doctor` checks the section (X02).

## 0.16.0 — what each rule keeps out

- The gateway counts what each drop rule keeps out of the SIEM: each top-level `OR` part of
  `drop` is a rule, and one `field IN (…)` list inside a rule is counted per value. The
  counts are in the stats file (`drop_rules`), in `seqfilter-gate report`, in the trial
  report, and on the console's Overview for today, 7 days, 30 days or since the start.
- Which rule matched is worked out for a random 1 in 32 dropped messages; the exact dropped
  totals are split in that proportion (about 5 % more CPU in the worst case measured).
  `--rule-count-every N`, `--no-rule-counts`. The trial counts every message.
- The console and `report` no longer project per-day and per-year figures from less than
  an hour of running (a one-second run showed tens of millions per year).

## 0.15.0 — trial mode

- `seqfilter-gate trial`: runs the rules on a copy of the logs (live on its own ports, or on
  exported files) and sends nothing anywhere. Writes a report (Markdown and JSON, with a
  SHA-256 fingerprint): exact totals per day, peak rate, the kinds of message that make up the
  volume, real examples of what would be kept out for the security team to review, and an
  estimated yearly value when a price per GB is given and the period is known.
- `seqfilter-gate trial-report DIR` writes the report again from the results folder.
- The gateway can keep a random sample of messages with how each was routed
  (`--sample-file`, `--sample-every`, `--sample-max-bytes`); the size limit covers the
  whole file, across runs. The fuzzer now runs with it on.
- `doctor` knows the `[trial]` section.

## 0.14.1 — console database under concurrent use

- The console's database is shared with `doctor`, `repair` and the command-line user tools.
  A lock held by one of them now makes the console wait (up to 15 s per statement, then
  retries for up to 60 s) instead of failing; beyond that the one request gets "busy, try
  again" (HTTP 503) and the console keeps running.
- Changes made of several steps (the audit log's "read the last hash, add the next entry",
  rule decisions, disabling a user) now run as one transaction that takes the write lock at
  its start: all of it is kept, or none. Before, two programs writing at once could break the
  audit chain (shown in a test: four programs, the old code broke it at entry 37).
- The statistics collector skips a sample on a database error instead of stopping for good.

## 0.14.0 — acknowledged link

- Output type `sfe`: numbered messages kept until the receiver confirms they are on its disk,
  sent again after a lost connection or a receiver crash, skipped by the receiver if it has
  them already. For seqfilter Enterprise connectors on the same server. Tested with a receiver
  that crashes mid-stream, and with the Enterprise connector killed with SIGKILL 22 times
  under load: 60,000 of 60,000 messages delivered exactly once.

## 0.13.0 — rule packs, privacy, several destinations, archive search

- Ready rule packs for FortiGate, Palo Alto (CEF), Check Point (CEF), Cisco ASA/FTD,
  Windows (Winlogbeat and NXLog) and Linux syslog: `seqfilter-gate packs`,
  `seqfilter-gate init --pack NAME gate.toml`, and "Start from a ready pack" on the
  console's Rules page. Every pack's sample lines are routed in the tests.
- `line`: the whole message as a field in `kv` and `cef` rules, for sources that are not
  key=value (`line LIKE '%ASA-6-302013:%'`).
- `[transform]`: remove fields and mask values (keyed HMAC pseudonyms or `[masked]`)
  before the SIEM; the archive keeps the originals. Same results in C and Python, checked
  by differential tests and the sanitizer fuzzer.
- Up to four destinations (`[siem]` plus `[[outputs]]`), each with its own queue,
  connection and counters; `what = "everything"` for a data lake, `raw = true` to skip the
  transform. Per-destination counters in the stats file and warnings in the console.
- Console Archive page: search a time range of the archive with a condition, download the
  result, and send it to the SIEM again (approver role, reason required, audited).
  Gateway option `--all-to-siem` for re-sending.
- Self-check: destinations and transform settings (code X01).

## 0.12.0 — install packages and Hyper-V appliance

- `.deb` (Debian 12+, Ubuntu 22.04+) and `.rpm` (RHEL, Rocky, Alma 8/9) packages: commands,
  `/etc/seqfilter/gate.toml`, `seqfilter` system user, hardened systemd services for the
  gateway (automatic restart, port 514 without root) and the console, a polkit rule that lets
  the console restart only the gateway. Built by `packaging/build.py`, installed and run in
  clean Debian, Ubuntu and Rocky Linux containers in CI and before every release.
- Hyper-V appliance (`seqfilter-appliance-<version>.vhdx.zip`): Ubuntu Server 24.04 LTS with
  the package installed, DHCP and disk growth at first boot, `seqadmin` user with a password
  that must be changed at first sign-in. Built from the verified official cloud image and
  boot-tested under qemu before release (`packaging/appliance/`).
- `docs/install.md`: the three ways to install, with Hyper-V steps.
- Self-check: no port-514 warning when the service has the capability; no disk estimate
  from too little data.

## 0.11.0 — two-factor and company sign-in

- Console two-factor sign-in with authenticator apps (TOTP, RFC 6238): `console.require_2fa`,
  setup on first sign-in or on *Your account*, one-time codes, attempt limits,
  `seqfilter-console user reset-2fa`.
- Company sign-in with OpenID Connect (Microsoft Entra ID, AD FS, Okta, Keycloak): PKCE,
  client secret, RS256 signature, issuer, audience, expiry and nonce checks, browser binding;
  console role from groups or app roles at every sign-in; optional `require_mfa` (amr claim).
- `console.local_login = all | admins | none` to keep passwords only for emergency admins.
- Self-check K08 (sign-in strength) and K09 (company sign-in settings and provider reachable).

## 0.10.0 — security hardening

- Gateway: sender allowlist (`input.allow`, `--allow`) and per-sender rate limit
  (`input.max_rate`, `--max-rate`; messages over the rate go to the archive only). New stats
  `rejected_senders`, `rate_limited_msgs`; self-check codes I05, I06, G13, G14.
- Console audit log: optional HMAC signature on every entry with a key kept outside the
  database (`console.audit_key_file`, `seqfilter-console audit-key`), so a rebuilt chain is
  detected; optional forwarding of every entry as syslog to the SIEM (`console.audit_forward`,
  tcp/tls/udp). Self-check K07.
- `tools/fuzz_gate.py`: fuzzing of the kv, CEF, JSON and CSV parsers with AddressSanitizer and
  UBSan; runs in CI on every change (2 min) and nightly (20 min).
- Releases: `SHA256SUMS`, CycloneDX software bill of materials and signed build provenance
  (GitHub artifact attestations).
- `SECURITY.md` (private vulnerability reporting, response times) and `docs/security.md`
  (deployment checklist).

## 0.9.0

- Self-repair: `seqfilter-gate doctor gate.toml --fix` offers safe repairs one by one
  (correct a misspelled setting, create the archive directory, restrict a secret file,
  move old archive files, restart or rebuild the gateway, make the service restart it by
  itself). Each repair needs a yes, config changes are backed up, and repairs are written to
  the console's audit log. Certificates, secrets, network, rules and the audit log are never
  changed.
- Console: **Repair…** button on the Health screen (admins only); the server looks the repair
  up again itself, the browser only names it.
- New self-check G12: the service does not restart the gateway if it stops.
- `integrations/seqfilter-gate.service`: systemd service with automatic restart and hardening.
- Troubleshooting manual: bypass plan for a failed gateway.

## 0.8.0

- `seqfilter-gate doctor`: self-check of an installation. Checks the config (typos too),
  rules, listening ports, certificates (validity, key pairs, expiry), the SIEM connection
  (DNS, TCP, TLS, Splunk HEC token, Elastic credentials), archive disk space in days, the
  running gateway's counters (lost, rejected, queued) and the console (four-eyes users,
  audit chain, TLS). Every problem has a code and a fix; `--json` for monitoring,
  `--bundle` writes a diagnostics archive without secrets or log contents.
- Console: **Health** screen runs the same check; admins can download the diagnostics bundle.
- `docs/troubleshooting.md`: troubleshooting manual by self-check code and by symptom.

## 0.7.0

- `seqfilter-console`: web console for `seqfilter-gate`. Overview (volumes, saving
  estimate, throughput, SIEM status), rule editor with a test on a traffic sample,
  four-eyes approval of rule changes, hash-chained audit log; roles viewer / editor /
  approver / admin; PBKDF2 passwords, session cookies, CSRF header, login rate limit,
  strict CSP, optional TLS. Standard library only.
- `seqfilter-gate build` replaces the output binary atomically, so a running gateway's
  program can be rebuilt in place.

## 0.6.0

- `seqfilter-gate`: syslog gateway in front of a SIEM. UDP/TCP/TLS syslog in (optional
  client certificates); `keep_always` and `drop` rules; SIEM out as syslog over TCP/TLS/UDP,
  Splunk HEC or Elastic `_bulk` (TLS with CA and host-name checks, client certificates,
  secrets from files, batching, retries; a sender thread queues while the SIEM is down),
  or file / stdout;
  hourly gzip archive compressed in parallel; JSON stats; `check`, `build` (standalone
  static program), `run`, `report`.
- `--kv` (key=value logs, FortiGate-style) and `--cef` (Common Event Format), with
  `syslog.severity` / `syslog.facility` from a leading `<PRI>`.
- `benchmarks/fortigate_logs.py`: realistic FortiGate log generator.

## 0.5.0

- License: Apache License 2.0 (LICENSE, NOTICE).
- `--json`: JSON lines with keys in any order, dotted paths into nested objects, escapes,
  early decision as soon as the needed keys are seen. 1.7 GB/s per core on JSON logs.
- Multi-core: `-T/--threads` (default all cores) for regular files; output keeps input order.
- Pipes: matches are written as they arrive, so seqfilter works on live input (`tail -F`).
- Fluent Bit: `--fluent-bit OUT.wasm` builds a filter_wasm plugin; tested with Fluent Bit 5.2.1.
- `integrations/`: tested examples for Vector 0.63 and Fluent Bit.

## 0.4.0 — first public release

- Packaging for PyPI: typed metadata, CI on Linux and macOS (Python 3.9–3.13).
- `benchmarks/` with scripts that reproduce the published numbers.
- No behaviour changes since 0.3.0.

## 0.3.0

- `-P/--prefilter TEXT`: state text that every matching row contains; candidate rows are
  still checked exactly.
- Faster start-up: repeated runs skip parsing and code generation and `exec` the cached
  program; `--print-binary` gives its path for direct use.
- Regular files are memory-mapped.

## 0.2.0

- End-relative columns `$-1`, `$-2`, ... parsed backwards from the end of each line and
  checked first.
- Literal prefilter with a SIMD two-byte search that switches itself off when candidates
  are dense.
- `-l/--lines` for quoted fields that never span lines (streaming input).

## 0.1.0

- SQL-style filter compiled to C per column layout, with early decision per row.
- `--explain`, `--advise`, `--stats`, `--emit-c`; quoted CSV mode.
