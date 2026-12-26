# Deploying seqfilter-gate securely

A checklist for the server that runs the gateway and the console. The self-check
(`seqfilter-gate doctor`) verifies most of it; codes are in brackets.

## Who may send logs

- **Allow only your devices** (I05): list the firewalls' and servers' addresses. Everything
  else is refused and counted (G13).

  ```toml
  [input]
  allow = ["10.20.0.0/16", "192.168.5.10"]
  ```

- **Prefer TLS with client certificates** for senders that support it (`tls_port`,
  `tls_cert`, `tls_key`, `tls_client_ca`). Plain UDP can be spoofed: an attacker who can send
  packets can pretend to be an allowed address. The allowlist stops casual abuse; client
  certificates stop forgery.
- **Limit each sender** (G14): `max_rate = 5000` messages a second per sender address. A flood
  from one address (an attack, or a faulty device) cannot crowd out the others: messages over
  the rate skip the SIEM and go to the archive only, so nothing is lost. Set it well above the
  busiest device's normal peak (check the Overview screen). `keep_always` events have a limit of
  the same size of their own, so a flood of other messages cannot push them out.
- **Know when a device goes silent** (G15): list the devices that must send logs in `[[sources]]`.
  See [gate.md](gate.md#devices-that-must-send-logs).

## The SIEM connection

- Use `tls://` or `https://` with `siem.ca_file`; never `verify = false` in production (T04).
- Keep tokens and API keys in `siem.auth_file`, mode 600, owned by the gateway's user (S06).

## The server

- Run the gateway as its own user, never root; use `integrations/seqfilter-gate.service`
  (automatic restart, `CAP_NET_BIND_SERVICE` for port 514, read-only system, private /tmp).
- **The config file is powerful**: whoever can change it changes the rules and the commands the
  console runs (`reload_command`). Owner root, group of the console user, mode 640, and only
  the console (through four-eyes approval) or system administrators may write it:

  ```
  chown root:seqfilter /etc/seqfilter/gate.toml && chmod 640 /etc/seqfilter/gate.toml
  ```

  If the console must write approved rules, give its user write access to that one file only.
- Archive directory: owned by the gateway's user, mode 750; keep at least 30 days of space (A02).

## The console

- **Internal network only.** It is not designed to face the internet. Put it behind the
  organisation's reverse proxy or VPN, or bind it to `127.0.0.1` and reach it through SSH.
- TLS (`console.tls_cert`, `console.tls_key`) whenever it listens on a network address (K05).
- **Two-factor or company sign-in** (K08): `console.require_2fa = true`, or company sign-in
  (`[console.oidc]`) with multi-factor enforced by the provider and `local_login = "admins"`.
- **Behind a reverse proxy**, name it: `console.trusted_proxies = ["10.0.5.10"]` (addresses or
  networks). Then sign-in limits and the audit log use the visitor's address from the proxy's
  `X-Forwarded-For`. Without this setting the header is ignored and all visitors count as one
  address: five wrong passwords by one person make everybody wait a minute.
- **One person, one account.** Four-eyes approval compares account names, so nobody may have two
  accounts. Accounts are made only on the server (`seqfilter-console user add`), never on the
  web page, and every new one is in the audit log. With company sign-in, set
  `local_login = "admins"` so that nobody has a local account beside the company one.
- At least one editor and a different approver, so four-eyes approval works (K03). Disable
  accounts of people who leave: `seqfilter-console user disable NAME`.
- **Protect the audit log** (K07). The hash chain shows edits, and an end mark shows when the newest
  entries were deleted. But someone who can write the database could rebuild both, or put back
  an older copy of the whole database. Close that gap:
  - send every entry to the SIEM or a log server, out of reach of this server:
    `console.audit_forward = "tls://siem.bank.local:6514"`;
  - and sign entries with a key kept outside the database:
    `seqfilter-console audit-key /etc/seqfilter/audit.key`, then
    `console.audit_key_file = "/etc/seqfilter/audit.key"`. Keep a copy of the key in the
    organisation's secret store; without it the signatures cannot be checked.
  Signing does not show an older copy put back; only the first measure does.

## Releases

Check every release before installing it: `sha256sum -c SHA256SUMS` and
`gh attestation verify <file> --repo zoranpetrovvrsac-svg/seqfilter` (see SECURITY.md).

## Known limits

- Company sign-in uses OpenID Connect; SAML-only and LDAP-only setups are not supported
  (AD FS and Entra ID both offer OpenID Connect).
- Plain UDP and TCP syslog have no sender authentication: use TLS with client certificates
  where devices support it.
- An attacker with root on the server can do anything the gateway can; forward the audit log
  and monitor the server like any other security system.
