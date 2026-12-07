# seqfilter-console

A web console for [seqfilter-gate](gate.md). It shows what the gateway is doing and lets a
security team change the filter rules with a test on real traffic, a second person's
approval and a tamper-evident audit log.

It needs only Python 3.10+ (standard library); there is nothing else to install.

## Screens

| Screen   | What it shows |
|----------|---------------|
| Overview | Messages and bytes in, sent to the SIEM, kept out; estimated yearly saving; throughput over the last hour; SIEM output status |
| Rules    | The current `keep_always` and `drop` rules, an editor, and a **Test** button that runs the edited rules over a traffic sample and shows what would reach the SIEM, with examples |
| Changes  | Proposed rule changes with their test result and a diff; approvers apply or reject them |
| Audit    | Every sign-in, proposal, decision and rule change, in a hash chain; the screen says whether the chain is intact |

## Roles

| Role     | Can |
|----------|-----|
| viewer   | see everything, test rules |
| editor   | + propose rule changes |
| approver | + approve or reject changes proposed **by someone else** (four-eyes) |
| admin    | + manage users |

An approved change is applied only if the live rules are still the ones the change was
proposed against. The console rewrites `[rules]` in the gateway config, rebuilds the gateway
binary (if `console.binary` is set) and runs `console.reload_command` (for example
`systemctl restart seqfilter-gate`). If any step fails the old config is restored and the
change is marked *failed*.

## Setup

Add a `[console]` section to the gateway config:

```toml
[console]
port = 8443
bind = "0.0.0.0"
tls_cert = "/etc/seqfilter/console.crt"
tls_key  = "/etc/seqfilter/console.key"
data = "/var/lib/seqfilter-console"     # users, sessions, changes, audit (SQLite)
sample = "/var/lib/seqfilter/sample.log" # optional; otherwise the newest archive file is used
binary = "/usr/local/bin/seqfilter-gate-bank"
reload_command = "systemctl restart seqfilter-gate"

[stats]
file = "/run/seqfilter/stats.json"   # the console reads the gateway's live counters
price_per_gb = 150                   # for the saving estimate
currency = "EUR"
```

Create users and start it:

```sh
seqfilter-console user add ana   --role editor   --config gate.toml
seqfilter-console user add marko --role approver --config gate.toml
seqfilter-console user add root  --role admin    --config gate.toml
seqfilter-console serve --config gate.toml
```

`user list`, `user password NAME`, `user disable NAME` and `user enable NAME` manage
accounts; `--password-stdin` reads the password from a pipe for scripted setups.

## Security

- Passwords: PBKDF2-SHA256, 310,000 rounds, per-user salt; at least 12 characters.
- Sessions: random tokens in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` with TLS),
  8-hour lifetime.
- Every state-changing request must carry the header `X-Seqfilter: 1`, which a cross-site
  form cannot send.
- Five failed sign-ins from one address lock it out for a minute.
- Strict Content-Security-Policy (no inline script or style), `X-Frame-Options: DENY`.
- Without TLS the console warns when it listens on anything other than localhost.
- Audit entries are chained with SHA-256: each entry includes the hash of the one before,
  so editing or deleting a row in the database is detected on the Audit screen.
