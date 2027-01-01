# seqfilter-console

A web console for [seqfilter-gate](gate.md). It shows what the gateway is doing and lets a
security team change the filter rules with a test on real traffic, a second person's
approval and a tamper-evident audit log.

It needs only Python 3.10+ (standard library); there is nothing else to install.

## Screens

| Screen   | What it shows |
|----------|---------------|
| Overview | Messages and bytes in, sent to the SIEM, kept out; estimated yearly saving; throughput over the last hour; SIEM output status |
| Rules    | The current `keep_always` and `drop` rules, an editor, **Start from a ready pack** (FortiGate, Palo Alto, Check Point, Cisco, Windows, Linux, AWS CloudTrail, Microsoft Entra ID, Microsoft 365), and a **Test** button that runs the edited rules over a traffic sample and shows what would reach the SIEM, with examples |
| Archive  | Search a time range of the archive with a condition, download the result, or send it to the SIEM again (approver role; every action needs a reason and is audited) |
| Changes  | Proposed rule changes with their test result and a diff; approvers apply or reject them |
| *Detections* | Only with seqfilter Enterprise: which detection rules (Sigma or your own) lose messages, and what to do about it |
| Audit    | Every sign-in, proposal, decision and rule change, in a hash chain; the screen says whether the chain is intact |

## Roles

| Role     | Can |
|----------|-----|
| viewer   | see everything, test rules |
| editor   | + propose rule changes |
| approver | + approve or reject changes proposed **by someone else** (four-eyes); search, download and re-send archived messages |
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
# trusted_proxies = ["10.0.5.10"]       # only behind a reverse proxy (docs/security.md)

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

## Two-factor sign-in

With `console.require_2fa = true`, every console account must add a 6-digit code from an
authenticator app (Microsoft Authenticator, Google Authenticator, FreeOTP, ...) after the
password. At the first sign-in the console shows a setup key; the user adds it in the app and
types one code to confirm. Without `require_2fa`, users can turn it on themselves on
**Your account** (click your name at the top right).

- Each code works once; five wrong codes end the attempt, and wrong codes count towards the
  sign-in lock (five failures from one address: one minute).
- Lost phone: an admin runs `seqfilter-console user reset-2fa NAME --config gate.toml`; the user
  sets it up again at the next sign-in. Every step is in the audit log.

## Company sign-in (OpenID Connect)

People sign in with their company account through the organisation's identity provider:
Microsoft Entra ID (Azure AD), AD FS (Windows Server 2016 or later), Okta, Keycloak or any
OpenID Connect provider. Their **groups decide the console role**, checked at every sign-in,
so moving someone between groups changes their role and closing their company account ends
their access. The provider's own multi-factor and conditional-access rules apply.

```toml
[console]
local_login = "admins"            # passwords only for emergency admin accounts ("none": no passwords)

[console.oidc]
issuer = "https://login.microsoftonline.com/<tenant id>/v2.0"
client_id = "<application (client) id>"
client_secret_file = "/etc/seqfilter/oidc.secret"     # first line: the client secret; chmod 600
redirect_uri = "https://seqfilter.bank.local:8443/oidc/callback"
groups_claim = "roles"            # Entra app roles; "groups" for group ids or names
button_label = "Sign in with Microsoft"
mfa_enforced_by_provider = true   # Entra: MFA required by a Conditional Access policy (see below)
# require_mfa = true              # AD FS, Okta, Keycloak: refuse sign-ins without 'mfa' in the amr claim
# ca_file = "/etc/seqfilter/internal-ca.pem"          # provider with an internal certificate (AD FS)

[console.oidc.role_groups]
admin = ["Seqfilter.Admin"]
approver = ["Seqfilter.Approver"]
editor = ["Seqfilter.Editor"]
viewer = ["Seqfilter.Viewer"]
```

A user gets the highest role of the groups they are in; someone in none of them is refused.
A company account never takes over a local console account with the same name.

**Microsoft Entra ID**

1. *App registrations → New registration*: name "seqfilter console", platform *Web*, redirect
   URI `https://<console address>/oidc/callback`.
2. *Certificates & secrets → New client secret*: put the value in `client_secret_file`.
3. *App roles → Create app role* for each of Seqfilter.Admin, .Approver, .Editor, .Viewer
   (allowed member types: users/groups). In *Enterprise applications → seqfilter console →
   Users and groups*, assign the bank's groups to these roles. Use `groups_claim = "roles"`.
   (Group claims also work, but users in many groups get no `groups` claim from Entra.)
4. *Conditional Access*: a policy that requires multi-factor authentication for this
   application. Entra v2.0 ID tokens do not report how the user signed in, so the console
   relies on the policy; set `mfa_enforced_by_provider = true` to record that.
5. `issuer` is `https://login.microsoftonline.com/<tenant id>/v2.0`; `client_id` is the
   *Application (client) ID*.

**AD FS**: *Application groups → Server application* with the redirect URI, a shared secret,
and an issuance rule that sends group membership (`groups` or `roles`). `issuer` is
`https://<adfs host>/adfs`. AD FS reports `amr`, so `require_mfa = true` works when the access
control policy requires MFA.

**Checks.** The console uses the authorization code flow with PKCE and a client secret; the
browser's sign-in is bound to the browser that started it; the ID token's RS256 signature is
checked with the provider's published keys, together with issuer, audience, expiry and nonce.
`seqfilter-gate doctor` checks the settings and that the provider answers (K08, K09).

**SAML 2.0** — for identity providers used over SAML rather than OpenID Connect, seqfilter
Enterprise adds company sign-in with SAML (`[console.saml]`, the same group-to-role mapping); see the
Enterprise documentation. The open console keeps only a neutral sign-on hook and no SAML code itself.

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
