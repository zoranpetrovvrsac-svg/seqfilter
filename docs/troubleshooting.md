# seqfilter-gate – Troubleshooting manual

## Start here

Run the self-check first: it finds most problems by itself and tells you what to do.

```
seqfilter-gate doctor /etc/seqfilter/gate.toml
```

Or open the web console, go to **Health** and click **Run again**. Both run the same checks:

| Area | What is checked |
| --- | --- |
| config | The settings file reads correctly; misspelled settings |
| rules | `keep_always` and `drop` are valid; a `keep_always` rule exists |
| input | Listening ports are set, free or used by the gateway; TLS certificate and key |
| siem | Address, DNS, network connection, TLS certificate, Splunk token or Elastic key |
| archive | Directory exists and is writable; days of disk space left |
| gateway | Running; messages received, lost, rejected or queued |
| console | Users for four-eyes approval; audit log intact; TLS; reload command |

Each line starts with **OK**, **WARN** (works, but should be fixed) or **FAIL** (does not
work). Every WARN and FAIL has a code such as `S04`; find the code in the table below, then
read the matching problem in *Problems by symptom*.

- `--offline` skips connections to the SIEM.
- `--json` prints the results for a monitoring system.
- The exit code is 0 when everything is fine, 1 with warnings only and 2 with at least one
  problem, so monitoring can run it every few minutes.

Run the check as the same user the gateway runs as (for example
`sudo -u seqfilter seqfilter-gate doctor ...`); otherwise file permissions are judged for the
wrong user.

## Self-repair

Some problems the self-check can repair by itself. Each repair is shown first and runs only
after a yes; anything it changes in the config is backed up first (`gate.toml.bak-<time>`),
and every repair is written to the console's audit log.

```
seqfilter-gate doctor /etc/seqfilter/gate.toml --fix
```

It asks yes or no for each repair it can make. After the repairs it runs the self-check again
and shows the new result, so you see at once whether the problem is gone.

In the console, an admin clicks a **Repair…** button next to the problem on the Health screen;
the console says what will happen and repairs only after **Yes, repair**. Then it shows the
result and checks again.

![Health screen: the console asks before repairing a misspelled setting](img/console-repair-confirm.png)

Before: the console says what the repair will do and waits for **Yes, repair**.

![Health screen: the setting is repaired and the backup file is named](img/console-repaired.png)

After: the repair is done, the backup file is named, and the entry is in the audit log.

| Code | Repair |
| --- | --- |
| C03 | Correct a misspelled setting or section name (only when the intended name is clear) |
| S06 | Make a token or key file readable only by its owner |
| A01 | Create the missing archive directory |
| A02 | Move archive files older than `archive.move_after_days` to `archive.move_to` (only when both are set; nothing is deleted) |
| G02, G03 | Restart the gateway with `console.reload_command` |
| G10, G11 | Rebuild the gateway program, then restart it |
| G12 | Make the service restart the gateway by itself if it stops |

Never repaired automatically: certificates, tokens and passwords, network and firewall
settings, the filter rules (they need four-eyes approval) and the audit log.

## Self-check codes

| Code | Level | Meaning | What to do |
| --- | --- | --- | --- |
| C01 | FAIL | Config file missing or not valid TOML | The message gives line and column; check quotes and `'''` around rules |
| C02 | FAIL | A setting has a wrong value (format, empty `drop`) | Fix the setting named in the message |
| C03 | WARN | Unknown section or setting, ignored | Usually a typo: compare with `docs/gate.md` |
| R01 | FAIL | A rule cannot be read | Test it with `seqfilter-gate check` or the console's Rules screen |
| R02 | WARN | No `keep_always` rule | Add one for events that must always reach the SIEM |
| I01 | FAIL | No listening port, or not a number | Set `input.udp`, `input.tcp` or `input.tls_port` |
| I02 | WARN | Port below 1024 needs extra rights | Use `CAP_NET_BIND_SERVICE` in the service, or a port ≥ 1024 |
| I03 | FAIL | Port used by another program | Find it with `ss -lnp`; often rsyslog on 514 |
| I04 | FAIL | `input.bind` is not an address of this server | Use one of its addresses or `0.0.0.0` |
| I05 | WARN | Any computer can send logs (no `input.allow`) | List the devices' addresses in `input.allow`, or use TLS client certificates |
| I06 | FAIL | `input.allow` or `input.max_rate` has a wrong value | Addresses or networks like `10.20.0.0/16`; a positive number |
| I07 | FAIL | A `[[sources]]` entry has a wrong value | Name and address are required; `silent_after` is in seconds, 5 or more |
| T01 | FAIL | Certificate or key missing, unreadable, not PEM, or not a pair | Use the matching PEM certificate and key |
| T02 | WARN/FAIL | Certificate expires within 30 days, or has expired | Renew it and restart |
| T04 | WARN | `siem.verify = false` | Set `siem.ca_file` and remove `verify = false` |
| S01 | FAIL/WARN | SIEM address missing or does not fit `siem.type`; more than 4 destinations; `what` not `filtered`/`everything` | See *Nothing reaches the SIEM*; at most `[siem]` and three `[[outputs]]` |
| S03 | FAIL | SIEM host name cannot be resolved | Check the name and DNS |
| S04 | FAIL | No TCP connection to the SIEM | Firewall (timeout) or wrong port (refused) |
| S05 | FAIL | TLS to the SIEM fails | CA file, host name in certificate, or client certificate |
| S06 | FAIL/WARN | Auth file missing, empty or readable by others | Token on the first line, `chmod 600` |
| S07 | FAIL | Splunk HEC refuses the token or wrong port | Enable the token and HEC; use port 8088 |
| S08 | FAIL | Elastic refuses the key, or no `siem.index` | `ApiKey ...` or `Basic ...`; `create_doc` privilege |
| S09 | WARN | SIEM over UDP: delivery cannot be checked | Prefer `tcp://` or `tls://` |
| X01 | FAIL | Removing/masking not possible: csv input, or mask key file missing, readable by others or shorter than 16 characters | `head -c 32 /dev/urandom \| base64 > mask.key; chmod 600 mask.key` |
| X02 | FAIL | `[normalize]` cannot be used: unknown schema or mapping, a mapping error, or csv input | The message names the problem; `seqfilter-gate packs` lists the packs, and the message lists those with a mapping |
| X03 | FAIL | A `[[rollups]]` entry cannot be used | The message names the setting; `name`, `when`, `by` and the archive are required, csv input is not supported; with `text`, the fields must be in its patterns |
| A01 | WARN/FAIL | No archive, or directory missing or not writable | Set `archive.dir`, create it, give write access |
| A02 | WARN/FAIL | Less than 30 (WARN) or 7 (FAIL) days of disk left | Move or delete old archive files |
| A03 | WARN | `archive.level` outside 1–9 | Use 1 (fastest) unless disk is scarce |
| A04 | FAIL | The copy of the other gateway's archive is set up wrongly | The message names the setting; see [high-availability.md](high-availability.md), *One archive for both* |
| A05 | WARN | The other gateway's archive was not copied for an hour | Is that server running? `sudo -u seqfilter seqfilter-gate archive-copy /etc/seqfilter/gate.toml` shows the reason |
| G01 | WARN | No stats file configured | Set `stats.file` |
| G02 | FAIL | Stats file missing: gateway not running | Start it; read `journalctl -u seqfilter-gate` |
| G03 | FAIL | Stats not updated: gateway stopped or hung | Read the journal, restart |
| G04 | WARN | No messages received after 5 minutes | Devices, addresses, server firewall |
| G05 | FAIL | Messages lost: SIEM queue was full | Fix the SIEM connection; data is in the archive |
| G06 | FAIL | SIEM rejected messages | Journal shows the SIEM's answer |
| G07 | WARN | Messages queued or SIEM disconnected | SIEM down or too slow |
| G08 | WARN | Senders' TLS connections fail | Senders must trust the gateway's certificate |
| G09 | WARN | Messages over 64 KB were cut | Usually harmless |
| G10 | FAIL | `console.binary` missing or not executable | Rebuild it |
| G11 | WARN | Config newer than the gateway program | Rebuild and restart |
| G13 | WARN | Senders not in `input.allow` were refused | Add a missing device, or report it to security |
| G14 | WARN | A sender was over `input.max_rate`; extra messages went to the archive only | Journal names the sender; raise the limit if that traffic is normal |
| G15 | FAIL | A device listed in `[[sources]]` sends no logs | Check the device, its syslog settings and the network; raise `silent_after` if it is often quiet |
| G16 | WARN | A sender is over its limit right now | Journal names it (`flood-start`); raise `max_rate` if that traffic is normal |
| G17 | WARN | Too many roll-up groups at once; messages were sent one by one | Fewer or coarser fields in `by`, or a shorter `window` |
| G12 | WARN | The service does not restart the gateway if it stops | `Restart=always` in the service (see `integrations/seqfilter-gate.service`) |
| K01 | WARN/FAIL | Console database missing or not writable | Create users; fix permissions |
| K02 | FAIL | Audit log has been altered | Keep a copy; report to security |
| K03 | WARN | Four-eyes approval not possible | Add an approver |
| K04 | WARN | No sample for rule tests | Set `console.sample` or enable the archive |
| K05 | WARN | Console on the network without TLS | Set `console.tls_cert` and `console.tls_key` |
| K06 | FAIL | `console.reload_command` not found | Use a full path, e.g. `/usr/bin/systemctl` |
| K08 | WARN | Passwords alone are enough, or company sign-in does not check multi-factor | `console.require_2fa = true`; `console.oidc.require_mfa` or Conditional Access |
| K09 | FAIL | Company sign-in settings wrong, or the provider cannot be reached | docs/console.md, Company sign-in; DNS, proxy, `oidc.ca_file` |
| K07 | WARN | Audit log only protected by its hash chain, or forwarded without TLS | `console.audit_forward` and/or `console.audit_key_file` (docs/security.md) |

## Problems by symptom

Find what you see, then work down the steps; stop as soon as it is fixed. Codes in brackets
are the self-check codes.

### The gateway does not start (G02, G03, C01, C02, I01–I04, T01)

1. Read the reason: `journalctl -u seqfilter-gate -n 50`. Before it stops, the gateway prints
   a line saying what is wrong.
2. `bind: Address already in use`: another program uses the port (I03). `ss -lnp | grep :514`
   shows which one; stop it or pick another port.
3. `bind: Permission denied`: ports below 1024 need extra rights (I02). Add
   `AmbientCapabilities=CAP_NET_BIND_SERVICE` to the systemd service.
4. `--tls-port needs --tls-cert and --tls-key`, or a certificate error: see
   *TLS and certificates*.
5. A file name followed by `No such file or directory`: a path in the config is wrong. Use
   absolute paths.
6. After a manual edit of `gate.toml` the program must be rebuilt:
   `seqfilter-gate build gate.toml -o /usr/local/bin/seqfilter-gate-bank`, then restart (G11).

### The console says "the console database is busy"

Another program held the console's database for more than a minute: usually a
`seqfilter-gate doctor` or `repair` run, or a backup tool that locks files. Nothing was
changed; try again. If it keeps happening, find the program: `fuser -v
/var/lib/seqfilter-console/console.db`. The console itself keeps running.

## Nothing reaches the SIEM (S01, S03–S08, G04)

1. Is anything arriving? On the Overview screen, *Received* must grow. If not, see
   *No messages arrive*.
2. Run the self-check; the first `S` code points at the cause.
3. **Timeout** (S04): a firewall between the gateway and the SIEM drops the traffic. Ask the
   network team to open the port from this server to the SIEM.
4. **Refused** (S04): the SIEM host answers but nothing listens on that port. Check the port
   and that the input is enabled on the SIEM (syslog listener, HEC, Elastic HTTP).
5. **Certificate not accepted** (S05): see *TLS and certificates*.
6. **Splunk** (S07): HEC must be enabled under *Settings → Data inputs → HTTP Event Collector →
   Global Settings*, the token enabled, and the URL must use the HEC port (usually 8088, not
   8000 or 8089).
7. **Elastic** (S08): the first line of `siem.auth_file` must be `ApiKey <base64>` or
   `Basic <base64>`, and the key needs the `create_doc` privilege on `siem.index`.
8. Messages arrive at the SIEM but cannot be found: check the index, sourcetype and the SIEM's
   time zone; syslog timestamps without a year or zone are often placed in the wrong hour.

### No messages arrive (G04)

1. Check the devices send to this server's address and the right port and protocol (UDP vs
   TCP vs TLS must match the config).
2. See if packets arrive at all: `sudo tcpdump -n -i any port 514 -c 20`.
3. Nothing in tcpdump: the network or the device configuration. Something in tcpdump but the
   counter stays at 0: the server's own firewall (`firewall-cmd --list-all` or
   `nft list ruleset`) or SELinux blocks the port.
4. TLS senders: see G08 under *TLS and certificates*.

### Some events are missing in the SIEM

1. They are in the archive: search there first.
   `zcat /var/lib/seqfilter/archive/archive-20261207-10.log.gz | grep 'srcip=10.1.2.3'`.
2. If the event matched `drop`, it was kept out on purpose. Test the rule in the console's
   Rules screen with a sample containing the event, and add a `keep_always` condition if it
   must reach the SIEM. The change needs approval by a second person.
3. If counters show lost (G05) or rejected (G06) messages, see *Messages lost or rejected*.
4. Field names differ by device and firmware. Look at a raw line in the archive and use the
   exact field name and value in the rule (for example `subtype` vs `sub_type`).

### Messages lost or rejected (G05, G06, G07)

1. **Queued** (G07): while the SIEM is unreachable the gateway keeps up to 64 MB in memory and
   sends it when the SIEM is back. Fix the connection first.
2. **Lost** (G05): the queue was full. Everything is still in the archive; only the SIEM copy
   is missing. After fixing the connection, send the missing hour again with a copy of the
   config that has no [archive] and [stats] sections (so the archive and counters are not
   doubled): `zcat <archive file> | seqfilter-gate run resend.toml --in -`.
3. **Rejected** (G06): the SIEM refused messages.
   `journalctl -u seqfilter-gate | grep 'SIEM refused'` shows its answer: invalid token,
   missing index, field mapping conflict. Fix the cause on the SIEM side; rejected messages are
   not retried, so resend them from the archive as in step 2.

### TLS and certificates (T01, T02, T04, S05, G08)

1. All certificates and keys must be PEM files (text starting with `-----BEGIN`). Convert PFX:
   `openssl pkcs12 -in cert.pfx -out cert.pem -nodes`.
2. *Key does not belong to certificate* (T01): compare
   `openssl x509 -noout -modulus -in cert.pem | sha256sum` with
   `openssl rsa -noout -modulus -in key.pem | sha256sum`; they must be equal.
3. *Expired or expiring* (T02): renew, then restart the gateway (or the console).
4. *SIEM certificate not accepted* (S05): set `siem.ca_file` to the CA that signed the SIEM's
   certificate; the host name in `siem.url` must be the one written in the certificate. Do not
   leave `verify = false` in production (T04).
5. *Senders fail TLS* (G08): senders must trust the CA of the gateway's certificate; with
   `tls_client_ca` every sender also needs a client certificate from that CA.

### Archive and disk space (A01–A05)

1. The archive writes one compressed file per hour. Check space with
   `df -h /var/lib/seqfilter/archive`.
2. When the disk is full, new archive data cannot be written and is lost, while the SIEM still
   receives its share. Keep at least 30 days of space (the self-check estimates it from the
   last 24 hours).
3. Move files older than the retention period to cheaper storage, for example with a nightly
   job: `find /var/lib/seqfilter/archive -name '*.gz' -mtime +90 -exec mv {} /mnt/cold/ \;`.
4. Archive files are normal gzip: any tool can read them, also without seqfilter.
5. After a power failure `zcat` may stop with an error in the middle of a file. The console's search
   reads on after the damaged place and names the file.

### Console problems (K01–K06)

1. **Cannot sign in**: after 5 wrong passwords the address is blocked for 1 minute. An admin
   resets a password with `seqfilter-console user password NAME --config gate.toml`.
   Lost authenticator phone: `seqfilter-console user reset-2fa NAME --config gate.toml`.
   *Code not right*: the phone's clock must be correct (automatic time). Company sign-in
   *not in any group*: add the person to one of the groups in `console.oidc.role_groups`;
   *sign-in link expired*: start again from the console page (links last 10 minutes).
2. **Approve button greyed out**: the author of a change cannot approve it (four-eyes).
   Another approver must do it (K03).
3. **Change failed**: the Changes screen shows why. *Rules changed since proposal* means
   someone else's change was applied first; propose again. A build error means the C compiler
   or OpenSSL/zlib development files are missing on the console server.
4. **Change applied but nothing changed**: `console.reload_command` is missing or wrong (K06),
   so the new program is not loaded.
5. **Rule test says no sample** (K04): set `console.sample` to a log file, or wait until the
   archive has a file.
6. **Audit log altered** (K02): do not repair it. Copy `console.db` for investigation and
   inform the security team.
7. **Overview shows no data**: the console reads `stats.file`; it must point to the same file
   the gateway writes (G01, G02).

### High CPU or slow processing

1. Check the volume on the Overview screen: CPU use grows with the number of messages, so a
   jump in CPU usually means a jump in traffic, not a fault.
2. `archive.level` above 1 costs CPU; use 1 unless disk space is scarce (A03).
3. Put the most common conditions first in the rules. `seqfilter --advise` on a sample
   suggests a faster field order.

## If the gateway fails: bypass

When the gateway is down and cannot be fixed quickly, send the logs straight to the SIEM, as
before the gateway was installed; nothing has to wait for support.

Prepare this once, during installation:

- Write down, for every device, the syslog destination it had before the gateway (SIEM
  address, port, protocol).
- Best: let devices send to a DNS name such as `syslog.bank.local` that points to the
  gateway. Bypass is then one DNS change instead of a change on every device.
- In production run two gateways behind one address ([high-availability.md](high-availability.md)):
  if one stops, the other keeps the logs flowing and bypass is rarely needed.

Bypass, when needed:

1. Point the DNS name (or each device) back to the SIEM's syslog input. On FortiGate:
   `config log syslogd setting`, `set server <SIEM address>`, `set port <SIEM port>`, `end`.
2. Check in the SIEM that events arrive again.
3. Note the time: from now until the switch back the SIEM receives everything, so its volume
   and cost go up for that period, and nothing is archived by the gateway.
4. Fix the gateway with this manual or send the diagnostics bundle. Run the self-check until
   it shows no problems.
5. Point the DNS name (or the devices) back to the gateway and check the Overview screen shows
   messages arriving.

Bypass needs a syslog input on the SIEM. If the SIEM only accepts Splunk HEC or Elastic, keep
a second gateway ready instead.

## Diagnostics bundle

If this manual does not solve the problem, send a diagnostics bundle by e-mail instead of
arranging a call.

```
seqfilter-gate doctor /etc/seqfilter/gate.toml --bundle diag.tar.gz
```

An admin can also download it from the console: **Health → Download diagnostics bundle**.

| File | Contents |
| --- | --- |
| self-check.txt, self-check.json | The full self-check result |
| config-redacted.toml | The config; values of settings named password, secret, token or API key are removed |
| stats.json | The gateway's counters |
| system.txt | seqfilter and Python versions, operating system, CPUs, memory |
| journal.txt | The gateway's last 300 lines from the system journal, if available (errors only, never log messages) |

The bundle never contains log messages, the token or key files, private keys or the console
database. Check it yourself before sending: `tar -tzvf diag.tar.gz`, then open the files.

In the e-mail, write what you see, since when, and what changed just before (new firewall
rule, certificate renewal, SIEM upgrade).
