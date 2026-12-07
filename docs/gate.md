# seqfilter-gate: security logs before the SIEM

`seqfilter-gate` receives syslog from firewalls and other security devices, sends the
events that matter to the SIEM, and archives everything compressed. SIEMs are paid by
volume; the archive keeps the full record for audits and investigations at a fraction of
that cost.

```
 firewalls, proxies, IDS ──syslog──► seqfilter-gate ──► SIEM   (keep_always OR NOT drop)
                                            │
                                            └──► archive: hourly .gz files (everything)
```

## Rules

| Rule | Meaning |
| --- | --- |
| `keep_always` | events that always reach the SIEM: denies, attacks, malware, failed logins, high severity |
| `drop` | noise that does not need to be in the SIEM, such as allowed traffic sessions |

A message goes to the SIEM if it matches `keep_always`, or if it does not match `drop`.
`keep_always` wins over `drop`. Rules use the seqfilter filter syntax (`=`, `<`, `IN`,
`LIKE`, `IS EMPTY`, `AND`, `OR`, `NOT`).

Formats and field names:

| `format` | Field names | Example |
| --- | --- | --- |
| `kv` | the keys in the message (FortiGate, many appliances) | `action = 'deny' AND dstport = 445` |
| `cef` | `cef.vendor`, `cef.product`, `cef.signature_id`, `cef.name`, `cef.severity`, and the extension keys | `cef.severity >= 8 OR act = 'blocked'` |
| `json` | keys and dotted paths | `event.outcome = 'failure'` |
| `csv` | `input.columns` (e.g. Palo Alto CSV) | `action = 'deny'` |

For `kv` and `cef`, a leading syslog `<PRI>` gives `syslog.severity` (0 emergency to 7
debug) and `syslog.facility`.

## Workflow

```sh
seqfilter-gate check gate.toml sample.log    # what goes where, with examples, before going live
seqfilter-gate build gate.toml -o gate       # one standalone program (statically linked)
./gate --udp 514 --tcp 514 --siem tcp://siem:514 --archive /var/lib/gate/archive \
       --stats /var/lib/gate/stats.json      # `build` prints this command for your config
seqfilter-gate report gate.toml              # volumes in and out, and the estimated saving
```

The production server needs no compiler and no Python: `build` produces one program
(about 1.3 MB) with the rules compiled in. A rule change is a new build, which fits a
change-approval process: the program that runs is exactly the one that was reviewed.

## Behaviour

* **SIEM unreachable (TCP):** messages are queued in memory (up to 64 MB) and delivered
  when the connection is back; the gateway reconnects every second. Beyond 64 MB, new
  SIEM messages are counted as lost in the stats; the archive still gets them.
* **Archive:** 4 MB blocks compressed in parallel on all cores and appended to an hourly
  file; the files are ordinary gzip files (`zcat`, `gunzip`). Written at least every
  `stats.interval` seconds, and on shutdown (SIGTERM, SIGINT).
* **Stats:** JSON counters (messages and bytes in, to the SIEM, kept out, lost, SIEM
  connection state), rewritten atomically every `stats.interval` seconds.
* **Framing:** UDP: one message per datagram. TCP: one message per line (the common
  "non-transparent framing" of RFC 6587). Messages over 64 KB are truncated and counted.

## Measured

1 M realistic FortiGate lines (543 MB), the rules in `integrations/gate.example.toml`
without the event rule, on a 2-core VM, SIEM output to a file and archive of everything:

| | Time | CPU | Throughput |
| --- | --- | --- | --- |
| seqfilter-gate | 1.41 s | 2.71 s | 386 MB/s, 370 k msgs per CPU-second |
| Vector 0.63 (parse_key_value + same rules) | 18.24 s | 32.58 s | 30 MB/s, 31 k msgs per CPU-second |

Both sent the same 242,761 messages to the SIEM. Routing alone (no archive) runs at
about 980 MB/s on one core; with the archive, gzip compression is most of the work.
In this sample, 79% of the bytes stayed out of the SIEM; the real share depends on the
devices and the rules.

Tested end to end over the network: 180,000 messages over TCP and 20,000 over UDP; the
SIEM received exactly the expected 48,346 and the archive all 200,000. With the SIEM
down, messages were queued and all delivered after it came back.

## Current limits

* Outputs: syslog over TCP or UDP, files, stdout. That covers SIEMs that accept syslog
  (QRadar, ArcSight, LogRhythm, Splunk with a syslog input, Microsoft Sentinel through
  its syslog/CEF forwarder). HTTP outputs (Splunk HEC, Elastic, Sentinel's ingestion API)
  and TLS are not built yet.
* No TLS on inputs or outputs yet; use it on a trusted network segment or with a TLS
  terminator (stunnel, HAProxy) in front.
* Linux.
