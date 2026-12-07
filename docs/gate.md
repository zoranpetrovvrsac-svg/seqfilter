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
seqfilter-gate doctor gate.toml              # self-check with a fix for every problem (docs/troubleshooting.md)
```

The production server needs no compiler and no Python: `build` produces one program
(about 1.3 MB) with the rules compiled in. A rule change is a new build, which fits a
change-approval process: the program that runs is exactly the one that was reviewed.

## Outputs to the SIEM

| `siem.type` | `siem.url` | For |
| --- | --- | --- |
| `syslog` | `tcp://host:514`, `tls://host:6514`, `udp://host:514` | QRadar, ArcSight, LogRhythm, Splunk syslog inputs, Sentinel's syslog/CEF forwarder |
| `splunk_hec` | `https://splunk:8088` | Splunk HTTP Event Collector (`/services/collector/event`) |
| `elastic` | `https://elastic:9200` | Elasticsearch / Elastic Security, `_bulk` API into `siem.index` |
| | `file:/path`, `stdout` | testing, other tools |

* **TLS** (`tls://`, `https://`): the SIEM's certificate is checked against `ca_file` (or
  the system's CA store) and its host name. Optional client certificate (`cert_file`,
  `key_file`) for mutual TLS. TLS 1.2 or newer. `verify = false` turns the checks off, for
  tests only.
* **Secrets** are read from a file (`auth_file`), never from the command line, so they do
  not show up in process lists. For Splunk the file holds the HEC token; for Elastic the
  whole `Authorization` value, e.g. `ApiKey <key>` or `Basic <base64>`.
* **Batching:** HTTP outputs send up to `batch_bytes` (default 1 MB) per request, at least
  every `flush_ms` (default 1000) milliseconds, over a kept-alive connection.
* **Errors:** network errors, HTTP 429 and 5xx are retried (every second) without losing
  messages. Other HTTP errors (bad token, malformed data) are not retried: those
  messages are counted as `siem_rejected_msgs` and the reason is logged. For Elastic, the
  documents a bulk request rejects are counted as rejected and the rest as delivered.

## Inputs

| Input | Option |
| --- | --- |
| syslog over UDP | `udp = 514` |
| syslog over TCP, one message per line | `tcp = 514` |
| syslog over TLS | `tls_port = 6514`, `tls_cert`, `tls_key`; with `tls_client_ca`, senders must present a certificate signed by that CA (mutual TLS) |


Senders: `allow = ["10.20.0.0/16", "192.168.5.10"]` in `[input]` (option `--allow`, repeatable)
accepts only those addresses; anything else is refused and counted as `rejected_senders`.
`max_rate = 5000` (option `--max-rate`) lets each sender address send at most that many
messages a second to the SIEM; the rest go to the archive only and are counted as
`rate_limited_msgs`. See [security.md](security.md).

## Behaviour

* **SIEM unreachable or slow:** network outputs run in their own thread, so receiving
  never waits for the SIEM. Messages are queued in memory (up to 64 MB) and delivered when
  the SIEM is back; the gateway reconnects every second. Beyond 64 MB, new SIEM messages
  are counted as lost in the stats; the archive still gets them.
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

## Tested

* TLS output: delivered with a trusted CA; refused with an untrusted CA and with a wrong
  host name (messages kept in the queue); mutual TLS with a client certificate.
* TLS input: a sender with a trusted client certificate is accepted; senders with a
  certificate from another CA or none are refused.
* Splunk HEC: against Vector 0.63's `splunk_hec` receiver (a separate implementation of the
  HEC protocol) over TLS with a token: 7,310 events delivered, identical and in order; a
  wrong token is refused (HTTP 401) and counted as rejected.
* Elastic: against a test server that speaks the `_bulk` protocol (not a real
  Elasticsearch), including 503 responses (retried, nothing lost), partly rejected bulk
  requests (counted per document) and chunked responses.

## Current limits

* Not yet tested against a production Splunk or Elasticsearch installation.
* Microsoft Sentinel's direct ingestion API (Entra ID OAuth) is not built; use its
  syslog/CEF forwarder.
* With a statically linked program, the system CA store location is the build machine's;
  set `ca_file` explicitly on servers from another Linux family.
* Linux.
