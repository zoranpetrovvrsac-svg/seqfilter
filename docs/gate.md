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
`LIKE`, `ILIKE` (ignoring letter case), `IS EMPTY`, `AND`, `OR`, `NOT`).

Formats and field names:

| `format` | Field names | Example |
| --- | --- | --- |
| `kv` | the keys in the message (FortiGate, many appliances) | `action = 'deny' AND dstport = 445` |
| `cef` | `cef.vendor`, `cef.product`, `cef.signature_id`, `cef.name`, `cef.severity`, and the extension keys | `cef.severity >= 8 OR act = 'blocked'` |
| `json` | keys and dotted paths | `event.outcome = 'failure'` |
| `csv` | `input.columns` (e.g. Palo Alto CSV) | `action = 'deny'` |

For `kv` and `cef`, a leading syslog `<PRI>` gives `syslog.severity` (0 emergency to 7
debug) and `syslog.facility`, and `line` is the whole message, for sources that are not
key=value (Cisco, Linux): `line LIKE '%ASA-6-302013:%'`. A real key named `line` wins.

### Ready rule packs

```sh
seqfilter-gate packs                                   # list them
seqfilter-gate init --pack paloalto gate.toml          # a complete starting config
```

| Pack | Source | Format |
| --- | --- | --- |
| `fortigate` | Fortinet FortiGate | `kv` |
| `paloalto` | Palo Alto Networks PAN-OS, syslog profile in CEF | `cef` |
| `checkpoint` | Check Point Log Exporter in CEF | `cef` |
| `cisco-asa` | Cisco ASA and Firepower Threat Defense syslog | `kv` (uses `line`) |
| `windows-winlogbeat` | Windows event logs from Winlogbeat or Elastic Agent | `json` (`event.code`) |
| `windows-nxlog` | Windows event logs from NXLog `to_json()` | `json` (`EventID`) |
| `linux` | Linux syslog: sshd, sudo, PAM, user changes, auditd | `kv` (uses `line`) |
| `cloudtrail` | AWS CloudTrail, see [cloud.md](cloud.md) | `json` |
| `entra` | Microsoft Entra ID sign-in and audit logs, see [cloud.md](cloud.md) | `json` |
| `microsoft365` | Microsoft 365 audit log, see [cloud.md](cloud.md) | `json` |

Each pack keeps what investigations need (denies, threats, configuration changes, failed
logins, account and group changes, log clearing, high severity) and drops the bulk noise
(allowed sessions, connection build/teardown, logoffs, handle and filtering-platform
events, cron). Every pack ships with sample lines that the tests route through the
compiled filter. A pack is a starting point: check it on your own sample with
`seqfilter-gate check` before going live. In the console, the Rules page has the same
packs under "Start from a ready pack"; loading one only fills the editor, and the change
still needs an approver.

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

## Removing and masking personal data

```toml
[transform]
remove = ["msg", "devid"]             # fields left out of what the SIEM receives
mask = ["user", "srcip", "dstuser"]   # values replaced
mask_card_numbers = true              # mask payment card numbers wherever they appear
mask_key_file = "/etc/seqfilter/mask.key"   # optional, at least 16 characters, readable only by seqfilter
```

With a key, a masked value becomes `p:` and 16 hex digits (HMAC-SHA256 with the key): the
same user always gets the same pseudonym, so the SIEM can still correlate, but the name
cannot be read back without the key. Without a key, values become `[masked]`. For `json`,
use dotted paths (`user.name`). The archive keeps the original messages, so an
investigation can still see who it was; access to the archive is the control (see the
console's Archive page, approver role, audited). `remove` and `mask` work for `kv`, `cef`
and `json`, not `csv`.

`mask_card_numbers` is different: it does not need a field name and works for every format,
plain text included. It scans the whole message for runs that look like a payment card
number — 13 to 19 digits, with single space or hyphen separators allowed between digits,
that pass the Luhn check — and masks each the same way (`p:…` with a key, `[masked]`
without). The digits alone decide the pseudonym, so `4111 1111 1111 1111` and
`4111111111111111` mask to the same value. It mirrors a card scanner's heuristic, so it can
occasionally mask a non-card number of the right length that happens to pass Luhn; the
archive keeps the original either way.

## Rolling up repeated messages

A port scan or a misconfigured device can write the same event 50,000 times. A roll-up sends the
first one at once and the others as one summary with their number:

```toml
[[rollups]]
name = "denied connections"
when = "type = 'traffic' AND action = 'deny'"   # which messages, in the filter syntax
by = ["srcip", "dstip"]        # messages with the same values here belong together
window = 60                    # seconds until the summary is sent: 5 to 3600, default 60
first = 1                      # messages of each group that go through at once, default 1
distinct = ["dstport"]         # count the different values of these fields (optional, up to 4)
```

The summary is the last message of the group, with fields added at its end:

```
type=traffic action=deny srcip=10.9.9.9 dstip=10.0.0.5 dstport=8443 ... seqfilter_rollup="denied connections"
  seqfilter_count=4999 seqfilter_first="2026-12-27T10:00:00Z" seqfilter_last="2026-12-27T10:00:41Z" seqfilter_distinct_dstport=1021
```

| Input | Added |
| --- | --- |
| `kv` | the fields above |
| `cef` | `seqfilterRollup`, `seqfilterCount`, `seqfilterFirst`, `seqfilterLast`, `seqfilterDistinctDpt` |
| `json`, and every message rewritten by `[normalize]` | an object `seqfilter` with `rollup`, `count`, `first`, `last` and `distinct` |

**Plain-text messages** (Cisco ASA, Linux) have no named fields. `text` says where their values are:

```toml
[[rollups]]
name = "asa denies"
when = "line LIKE '%-106023:%' OR line LIKE '%-106100:%denied%'"
text = "cisco-asa"             # or "linux": the patterns of that rule pack
by = ["src", "dst"]
distinct = ["dport"]

[[rollups]]
name = "failed ssh logins"
when = "line LIKE '%Failed password%'"
text = "linux"
by = ["src"]
distinct = ["user"]
```

| `text` | Messages | Values |
| --- | --- | --- |
| `cisco-asa` | denied traffic (106001, 106006, 106014, 106015, 106023, 106100, 710003), denied logins (605004, 113015) | `proto`, `src`, `sport`, `dst`, `dport`, `user` |
| `linux` | failed SSH logins, invalid users, too many attempts | `user`, `src`, `sport` |

For other messages write the patterns yourself, as in `text = ["Deny {proto} src {src}/{sport} dst {dst}/{dport} by "]`.
`{name}` is a value without spaces, `{*}` is anything, `{end}` is the end of the message. A
pattern begins with text that is in the message, and the first pattern that fits counts. A
message that fits none is sent as usual. If a sender can choose part of the text, such as a user
name, finish the pattern with `{end}`, so that a made-up name cannot pose as the address.
Messages of different hosts (the name after the time) and of different patterns are never put
together. `src` in some Cisco messages includes the interface, as in `outside:203.0.113.5`.

* `count` is the messages that were **not** sent one by one. To count events in the SIEM, add up
  `seqfilter_count`, with 1 for messages that do not have it. The other fields that differ within
  the group, such as `dstport` above, are those of the last message only.
* **Every message stays in the archive**, which is therefore required.
* Only messages on their way to the SIEM are rolled up, and **`keep_always` messages too**: scans
  are denies, and denies are usually in `keep_always`. Choose `when` so that it does not match
  events of which every single one must reach the SIEM, such as malware or administrator logins.
* **Check the SIEM's rules that count events**, such as "20 failed logins in 5 minutes": they see
  fewer events. Use `seqfilter_count` in them, or set `first` to at least their threshold and
  `window` to at least their period.
  Rules that look at single messages see the first and the last of each group only; the Enterprise
  detection check counts the others as kept out, so it shows which rules would miss something.
* The window starts with the first message of a group and does not get longer. A summary arrives
  up to `window` seconds late. If only one message was held back, it is sent as it is.
* A message without one of the `by` fields is sent as usual, and so are messages beyond 64 MB of
  open groups (self-check G17). Messages of different sender addresses are never put together;
  behind a syslog relay, add the device's field (such as `devname`) to `by`. With `text` the host
  name is taken into account by itself.
* If more than one roll-up fits, the first one counts. `distinct` is an estimate, close to exact for small
  numbers and within about 3 % up to 10,000; above 30,000 it stops growing.
* A destination with `what = "everything"` gets every message and no summaries. Roll-ups come
  before the rate limit, so repeated messages do not use it up.
* A stop or restart sends the open summaries first. After a crash or power cut they are missing in
  the SIEM; the messages are in the archive. With two gateways, each makes its own.
* Not for `csv`. Not applied to
  files (`--in`, `trial --in`), which do not say when a message arrived, or to messages sent
  again from the archive.

`seqfilter-gate check` says how many messages of a sample would be rolled up, and in how many
groups. `report`, the trial report and the console's Overview show what was rolled up.

## Writing events as OCSF or ECS

```toml
[normalize]
schema = "ocsf"          # or "ecs"
mapping = "fortigate"    # a rule pack's mapping, or the path of your own mapping file
original = false         # true: also keep the original line (OCSF raw_data, ECS event.original)
```

Messages for the SIEM are rewritten as one JSON object in the chosen schema, so detections
written for OCSF or ECS work across sources. It runs after removing and masking fields, so
masked values stay masked; the archive keeps the original messages.

| Pack | OCSF 1.3 classes | ECS 8 |
|---|---|---|
| `fortigate` | Network Activity, Detection Finding (UTM), Authentication (admin login), Base Event | yes |
| `paloalto` | Network Activity, Detection Finding (THREAT), Authentication, Base Event | yes |
| `windows-nxlog` | Authentication, Account Change, Group Management, Process Activity, Base Event | yes |
| `windows-winlogbeat` | the same | sends ECS already |

The first class whose `when` matches decides; a message no class matches goes unchanged.
Fields that are missing or empty are left out, and so are objects left empty. The event
time (`time`, `@timestamp`) is when the gateway received the message; the device's own time
fields are not parsed.

See what the SIEM will receive, and how the size changes, before switching it on:

```sh
seqfilter-gate normalize gate.toml sample.log
```

Normalised events are usually larger than compact `key=value` lines (in the packs' short
samples, about twice the size) and can be smaller than long ones, because only mapped
fields are written. The SIEM is billed for what it receives, and the stats and usage
receipts count the normalised size. A mapping file of your own uses the same layout as
the packs (`[[normalize.ocsf]]` with `name`, `when`, `set` and `map`); see
`seqfilter/normalize.py` for the details.

## More than one destination

```toml
[siem]                                  # the first destination
type = "syslog"
url = "tls://qradar.bank.local:6514"

[[outputs]]                             # up to 3 more
type = "elastic"
url = "https://lake.bank.local:9200"
index = "fw-all"
what = "everything"                     # filtered (default) or everything
raw = true                              # send the original, without remove/mask
```

Each destination has its own queue, connection and counters; one that is down does not
hold up the others. `what = "everything"` sends every message (for a cheap data lake);
the rules still decide what the SIEM gets. The stats file has an `outputs` list with the
counters per destination, and the console warns when one is unreachable.

Replacing one SIEM with another uses this: see [migration.md](migration.md).

## How much each rule keeps out

The gateway counts what each drop rule keeps out of the SIEM. `seqfilter-gate report`, the
console's Overview (today, 7 days, 30 days, or since the gateway started) and the trial
report show it, with its value when `stats.price_per_gb` is set.

* Each top-level `OR` part of `drop` is a rule (#1, #2, … in the order written).
* Inside a rule, one `field IN (…)` list is counted per value, so FortiGate's
  `type = 'traffic' AND action IN ('accept', 'close', …)` shows accept, close, … apart.
* A message that matches several rules counts for the first one.

Working out which rule matched costs a second look at the message, so the gateway checks a
random 1 in 32 of the dropped messages and splits the exact dropped totals between the
rules in that proportion: the totals stay exact, and with millions of messages a day each
rule's figure is within a fraction of a percent. Measured on FortiGate traffic with 83 %
dropped (the worst case), it costs about 5 % more CPU; counting every message would cost
more than double. `--rule-count-every 1` counts every message (the trial does),
`--no-rule-counts` turns it off.

## Trial: measuring the saving before anything changes

A trial runs the bank's rules on a **copy** of its logs and sends nothing anywhere: `[siem]`,
`[[outputs]]` and (unless `[trial] archive = true`) `[archive]` are ignored. The SIEM keeps
receiving everything exactly as before. At the end it writes `report.md` and `report.json`.

```sh
# Live, for one to four weeks: the firewalls send a second copy to the trial's own port.
seqfilter-gate trial gate.toml --dir /var/lib/seqfilter-trial     # stop with Ctrl-C or SIGTERM

# Or offline, on exported files (say how many days they cover, for per-day and per-year figures).
seqfilter-gate trial gate.toml --in fw-2026-12-01.log fw-2026-12-02.log --days 2

seqfilter-gate trial-report /var/lib/seqfilter-trial              # the report again, at any time
```

```toml
[trial]
tcp = 5514              # ports for the copy (default: the ones in [input])
udp = 5514
sample_every = 100      # keep one message in 100 for the "what kinds" table and the examples
sample_max_mb = 200     # the sample stops growing here; the totals stay exact
group_by = ["type", "subtype", "action"]   # fields that name a kind (defaults per format)
price_per_gb = 6        # optional: what the bank pays per GB indexed
currency = "EUR"
```

The report has:

* **exact totals**: messages and bytes in, to the SIEM and kept out, per day, with the peak
  messages per second (one-minute average);
* **what makes up the volume**: kinds of message (for FortiGate: type, subtype, action), how much
  of each would go to the SIEM, estimated from the random sample;
* **examples of what would be kept out**, a few real messages per kind, for the security team to
  check that no detection depends on them (the report contains real log lines: keep it inside the bank);
* the rules used, and a SHA-256 fingerprint of the figures;
* an estimated yearly value when `price_per_gb` is set and the period is known (at least one hour
  of live measurement, or `--days` for files). It is an estimate of the volume avoided, not the
  bank's saving, which depends on its SIEM contract.

It does not show whether the SIEM's detections still work on the reduced stream; that is the
pilot's job. Nor does it see messages lost before they reach it (UDP in the network).

**Sending a copy.** FortiGate can send to a second syslog server without touching the first:

```
config log syslogd2 setting
    set status enable
    set server "10.0.0.50"
    set mode reliable          # TCP; use "udp" with port 5514 for UDP
    set port 5514
end
```

On an rsyslog relay, add one more action and keep the existing ones:

```
*.* action(type="omfwd" target="10.0.0.50" port="5514" protocol="tcp"
           queue.type="LinkedList" queue.size="100000" action.resumeRetryCount="-1")
```

With a queue, a stopped trial cannot slow the relay's delivery to the SIEM.

## Searching the archive and re-sending

In the console, the **Archive** page (approver role) searches a time range of the hourly
archive files with a condition in the rule language, shows the first 50 messages, offers
the result as a `.log.gz` download, and can send the result to the SIEM again, for
example after a SIEM outage. Re-sending applies `[transform]` and goes to every
destination of the filtered stream (not to `what = "everything"` ones, which already have
it). Each search, download and re-send needs a reason and is written to the audit log. A
search covers at most 31 days; the archive files themselves are never changed.

## Outputs to the SIEM

| `siem.type` | `siem.url` | For |
| --- | --- | --- |
| `syslog` | `tcp://host:514`, `tls://host:6514`, `udp://host:514` | QRadar, ArcSight, LogRhythm, Splunk syslog inputs, Sentinel's syslog/CEF forwarder |
| `splunk_hec` | `https://splunk:8088` | Splunk HTTP Event Collector (`/services/collector/event`) |
| `elastic` | `https://elastic:9200` | Elasticsearch / Elastic Security, `_bulk` API into `siem.index` |
| `sfe` | `tcp://127.0.0.1:6601` | seqfilter Enterprise connectors on the same server: acknowledged link |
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
* **Acknowledged link (`sfe`):** the gateway numbers every message and keeps it in its queue
  until the receiver confirms that it is on the receiver's disk. After a lost connection or a
  crash of the receiver, everything not confirmed is sent again and the receiver skips what it
  already has: nothing is lost or doubled on this hop. `siem_delivered_msgs` counts confirmed
  messages.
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
`rate_limited_msgs`. `keep_always` messages have a limit of the same size of their own, so a
flood of other messages cannot push them out. See [security.md](security.md).

## Devices that must send logs

List them, and the gateway tells the SIEM when one goes silent or floods:

```toml
[[sources]]
name = "Branch 12 firewall"
address = "10.20.12.1"            # or a network, or a list of both
silent_after = 900                # seconds without a message until the alert; 0 = not watched
max_rate = 2000                   # its own limit instead of input.max_rate (optional)
```

| Alert (`subtype`) | When |
| --- | --- |
| `source-silent` | Nothing from the source for `silent_after` seconds, also if it never sent anything since the gateway started. More than 5 at once make one alert |
| `source-back` | It sends again |
| `flood-start` | A sender address was over its limit in 10 different seconds without a pause of more than 5 seconds. Needs `max_rate` |
| `flood-end` | It was within the limit for a minute; `count` is how many messages went to the archive only |

An alert is one message in the format of your input (key=value also for CSV) with
`type="seqfilter"`, sent to every destination and the archive, whatever the rules say. It is not
masked or normalized. At most 30 a minute are sent; the journal has all of them.
`seqfilter-gate doctor` (G15, G16) and the console's Overview show the same.

* Choose `silent_after` longer than the device's normal quiet times, such as nights and weekends.
* A source with several addresses is silent only when all of them are. Devices behind a syslog
  relay arrive with the relay's address: only the relay can be watched.
* An address that is in two sources belongs to the first one.
* The gateway cannot report its own failure. Let the SIEM alert when nothing arrives at all.
* After a restart, watching begins again: a source that is still silent is reported again.
* With two gateways behind one address, set `[ha]` ([high-availability.md](high-availability.md)),
  or the one on standby reports every source as silent.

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

* OCSF and ECS mappings exist for FortiGate, Palo Alto and Windows; Check Point, Cisco ASA
  and Linux are not mapped yet. Mappings cover the main fields of each source, not all.

* Not yet tested against a production Splunk or Elasticsearch installation.
* Microsoft Sentinel's direct ingestion API (Entra ID OAuth) is not built; use its
  syslog/CEF forwarder.
* With a statically linked program, the system CA store location is the build machine's;
  set `ca_file` explicitly on servers from another Linux family.
* Linux.
