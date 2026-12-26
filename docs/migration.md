# Moving to a new SIEM with seqfilter-gate

For banks that replace one SIEM with another, for example QRadar or ArcSight with Microsoft
Sentinel, Elastic or Splunk. The gateway stands in front of both. The devices are changed once,
the old SIEM keeps receiving everything, and the new one gets only what your rules keep.

```
                                       ┌──► old SIEM   everything, as before
 firewalls, servers ──► seqfilter-gate ┼──► new SIEM   keep_always OR NOT drop
                                       └──► archive    everything, compressed
```

What the gateway does **not** do: it does not translate the old SIEM's detections, dashboards or
stored events. Plan that work with whoever supplies the new SIEM.

## The plan

| Step | What changes | Go on when |
| --- | --- | --- |
| 1. Prepare | nothing | the list of devices and detections is complete |
| 2. Trial | a copy of the logs goes to the gateway | the security team accepts the drop rules |
| 3. Gateway in front of the old SIEM | devices send to the gateway | the old SIEM receives what it did before |
| 4. Both SIEMs together | the new SIEM is added | every detection is accounted for |
| 5. Switch | the team works in the new SIEM | an agreed period without surprises |
| 6. Switch the old one off | the old destination is removed | the old data's retention is settled |

Each step can be undone by going back one step. Do not combine steps 3 and 4: if something is
missing, you want to know which change caused it.

## 1. Prepare

Write down:

- **Devices**: address, format, protocol, and where each sends today. That last column is also
  your way back.
- **Detections**: every rule, report and dashboard in the old SIEM that somebody uses, and the
  log source it needs. Mark the ones the new SIEM must have on the first day.
- **Retention**: how long the old SIEM's data must stay readable, and who decides that.
- **Who approves**: the gateway's rules (two people), and the switch in step 5.

One gateway process reads one format. For FortiGate (`kv`) and Palo Alto (`cef`), for example, run
two, each with its own config, port, archive folder and stats file.

**Check the device names.** Without the gateway, the SIEM sees each device's own network address.
With it, everything arrives from the gateway's address. If the SIEM tells devices apart by address,
it needs a name inside the message instead: the syslog header's host name, or a field such as
FortiGate's `devname`. Test this with one device before step 3.

## 2. Trial: measure on a copy

```sh
seqfilter-gate init --pack fortigate gate.toml
seqfilter-gate trial gate.toml --dir /var/lib/seqfilter-trial
```

The devices send a second copy to the trial's port ([gate.md](gate.md), *Trial*); nothing is
sent to a SIEM. Run it for at least one full week, better a month end too. The report shows the
volume the new SIEM would get. Use it to size the new contract, and leave room for growth.

Read the report's examples of what would be kept out with the people who write the detections. A
rule of thumb: if a detection needs a message, add it to `keep_always`. With seqfilter
Enterprise, `[detections]` checks your Sigma rules against every message kept out.

## 3. Put the gateway in front of the old SIEM

First without any filtering, so that nothing changes for the old SIEM:

```toml
# step 3: the old SIEM gets everything
[input]
format = "kv"
tcp = 514
udp = 514

[rules]
keep_always = "level IN ('alert', 'critical', 'emergency')"
drop = "type = 'traffic' AND action IN ('accept', 'close', 'timeout')"

[siem]                                  # the old SIEM
type = "syslog"
url = "tcp://old-siem.bank.local:514"
what = "everything"
raw = true

[archive]
dir = "/var/lib/seqfilter/archive"

[stats]
file = "/var/lib/seqfilter/stats.json"
```

`what = "everything"` ignores the rules for this destination and `raw = true` sends the original
line. Then move the devices in groups, smallest site first. Best is a DNS name such as
`syslog.bank.local` for the gateway: going back is then one change.

After each group, compare events per device in the old SIEM with the day before, and run:

```sh
seqfilter-gate doctor gate.toml
```

List the devices under `[[sources]]` now: the gateway then reports any that stops sending, which
is the most common mistake of a move.

In production run two gateways behind one virtual address ([troubleshooting.md](troubleshooting.md),
*If the gateway fails*). They share nothing: each has its own archive, and rules must be put on both.

## 4. Run both SIEMs together

The new SIEM becomes the first destination; the old one moves to `[[outputs]]`:

```toml
# step 4: both SIEMs
[input]
format = "kv"
tcp = 514
udp = 514

[rules]
keep_always = "level IN ('alert', 'critical', 'emergency')"
drop = "type = 'traffic' AND action IN ('accept', 'close', 'timeout')"

[siem]                                  # the new SIEM: filtered
type = "elastic"
url = "https://new-siem.bank.local:9200"
index = "fw-gate"
auth_file = "/etc/seqfilter/elastic.auth"

[[outputs]]                             # the old SIEM: everything, as before
type = "syslog"
url = "tcp://old-siem.bank.local:514"
what = "everything"
raw = true

[archive]
dir = "/var/lib/seqfilter/archive"

[stats]
file = "/var/lib/seqfilter/stats.json"
```

Each destination has its own queue: if the new SIEM is down, the old one is not held up. The
queue is in memory (64 MB), so a restart empties it. What was lost is still in the archive and
can be sent again.

| New SIEM | `[siem]` |
| --- | --- |
| Splunk | `type = "splunk_hec"`, `url = "https://splunk:8088"`, `auth_file` |
| Elastic | `type = "elastic"`, as above; `[normalize] schema = "ecs"` if you want ECS fields |
| Microsoft Sentinel | `type = "syslog"` to its syslog/CEF forwarder, or the Enterprise connector |
| QRadar, ArcSight, LogRhythm | `type = "syslog"`, `tcp://` or `tls://` |

`[normalize]` changes the field names, so decide on it **before** anyone writes detections for the
new SIEM. It applies to the new SIEM only: `raw = true` leaves the old one's messages unchanged.

**Compare the detections**, not the event counts: the counts differ on purpose. Every day, for each
detection on your list, count the alerts in both SIEMs:

| Alerts | Usual cause | What to do |
| --- | --- | --- |
| same in both | | tick it off |
| old only | the message was dropped by a rule | find it in the archive, add it to `keep_always` |
| old only | it was not dropped | the detection or the field names in the new SIEM are wrong |
| new only | the new detection is wider | decide whether that is wanted |

Detections that count or sum over **allowed** traffic (large transfers, beaconing, "first seen"
addresses) are the ones filtering breaks most easily. Test each with a made-up case.

Do not agree the switch after a quiet week. Trigger every first-day detection on purpose at least
once.

## 5. Switch

The team works in the new SIEM from an agreed date. **Change nothing in the gateway that day**: the
old SIEM keeps receiving everything, so going back needs only the decision.

If the new SIEM must also have earlier events, an approver can search a time range in the
console's **Archive** page and send it to the SIEM again. Know this first:

- It goes to every filtered destination and costs volume there.
- It reaches back only as far as the gateway's archive. Older events stay in the old SIEM.
- The SIEM may date events by arrival. Try one hour first and look at the times.

## 6. Switch the old SIEM off

Remove the `[[outputs]]` section, run `seqfilter-gate check` and `doctor`, and restart the gateway.
Keep the old SIEM readable, or export its data, for as long as the retention period says. The
gateway's archive does not contain events from before step 3.

Restarts: TCP senders connect again, but what a device sends while the gateway is down can be lost,
always with UDP. Restart in a quiet hour, and with two gateways one after the other.

## Going back

| In step | Do this |
| --- | --- |
| 3 | point the DNS name, or the devices, back to the old SIEM |
| 4 | use the step 3 config again; the old SIEM was never touched |
| 5 | go on working in the old SIEM; it still has everything |
| 6 | add the `[[outputs]]` section again; the gap can be filled from the archive by hand |

## Checked, and not checked

The configs of steps 3, 4 and 6 were run with the real gateway and test receivers: the old SIEM's
copy was complete and unchanged, also while the new SIEM was down, and the new one received exactly
what the rules keep, after the outage too. Not tested: a move between production SIEMs. Do a pilot
with a few devices first.
