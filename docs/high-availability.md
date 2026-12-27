# Two gateways, so that one can fail

One gateway is one point of failure: while its server restarts, logs are lost. In production run
two on separate servers. They share one network address; `keepalived` (free, in every Linux
distribution) moves it to the other server when one fails. Devices send to the shared address
and need no change.

```
                      shared address 10.0.0.100
                        ┌─► gateway 1  10.0.0.1  (active)  ──► SIEM
 firewalls, servers ────┤                    ▲ keepalived ▼
                        └─► gateway 2  10.0.0.2  (standby) ──► SIEM
```

One gateway does the work, the other waits. This is for availability, not for speed: one gateway
handles far more than a bank's firewalls send ([gate.md](gate.md), *Measured*).

## What is lost when one fails

Measured with two real gateways and keepalived in one test network, 1,000 UDP and 200 TCP messages
a second, one run of each:

| What happens | UDP lost | TCP lost |
| --- | --- | --- |
| Planned switch (updates, new rules) | 0.03 s of logs | 0.1 s |
| The gateway program crashes | 1.4 s | 0.4 s |
| The server loses power or network | 2.1 s | 3.2 s |

It cannot be zero: UDP has no confirmation, and with plain syslog over TCP a device does not
learn that its last lines were not read. The TCP figures are for a sender that connects again at once
and gives up on a dead connection after 3 seconds; a device that waits longer loses more. A
gateway that dies also loses what is still in its memory: messages queued for the SIEM, and up to
`stats.interval` seconds of archive.

## Set it up

**1. Install and configure both servers alike** ([install.md](install.md)): same rules, same SIEM,
same certificates. For TLS the certificate must be valid for the shared address or its DNS name.

**2. Tell both gateways the shared address**, in `/etc/seqfilter/gate.toml`:

```toml
[ha]
address = "10.0.0.100"
```

Only the gateway that has this address then watches `[[sources]]`. Without it, the one on standby
reports every device as silent. Leave `bind` out of `[input]`, or the standby cannot start.

**3. Set up keepalived** on both:

```sh
sudo apt-get install keepalived          # or: dnf install keepalived
sudo cp /usr/share/seqfilter/keepalived.conf.example /etc/keepalived/keepalived.conf
sudo nano /etc/keepalived/keepalived.conf    # change the lines marked <<<
sudo systemctl enable --now keepalived
```

The port and the stats file in the `script` line must be the ones in `gate.toml`. The servers talk
to each other with VRRP (IP protocol 112): allow it in their firewalls. In a public cloud
an address cannot be moved this way; use the cloud's load balancer.

**4. Test it before devices use it.** `ip addr` shows which server has the shared address. On that
one run `sudo systemctl stop keepalived`: the address must appear on the other within a second.
Start it again, then stop `seqfilter-gate` on the active server, and last pull a network cable.

**5. Point the devices** to the shared address, best by a DNS name.

## What you will see

| Alert in the SIEM | Meaning |
| --- | --- |
| `ha-active` | This gateway has taken over. If you did not switch on purpose, look at the other one. It also comes once when keepalived first gives the address after a start |
| `ha-standby` | This gateway no longer has the address |

A gateway that is dead cannot say so; the other one's `ha-active` is the message. A gateway that
loses its network keeps thinking it is active for as long as it is cut off, and may report silent sources
when it is back. `seqfilter-gate doctor` and the console's Overview show which one is on standby.
**Monitor both servers**: if the standby fails, nothing changes until you need it.

After a repair the logs stay where they are. Move them back in a quiet hour, or not at all.

## New rules, updates

Do one server at a time, the standby first:

1. On the standby: install the update or the new rules, restart the gateway, run `doctor`.
2. On the active one: `sudo systemctl stop keepalived`. The other takes over.
3. Update this one, run `doctor`, then `sudo systemctl start keepalived`.

## One archive for both

Each gateway keeps what it received itself. Let each also copy the other's archive: then one search
in either console covers both, and the logs of a server that is lost are still there. The copy is made
every five minutes over SSH, of what is new. The other server needs no program for it, and the
key can only read.

Do these steps on gateway 1 (`10.0.0.1`), then the same on gateway 2 with the addresses exchanged.

**1. Make a key** and show its public half:

```sh
sudo install -d -m 700 -o seqfilter -g seqfilter /var/lib/seqfilter/.ssh
sudo -u seqfilter ssh-keygen -q -t ed25519 -N "" -f /var/lib/seqfilter/.ssh/id_ed25519
sudo cat /var/lib/seqfilter/.ssh/id_ed25519.pub
```

**2. Allow it on gateway 2.** Put the line from step 1 in place of `KEY`:

```sh
sudo install -d -m 700 -o seqfilter -g seqfilter /var/lib/seqfilter/.ssh
echo 'from="10.0.0.1",restrict,command="internal-sftp -R" KEY' | \
    sudo -u seqfilter tee -a /var/lib/seqfilter/.ssh/authorized_keys
```

`internal-sftp -R` allows reading files and nothing else: no commands, no writing. It can read what the
user `seqfilter` can read there. If `sshd_config` has `AllowUsers`, add `seqfilter`. On Red Hat and
Rocky Linux SELinux may refuse the key; then run on gateway 2:
`sudo semanage fcontext -a -t ssh_home_t '/var/lib/seqfilter/\.ssh(/.*)?' && sudo restorecon -R /var/lib/seqfilter/.ssh`

**3. Set the copy** in `[archive]` of `/etc/seqfilter/gate.toml` on gateway 1:

```toml
[archive]
dir = "/var/lib/seqfilter/archive"
copy_from = "10.0.0.2"                             # the other gateway's own address, not the shared one
copy_dir = "/var/lib/seqfilter/archive-other"
```

**4. Try it, then switch it on:**

```sh
sudo -u seqfilter seqfilter-gate archive-copy /etc/seqfilter/gate.toml
sudo systemctl enable --now seqfilter-archive-copy.timer
```

The first connection trusts the server it reaches and remembers its key; a different key is
refused later. To check the first one too, compare `/var/lib/seqfilter/.ssh/known_hosts` with
`/etc/ssh/ssh_host_*_key.pub` of the other server.

Good to know:

- Each server needs disk space for both archives. Before the first copy, compare the size of the other
  archive (`du -sh`) with the free space here.
- The copy is up to about five minutes behind, and the gateway writes its archive every
  `stats.interval` seconds. A server that is lost for good takes that much with it.
- **Nothing is ever deleted in `copy_dir`**, also when the other side deletes it. Apply your retention
  to both directories, and the same on both servers; `move_after_days` covers only `dir`. Delete an old file
  on the other server first: one that still exists there is copied again.
- `seqfilter-gate doctor` warns when the last copy is more than an hour old (A05).
- A power failure can cut off the last block of an archive file. A search reads the rest of the file and
  names it as incomplete.

## What the two do not share

- **Rules and approvals**: the console belongs to one server. Approve a change on one, then put the
  same `[rules]` on the other. With seqfilter Enterprise (the version after 0.3.1), put both in one
  group: one approval covers both. The standby takes the new rules first; if they work there, the
  active one hands over the address and restarts. Enterprise 0.3.1 and older may restart both at the same moment;
  there, use two groups.
- **Counters and reports**: add the two together.
- **Known silent sources**: after a switch, watching begins again, so a source that is still silent
  is reported a second time.
