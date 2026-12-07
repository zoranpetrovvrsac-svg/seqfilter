#!/bin/sh
# Runs inside a throw-away copy of the appliance under qemu: start the real services, send
# messages over the network, check routing, then power off.
exec > /dev/ttyS0 2>&1
trap '' HUP
set -x
ok=1
systemctl start seqfilter-gate seqfilter-console || ok=0
for i in $(seq 1 120); do [ -f /run/seqfilter/stats.json ] && break; sleep 2; done
python3 -c "import socket; s = socket.create_connection(('127.0.0.1', 514)); s.sendall(b'type=traffic action=accept n=1\ntype=utm action=deny n=2\n'); s.close()" || ok=0
sleep 15
systemctl is-active seqfilter-gate || ok=0
systemctl is-active seqfilter-console || ok=0
grep -q 'action=deny n=2' /var/lib/seqfilter/siem-test.log || ok=0
grep -q 'action=accept' /var/lib/seqfilter/siem-test.log && ok=0
curl -fsS http://127.0.0.1:8443/ | grep -q seqfilter || ok=0
[ -f /var/lib/seqfilter-firstboot.done ] || ok=0
df -h /
if [ $ok = 1 ]; then echo BOOT-TEST-OK; else echo BOOT-TEST-FAILED; journalctl -u seqfilter-gate -n 40 --no-pager; fi
systemctl poweroff
