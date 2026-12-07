#!/bin/sh
# Smoke test of an installed seqfilter package (used in CI on Debian, Ubuntu, Rocky Linux).
set -eu
echo "== versions"
seqfilter-gate --help >/dev/null
runuser -u seqfilter -- python3 -c 'import sys; print(sys.version)' || true
echo "== route a sample as the service user"
printf 'type=traffic action=accept n=1\ntype=utm action=deny n=2\n' > /tmp/sample.log
chmod 644 /tmp/sample.log
runuser -u seqfilter -- env SEQFILTER_CACHE=/var/lib/seqfilter/cache \
    seqfilter-gate run /etc/seqfilter/gate.toml --in /tmp/sample.log
grep -q 'action=deny n=2' /var/lib/seqfilter/siem-test.log
! grep -q 'action=accept' /var/lib/seqfilter/siem-test.log
ls /var/lib/seqfilter/archive/*.gz >/dev/null
echo "== console user and self-check"
echo 'a-long-smoke-password' | runuser -u seqfilter -- seqfilter-console user add admin --role admin \
    --config /etc/seqfilter/gate.toml --password-stdin
runuser -u seqfilter -- seqfilter-gate doctor /etc/seqfilter/gate.toml --offline || [ $? -le 2 ]
echo "== permissions"
[ "$(stat -c %U:%G:%a /etc/seqfilter/gate.toml)" = "root:seqfilter:660" ]
[ "$(stat -c %U:%a /var/lib/seqfilter)" = "seqfilter:750" ]
echo SMOKE-OK
