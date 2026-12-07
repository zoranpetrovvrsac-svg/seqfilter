#!/bin/sh
# Run after installing or upgrading the seqfilter package (deb postinst, rpm %post).
set -e
if ! getent group seqfilter >/dev/null; then groupadd --system seqfilter; fi
if ! getent passwd seqfilter >/dev/null; then
    useradd --system --gid seqfilter --home-dir /var/lib/seqfilter --no-create-home \
            --shell /usr/sbin/nologin --comment "seqfilter gateway" seqfilter
fi
install -d -m 0750 -o seqfilter -g seqfilter /var/lib/seqfilter /var/lib/seqfilter/archive \
    /var/lib/seqfilter/cache /var/lib/seqfilter/console
# the console writes approved rules (and a backup) here; other users cannot read it
chown root:seqfilter /etc/seqfilter
chmod 0770 /etc/seqfilter
if [ -f /etc/seqfilter/gate.toml ]; then
    chown root:seqfilter /etc/seqfilter/gate.toml
    chmod 0660 /etc/seqfilter/gate.toml
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    # an upgrade restarts what was running, so the new version is used
    for unit in seqfilter-gate seqfilter-console; do
        if systemctl is-active --quiet "$unit"; then systemctl restart "$unit" || true; fi
    done
fi
cat <<'MSG'

seqfilter is installed. Next steps:
  1. Edit /etc/seqfilter/gate.toml (SIEM address, allowed senders).
  2. sudo -u seqfilter seqfilter-gate doctor /etc/seqfilter/gate.toml
  3. sudo systemctl enable --now seqfilter-gate seqfilter-console
  4. sudo -u seqfilter seqfilter-console user add admin --role admin --config /etc/seqfilter/gate.toml
Guides: /usr/share/doc/seqfilter/
MSG
