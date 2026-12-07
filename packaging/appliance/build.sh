#!/bin/bash
# Build the seqfilter appliance: Ubuntu Server 24.04 LTS cloud image + the seqfilter .deb,
# ready to import into Hyper-V (VHDX, Generation 2). Runs on an Ubuntu machine with
# libguestfs-tools and qemu (CI: .github/workflows/release.yml).
#
#   packaging/appliance/build.sh dist/seqfilter_<version>_all.deb out/
#
# The image's /etc/resolv.conf points to systemd-resolved, which does not run while the image
# is being customised, so a temporary resolver is used for apt and the link is put back after.
#
# Steps: download and verify the official cloud image, install the package and its
# dependencies inside it, turn cloud-init off (the VM gets DHCP and grows its disk at first
# boot by itself), create the seqadmin user whose password must be changed at first sign-in,
# boot a throw-away copy under qemu to check the gateway really runs, then convert to VHDX.
set -euo pipefail
DEB=$(realpath "$1"); OUT=$(realpath -m "${2:-out}")
HERE=$(dirname "$(realpath "$0")")
VER=$(dpkg-deb -f "$DEB" Version)
BASE=https://cloud-images.ubuntu.com/releases/24.04/release
IMG=ubuntu-24.04-server-cloudimg-amd64.img
mkdir -p "$OUT"; WORK=$(mktemp -d); cd "$WORK"

echo "== download and verify $IMG"
curl -fsSLO "$BASE/$IMG"
curl -fsSL "$BASE/SHA256SUMS" | grep " \*\?$IMG\$" | sha256sum -c -

echo "== customise"
qemu-img convert -O qcow2 "$IMG" appliance.qcow2
qemu-img resize appliance.qcow2 32G
cp "$DEB" seqfilter.deb
virt-customize -a appliance.qcow2 \
    --hostname seqfilter \
    --copy-in seqfilter.deb:/root \
    --run-command 'mv /etc/resolv.conf /etc/resolv.conf.image && printf "nameserver 10.0.2.3\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf' \
    --run-command 'apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q /root/seqfilter.deb && rm /root/seqfilter.deb' \
    --run-command 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q linux-cloud-tools-virtual || true' \
    --run-command 'rm -f /etc/resolv.conf && mv /etc/resolv.conf.image /etc/resolv.conf' \
    --run-command 'touch /etc/cloud/cloud-init.disabled' \
    --copy-in "$HERE/50-seqfilter.yaml:/etc/netplan" \
    --chmod 0600:/etc/netplan/50-seqfilter.yaml \
    --copy-in "$HERE/seqfilter-firstboot.service:/etc/systemd/system" \
    --copy-in "$HERE/seqfilter-firstboot.sh:/usr/local/sbin" \
    --chmod 0755:/usr/local/sbin/seqfilter-firstboot.sh \
    --run-command 'systemctl enable seqfilter-firstboot.service' \
    --copy-in "$HERE/issue:/etc" \
    --run-command 'useradd -m -s /bin/bash -G sudo,adm seqadmin' \
    --password seqadmin:password:seqfilter \
    --run-command 'chage -d 0 seqadmin' \
    --run-command 'rm -f /etc/ssh/ssh_host_*' \
    --run-command 'truncate -s 0 /etc/machine-id' \
    --run-command 'apt-get clean'

echo "== boot test on a throw-away copy"
qemu-img create -q -f qcow2 -b appliance.qcow2 -F qcow2 test.qcow2
virt-customize -a test.qcow2 --no-network \
    --copy-in "$HERE/boot-test.sh:/usr/local/sbin" --chmod 0755:/usr/local/sbin/boot-test.sh \
    --copy-in "$HERE/boot-test.service:/etc/systemd/system" \
    --run-command 'systemctl enable boot-test.service'
ACCEL=tcg; [ -w /dev/kvm ] && ACCEL=kvm
timeout 1500 qemu-system-x86_64 -machine q35,accel=$ACCEL -m 2048 -smp 2 -nographic -no-reboot \
    -drive file=test.qcow2,if=virtio -nic user,model=virtio-net-pci \
    | tee boot.log | grep --line-buffered -E 'BOOT-TEST|seqfilter' || true
grep -q 'BOOT-TEST-OK' boot.log || { echo "boot test failed"; tail -50 boot.log; exit 1; }

echo "== convert to VHDX"
virt-sparsify --in-place appliance.qcow2 || true
qemu-img convert -O vhdx -o subformat=dynamic appliance.qcow2 "seqfilter-appliance-$VER.vhdx"
zip -q -1 "$OUT/seqfilter-appliance-$VER.vhdx.zip" "seqfilter-appliance-$VER.vhdx"
ls -la "$OUT"
