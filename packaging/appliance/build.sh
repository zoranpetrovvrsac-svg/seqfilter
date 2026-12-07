#!/bin/bash
# Build the seqfilter appliance: Ubuntu Server 24.04 LTS cloud image + the seqfilter .deb,
# ready to import into Hyper-V (VHDX, Generation 2). Runs on an Ubuntu machine with
# libguestfs-tools and qemu (CI: .github/workflows/release.yml).
#
#   packaging/appliance/build.sh dist/seqfilter_<version>_all.deb out/
#
# The image is customised without network: on GitHub's runners the build appliance cannot
# resolve names. The packages the image lacks are worked out against the image's own dpkg
# status and downloaded here, from the official Ubuntu 24.04 archive only, then installed
# inside the image from those files.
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

echo "== packages the image needs"
virt-copy-out -a "$IMG" /var/lib/dpkg/status .
mkdir -p apt/lists/partial apt/cache/partial apt/archives/partial debs
cat > apt/sources.list <<'SRC'
deb http://archive.ubuntu.com/ubuntu noble main universe
deb http://archive.ubuntu.com/ubuntu noble-updates main universe
deb http://security.ubuntu.com/ubuntu noble-security main universe
SRC
A=(-o Dir::Etc::sourcelist="$PWD/apt/sources.list" -o Dir::Etc::sourceparts=/dev/null
   -o Dir::Etc::preferencesparts=/dev/null -o Dir::State::Lists="$PWD/apt/lists"
   -o Dir::Cache="$PWD/apt/cache" -o Dir::Cache::archives="$PWD/apt/archives"
   -o Dir::State::status="$PWD/status" -o APT::Architectures=amd64 -o APT::Architecture=amd64
   -o APT::Install-Recommends=false -o Debug::NoLocking=1)
apt-get "${A[@]}" update -q
cp "$DEB" seqfilter.deb
apt-get "${A[@]}" install -y -q --download-only ./seqfilter.deb linux-cloud-tools-virtual \
  || apt-get "${A[@]}" install -y -q --download-only ./seqfilter.deb
cp apt/archives/*.deb debs/
ls debs | sed 's/^/   /'

echo "== customise"
qemu-img convert -O qcow2 "$IMG" appliance.qcow2
qemu-img resize appliance.qcow2 32G
virt-customize -a appliance.qcow2 --no-network \
    --hostname seqfilter \
    --copy-in seqfilter.deb:/root \
    --copy-in debs:/root \
    --run-command 'DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold /root/debs/*.deb /root/seqfilter.deb' \
    --run-command 'rm -rf /root/debs /root/seqfilter.deb' \
    --run-command 'command -v gcc && command -v seqfilter-gate' \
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
    --run-command 'systemctl enable boot-test.service' \
    --run-command 'systemctl mask serial-getty@ttyS0.service'
ACCEL=tcg; [ -w /dev/kvm ] && ACCEL=kvm
timeout 1500 qemu-system-x86_64 -machine q35,accel=$ACCEL -m 2048 -smp 2 -nographic -no-reboot \
    -drive file=test.qcow2,if=virtio -nic user,model=virtio-net-pci \
    | tee boot.log | grep --line-buffered -E 'BOOT-TEST|seqfilter' || true
grep -q 'BOOT-TEST-OK' boot.log || { echo "boot test failed"; tr -d '\r' < boot.log | sed -n '/systemctl start seqfilter-gate/,/Power down/p' | grep -av 'OK  \|Stopp\|Unmount\|Deactivat\|Removed slice\|Reached target' | head -150; exit 1; }

echo "== convert to VHDX"
virt-sparsify --in-place appliance.qcow2 || true
qemu-img convert -O vhdx -o subformat=dynamic appliance.qcow2 "seqfilter-appliance-$VER.vhdx"
zip -q -1 "$OUT/seqfilter-appliance-$VER.vhdx.zip" "seqfilter-appliance-$VER.vhdx"
ls -la "$OUT"
