#!/bin/sh
# First boot of the appliance: use the whole virtual disk, create this VM's own SSH keys.
set -u
root=$(findmnt -no SOURCE /)
disk=/dev/$(lsblk -no pkname "$root")
part=$(cat "/sys/class/block/$(basename "$root")/partition")
growpart "$disk" "$part" && resize2fs "$root" || true
ssh-keygen -A
touch /var/lib/seqfilter-firstboot.done
