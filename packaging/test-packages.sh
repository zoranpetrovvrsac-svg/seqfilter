#!/bin/bash
# Install the built .deb and .rpm in clean containers and run the smoke test in each.
#   bash packaging/test-packages.sh dist
set -euo pipefail
DIST=$(realpath "$1"); HERE=$(dirname "$(realpath "$0")")
run() { docker run --rm -v "$DIST:/pkgs:ro" -v "$HERE/smoke-test.sh:/smoke.sh:ro" "$1" bash -c "$2 && bash /smoke.sh"; }
for img in debian:12 ubuntu:22.04 ubuntu:24.04; do
    echo "===== $img"
    run "$img" 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /pkgs/seqfilter_*_all.deb >/dev/null'
done
for img in rockylinux:9 rockylinux:8; do
    echo "===== $img"
    run "$img" 'dnf install -y -q /pkgs/seqfilter-*.noarch.rpm >/dev/null'
done
echo "all packages OK"
