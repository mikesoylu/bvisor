#!/usr/bin/env bash
# Prepare a disposable Debian rootfs for tests/system_container.py.
# All package installation happens in a temporary container on the
# caller's Docker engine. The system guest gets only the exported files.
set -euo pipefail
if [[ $# != 1 || $EUID == 0 ]]; then
    echo "Usage as a regular user: $0 NEW_ROOTFS_DIRECTORY" >&2
    exit 2
fi
root=$1
mkdir -m 700 -- "$root"
id=$(docker create --runtime=runc debian:trixie /bin/sh -ec '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends systemd-sysv dbus docker.io docker-cli busybox-static ca-certificates bsdutils
    apt-get clean
    rm -rf /var/lib/apt/lists/*
    : > /etc/machine-id
')
trap 'docker rm --force "$id" >/dev/null' EXIT
docker start --attach "$id"
test "$(docker inspect -f '{{.State.ExitCode}}' "$id")" = 0
docker export "$id" |
    unshare --map-root-user --map-auto --mount --fork tar --numeric-owner -xpf - -C "$root"

# The sandbox relay handles outbound connections without netfilter.
printf '%s\n' '{"iptables":false,"ip6tables":false,"storage-driver":"overlay2","log-driver":"json-file","log-opts":{"max-size":"4m","max-file":"2"}}' > "$root/etc/docker/daemon.json"
# Never copy the host resolver or search domains into the image.
printf '%s\n' 'nameserver 1.1.1.1' > "$root/etc/resolv.conf"
