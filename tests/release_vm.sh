#!/usr/bin/env bash
# CI only. Run inside the disposable Debian container in release.yml.
set -euo pipefail
test "$PWD" = /work && test -x /work/runb || exit 1
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
  make gcc libc6-dev python3 cpio busybox-static qemu-system-x86 seabios docker.io docker-cli \
  containerd runc rootlesskit uidmap dnsmasq-base bsdutils systemd iproute2

# Extract a Debian kernel for QEMU without installing a bootloader or
# depending on the host's kernel, namespace policy or Docker configuration.
test_dir=$(mktemp -d)
(
  cd "$test_dir"
  image=$(apt-cache depends linux-image-cloud-amd64 | awk '$1 == "Depends:" && $2 ~ /^linux-image-[0-9]/ {print $2}')
  [[ "$image" =~ ^linux-image-[a-zA-Z0-9.+-]+-cloud-amd64$ ]]
  apt-get -o Acquire::Retries=3 download "$image"
  dpkg-deb -x "$image"_*.deb .
)
kernel=("$test_dir"/boot/vmlinuz-*)
test "${#kernel[@]}" -eq 1 && test -r "${kernel[0]}" || exit 1
modules=("$test_dir"/usr/lib/modules/*/kernel)
test "${#modules[@]}" -eq 1 && test -d "${modules[0]}" || exit 1
make check-isolation-vm KERNEL="${kernel[0]}" DOCKER_VM_ARGS="--bridge-modules ${modules[0]}"
